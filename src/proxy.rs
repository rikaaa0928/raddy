use async_trait::async_trait;
use log::{debug, error, info, warn};
use pingora::http::RequestHeader;
use pingora::prelude::*;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;
use url::Url;

use crate::acme::ChallengeStore;
use crate::config::{CompiledHeaderValue, Config, Protocol, RouteConfig};

const DEFAULT_UPSTREAM_MAX_H2_STREAMS: usize = 16;
const DEFAULT_UPSTREAM_H2_STREAM_WINDOW: u32 = 8 * 1024 * 1024;
const DEFAULT_UPSTREAM_H2_CONN_WINDOW: u32 = 32 * 1024 * 1024;

/// Stack-allocated host slice buffer to avoid heap `Vec` allocation on common requests.
enum RequestHosts<'a> {
    Inline { buf: [&'a str; 4], len: usize },
    Heap(Vec<&'a str>),
}

impl<'a> RequestHosts<'a> {
    #[inline]
    fn new() -> Self {
        Self::Inline {
            buf: [""; 4],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, host: &'a str) {
        match self {
            Self::Inline { buf, len } => {
                if *len < buf.len() {
                    buf[*len] = host;
                    *len += 1;
                } else {
                    let mut vec = Vec::with_capacity(8);
                    vec.extend_from_slice(&buf[..*len]);
                    vec.push(host);
                    *self = Self::Heap(vec);
                }
            }
            Self::Heap(vec) => vec.push(host),
        }
    }
}

impl<'a> Deref for RequestHosts<'a> {
    type Target = [&'a str];

    #[inline]
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

/// Proxy service that handles HTTP requests and routes them to upstream servers
#[derive(Clone)]
pub struct ProxyService {
    config: Arc<Config>,
    is_tls: bool,
    challenge_store: Arc<ChallengeStore>,
    alt_svc_header: Option<http::HeaderValue>,
}

impl ProxyService {
    /// Create a new proxy service with the given configuration
    pub fn new(config: Arc<Config>, is_tls: bool, challenge_store: Arc<ChallengeStore>) -> Self {
        let alt_svc_header = if is_tls {
            config.http3_port().and_then(|port| {
                http::HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", port)).ok()
            })
        } else {
            None
        };

        Self {
            config,
            is_tls,
            challenge_store,
            alt_svc_header,
        }
    }

    /// Create an internal loopback proxy service dedicated to HTTP/3 -> H2c forwarding.
    /// Treats traffic as already-TLS (`is_tls = true`) to bypass HTTPS redirects while
    /// omitting redundant `Alt-Svc` headers on HTTP/3 responses.
    pub fn new_internal_h3(config: Arc<Config>, challenge_store: Arc<ChallengeStore>) -> Self {
        Self {
            config,
            is_tls: true,
            challenge_store,
            alt_svc_header: None,
        }
    }

    #[inline]
    fn matched_route(&self, ctx: &ProxyContext) -> Option<&RouteConfig> {
        ctx.route_index.and_then(|idx| self.config.routes.get(idx))
    }

    /// Fallback parser used only when a `RouteConfig` was constructed manually without `prepare_caches()`.
    fn parse_upstream(route: &RouteConfig) -> Result<(String, u16, bool), Box<pingora::Error>> {
        let url = &route.upstream.url;
        let use_tls = route.upstream.protocol.is_tls();

        let parsed = Url::parse(url).map_err(|e| {
            error!("Failed to parse upstream URL '{}': {}", url, e);
            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
        })?;

        let host = match parsed.host() {
            Some(url::Host::Domain(d)) => d.to_string(),
            Some(url::Host::Ipv4(ip)) => ip.to_string(),
            Some(url::Host::Ipv6(ip)) => ip.to_string(),
            None => {
                error!("No host in upstream URL: {}", url);
                return Err(pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader));
            }
        };

        let default_port = match route.upstream.protocol {
            Protocol::Http | Protocol::Ws | Protocol::H2c | Protocol::Grpc => 80,
            Protocol::Https | Protocol::Wss | Protocol::H2 | Protocol::GrpcTls => 443,
        };

        let port = parsed.port().unwrap_or(default_port);

        Ok((host, port, use_tls))
    }

    /// Rewrite the URI based on the route configuration
    /// Returns Some(new_uri) if rewriting occurred, None otherwise
    fn rewrite_uri(
        uri: &http::Uri,
        route: &RouteConfig,
    ) -> Result<Option<http::Uri>, Box<pingora::Error>> {
        if route.rewrite_regex.is_none() && route.rewrite_query_regex.is_none() {
            return Ok(None);
        }

        let mut rewritten = false;
        let path = uri.path();
        let mut new_path: Option<String> = None;
        if let (Some(regex), Some(rewrite)) = (&route.rewrite_regex, &route.rewrite) {
            let res = regex.replace(path, &rewrite.to);
            if res != path {
                new_path = Some(res.into_owned());
                rewritten = true;
            }
        }

        let had_query = uri.query().is_some();
        let query = uri.query().unwrap_or("");
        let mut new_query: Option<String> = None;
        if let (Some(regex), Some(rewrite)) = (&route.rewrite_query_regex, &route.rewrite_query) {
            let res = regex.replace(query, &rewrite.to);
            if res != query {
                new_query = Some(res.into_owned());
                rewritten = true;
            }
        }

        if !rewritten {
            return Ok(None);
        }

        let mut parts = uri.clone().into_parts();
        let final_path = new_path.as_deref().unwrap_or(path);
        let final_query = new_query.as_deref().unwrap_or(query);
        let has_query_component = had_query || !final_query.is_empty();
        let path_and_query = if has_query_component {
            format!("{}?{}", final_path, final_query)
        } else {
            final_path.to_string()
        };

        parts.path_and_query = Some(path_and_query.parse().map_err(|e| {
            error!("Invalid rewritten path and query: {}", e);
            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
        })?);

        let new_uri = http::Uri::from_parts(parts).map_err(|e| {
            error!("Failed to build URI: {}", e);
            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
        })?;
        Ok(Some(new_uri))
    }

    fn original_host(request: &RequestHeader) -> Option<&str> {
        request
            .headers
            .get_all("host")
            .iter()
            .find_map(|value| value.to_str().ok())
            .or_else(|| {
                request
                    .headers
                    .get(":authority")
                    .and_then(|value| value.to_str().ok())
            })
            .or_else(|| request.uri.host())
    }

    fn expand_header_value(template: &str, host: Option<&str>) -> String {
        let host = host.unwrap_or("");
        template.replace("$http_host", host).replace("$host", host)
    }

    #[inline]
    fn is_local_upstream(host: &str) -> bool {
        RouteConfig::is_local_host(host)
    }
}

/// Context passed between request phases
pub struct ProxyContext {
    /// Index into `Config::routes` for the matched route (zero-copy)
    pub route_index: Option<usize>,
    /// Whether this is a WebSocket upgrade request
    pub is_websocket: bool,
    /// Whether this request should use HTTP/2 upstream transport
    pub is_http2_upstream: bool,
}

#[async_trait]
impl ProxyHttp for ProxyService {
    type CTX = ProxyContext;

    #[inline]
    fn new_ctx(&self) -> Self::CTX {
        ProxyContext {
            route_index: None,
            is_websocket: false,
            is_http2_upstream: false,
        }
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<bool, Box<pingora::Error>> {
        session
            .as_downstream_mut()
            .set_keepalive(self.config.timeouts.downstream_keepalive_secs);

        let req_header = session.req_header();
        let path = req_header.uri.path();

        // Handle ACME HTTP-01 challenge
        if path.starts_with("/.well-known/acme-challenge/") {
            let token = path.trim_start_matches("/.well-known/acme-challenge/");
            info!("ACME HTTP-01 challenge request for token: {}", token);

            if let Some(key_auth) = self.challenge_store.get(token).await {
                info!("Responding to ACME challenge with key authorization");
                let mut header = pingora::http::ResponseHeader::build(200, None)?;
                header.insert_header("Content-Type", "text/plain")?;
                header.insert_header("Content-Length", key_auth.len().to_string())?;

                session
                    .write_response_header(Box::new(header), false)
                    .await?;
                session
                    .write_response_body(Some(key_auth.into()), true)
                    .await?;
                return Ok(true); // Request handled
            } else {
                warn!("ACME challenge token not found: {}", token);
                let header = pingora::http::ResponseHeader::build(404, Some(1))?;
                session
                    .write_response_header(Box::new(header), true)
                    .await?;
                return Ok(true); // Request handled
            }
        }

        // Get host(s) from request without heap allocation for typical single-host requests.
        // Check both 'host' header (HTTP/1.1) and ':authority' pseudo-header (HTTP/2/gRPC).
        let mut hosts = RequestHosts::new();
        for value in req_header.headers.get_all("host") {
            if let Ok(s) = value.to_str() {
                hosts.push(s);
            }
        }

        // For HTTP/2 (gRPC), also check the :authority pseudo-header
        if hosts.is_empty() {
            if let Some(authority) = req_header.headers.get(":authority") {
                if let Ok(auth_str) = authority.to_str() {
                    hosts.push(auth_str);
                }
            }
        }

        // Also try to get host from URI authority if still empty
        if hosts.is_empty() {
            if let Some(host) = req_header.uri.host() {
                hosts.push(host);
            }
        }

        debug!(
            "Processing request: hosts={:?}, path={}, is_tls={}",
            &*hosts, path, self.is_tls
        );
        debug!("Request headers: {:?}", req_header.headers);

        // Find matching route (index + zero-copy reference)
        let matched = self.config.find_route_with_index(&hosts, path);

        // Check for redirect if not TLS
        if !self.is_tls {
            let is_proto_https = req_header
                .headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .map(|v| {
                    v.split(',')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("https")
                })
                .unwrap_or(false)
                || req_header
                    .headers
                    .get("cf-visitor")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.contains("\"scheme\":\"https\""))
                    .unwrap_or(false);

            let should_redirect = if is_proto_https {
                false
            } else if let Some((_, r)) = matched {
                r.force_https_redirect
                    .unwrap_or(self.config.listen.force_https_redirect)
            } else {
                self.config.listen.force_https_redirect
            };

            if should_redirect {
                let https_port = self.config.listen.https_port.unwrap_or(443);

                let host_str = hosts
                    .first()
                    .copied()
                    .unwrap_or("localhost")
                    .split(':')
                    .next()
                    .unwrap_or("localhost");
                let port_str = if https_port == 443 {
                    "".to_string()
                } else {
                    format!(":{}", https_port)
                };

                let uri = req_header
                    .uri
                    .path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or("/");
                let location = format!("https://{}{}{}", host_str, port_str, uri);

                debug!("Redirecting HTTP request to: {}", location);

                let mut header = pingora::http::ResponseHeader::build(301, Some(4))?;
                header.insert_header("Location", location)?;
                header.insert_header("Connection", "Close")?;

                session
                    .write_response_header(Box::new(header), true)
                    .await?;
                return Ok(true); // Short-circuit, request handled
            }
        }

        if let Some((idx, _)) = matched {
            ctx.route_index = Some(idx);
        }

        Ok(false)
    }

    /// Select upstream peer based on request routing
    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>, Box<pingora::Error>> {
        let route = self.matched_route(ctx).ok_or_else(|| {
            let req_header = session.req_header();
            warn!("No route found for path={}", req_header.uri.path());
            pingora::Error::new(pingora::ErrorType::ConnectNoRoute)
        })?;

        debug!(
            "Routing to upstream: hosts={:?}, path_prefix={:?}, upstream={}",
            route.hosts, route.path_prefix, route.upstream.url
        );

        let req_header = session.req_header();

        // Check for WebSocket upgrade
        let is_websocket = req_header
            .headers
            .get("upgrade")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false)
            || route.upstream.protocol.is_websocket();

        // Use HTTP/2 upstream for explicit h2/h2c/grpc protocols, or detected gRPC requests.
        let is_http2_upstream = req_header
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.starts_with("application/grpc"))
            .unwrap_or(false)
            || route.upstream.protocol.is_http2();

        ctx.is_websocket = is_websocket;
        ctx.is_http2_upstream = is_http2_upstream;

        let timeouts = &self.config.timeouts;
        let mut peer = if let Some(parsed) = &route.parsed_upstream {
            debug!(
                "Upstream peer: {}:{}, TLS={}, WebSocket={}, HTTP/2={}",
                parsed.host, parsed.port, parsed.use_tls, is_websocket, is_http2_upstream
            );
            let mut p = HttpPeer::new(
                (parsed.host.as_str(), parsed.port),
                parsed.use_tls,
                parsed.host.clone(),
            );
            p.options.idle_timeout = timeouts
                .upstream_idle_secs(parsed.is_local)
                .map(Duration::from_secs);
            p
        } else {
            let (host, port, use_tls) = Self::parse_upstream(route)?;
            debug!(
                "Upstream peer: {}:{}, TLS={}, WebSocket={}, HTTP/2={}",
                host, port, use_tls, is_websocket, is_http2_upstream
            );
            let is_local = Self::is_local_upstream(&host);
            let mut p = HttpPeer::new((host.as_str(), port), use_tls, host.clone());
            p.options.idle_timeout = timeouts
                .upstream_idle_secs(is_local)
                .map(Duration::from_secs);
            p
        };

        peer.options.connection_timeout = timeouts.upstream_connect_secs.map(Duration::from_secs);
        peer.options.total_connection_timeout = timeouts
            .upstream_total_connect_secs
            .map(Duration::from_secs);
        peer.options.read_timeout = timeouts.upstream_read_secs.map(Duration::from_secs);
        peer.options.write_timeout = timeouts.upstream_write_secs.map(Duration::from_secs);

        if is_http2_upstream {
            peer.options.alpn = pingora::protocols::ALPN::H2;
            peer.options.max_h2_streams = route
                .upstream
                .max_h2_streams
                .unwrap_or(DEFAULT_UPSTREAM_MAX_H2_STREAMS)
                .max(1);
            peer.options.h2_stream_window_size = Some(
                route
                    .upstream
                    .h2_stream_window_size
                    .unwrap_or(DEFAULT_UPSTREAM_H2_STREAM_WINDOW),
            );
            peer.options.h2_connection_window_size = Some(
                route
                    .upstream
                    .h2_connection_window_size
                    .unwrap_or(DEFAULT_UPSTREAM_H2_CONN_WINDOW),
            );
            peer.options.h2_ping_interval = timeouts
                .upstream_h2_ping_interval_secs
                .filter(|&s| s > 0)
                .map(Duration::from_secs);
        }

        Ok(Box::new(peer))
    }

    /// Modify request headers before sending to upstream
    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<(), Box<pingora::Error>> {
        if let Some(route) = self.matched_route(ctx) {
            // Apply path/query rewrite only when configured
            if route.rewrite_regex.is_some() || route.rewrite_query_regex.is_some() {
                if let Some(new_uri) = Self::rewrite_uri(&upstream_request.uri, route)? {
                    upstream_request.set_uri(new_uri);
                }
            }

            if let Some(parsed) = &route.parsed_upstream {
                if let Some(host_hdr) = &parsed.host_header {
                    upstream_request
                        .insert_header("Host", host_hdr.clone())
                        .map_err(|e| {
                            error!("Failed to set Host header: {}", e);
                            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                        })?;
                }

                if let Some(upstream_path) = &parsed.base_path {
                    let original_uri = &upstream_request.uri;
                    let original_path = original_uri.path();
                    let original_query = original_uri.query();

                    let new_path = if original_path == "/" {
                        upstream_path.as_str().to_string()
                    } else {
                        format!("{}{}", upstream_path.trim_end_matches('/'), original_path)
                    };

                    let path_and_query = if let Some(query) = original_query {
                        format!("{}?{}", new_path, query)
                    } else {
                        new_path
                    };

                    debug!(
                        "Rewriting URI path from {} to {}",
                        original_path, path_and_query
                    );

                    let new_uri = http::uri::Uri::builder()
                        .path_and_query(path_and_query.as_str())
                        .build()
                        .map_err(|e| {
                            error!("Failed to build new URI: {}", e);
                            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                        })?;

                    upstream_request.set_uri(new_uri);
                }
            } else if let Ok(parsed) = Url::parse(&route.upstream.url) {
                if let Some(host) = parsed.host_str() {
                    let host_value = if let Some(port) = parsed.port() {
                        format!("{}:{}", host, port)
                    } else {
                        host.to_string()
                    };

                    upstream_request
                        .insert_header("Host", &host_value)
                        .map_err(|e| {
                            error!("Failed to set Host header: {}", e);
                            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                        })?;

                    debug!("Set upstream Host header to: {}", host_value);
                }

                let upstream_path = parsed.path();
                if !upstream_path.is_empty() && upstream_path != "/" {
                    let original_uri = &upstream_request.uri;
                    let original_path = original_uri.path();
                    let original_query = original_uri.query();

                    let new_path = if original_path == "/" {
                        upstream_path.to_string()
                    } else {
                        format!("{}{}", upstream_path.trim_end_matches('/'), original_path)
                    };

                    let path_and_query = if let Some(query) = original_query {
                        format!("{}?{}", new_path, query)
                    } else {
                        new_path
                    };

                    debug!(
                        "Rewriting URI path from {} to {}",
                        original_path, path_and_query
                    );

                    let new_uri = http::uri::Uri::builder()
                        .path_and_query(path_and_query.as_str())
                        .build()
                        .map_err(|e| {
                            error!("Failed to build new URI: {}", e);
                            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                        })?;

                    upstream_request.set_uri(new_uri);
                }
            }

            // Apply custom headers from route configuration
            if !route.compiled_headers.is_empty() {
                let mut original_host_cache: Option<Option<&str>> = None;
                for header in &route.compiled_headers {
                    match &header.value {
                        CompiledHeaderValue::Static(hv) => {
                            upstream_request
                                .insert_header(header.name.clone(), hv.clone())
                                .map_err(|e| {
                                    error!("Failed to insert header '{}': {}", header.name, e);
                                    pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                                })?;
                        }
                        CompiledHeaderValue::Dynamic(template) => {
                            let host = *original_host_cache
                                .get_or_insert_with(|| Self::original_host(session.req_header()));
                            let expanded_value = Self::expand_header_value(template, host);
                            let header_value =
                                http::header::HeaderValue::from_bytes(expanded_value.as_bytes())
                                    .map_err(|e| {
                                        error!("Invalid header value for '{}': {}", header.name, e);
                                        pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                                    })?;
                            upstream_request
                                .insert_header(header.name.clone(), header_value)
                                .map_err(|e| {
                                    error!("Failed to insert header '{}': {}", header.name, e);
                                    pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                                })?;
                        }
                    }
                }
            } else if !route.headers.is_empty() {
                let original_host = Self::original_host(session.req_header());
                for (key, value) in &route.headers {
                    let expanded_value = Self::expand_header_value(value, original_host);

                    let header_name =
                        http::header::HeaderName::from_bytes(key.as_bytes()).map_err(|e| {
                            error!("Invalid header name '{}': {}", key, e);
                            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                        })?;
                    let header_value =
                        http::header::HeaderValue::from_bytes(expanded_value.as_bytes()).map_err(
                            |e| {
                                error!("Invalid header value for '{}': {}", key, e);
                                pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                            },
                        )?;

                    upstream_request
                        .insert_header(header_name, header_value)
                        .map_err(|e| {
                            error!("Failed to insert header '{}': {}", key, e);
                            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                        })?;
                    debug!("Set custom header: {} = {}", key, expanded_value);
                }
            }
        }

        // For WebSocket, ensure proper upgrade headers
        if ctx.is_websocket {
            debug!("WebSocket request, preserving upgrade headers");
            if !upstream_request.headers.contains_key("Upgrade") {
                debug!("Adding missing Upgrade headers for WebSocket");
                upstream_request
                    .insert_header("Connection", "Upgrade")
                    .map_err(|e| {
                        error!("Failed to set Connection header: {}", e);
                        pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                    })?;
                upstream_request
                    .insert_header("Upgrade", "websocket")
                    .map_err(|e| {
                        error!("Failed to set Upgrade header: {}", e);
                        pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                    })?;
            }

            let ws_headers = [
                "Sec-WebSocket-Key",
                "Sec-WebSocket-Version",
                "Sec-WebSocket-Extensions",
                "Sec-WebSocket-Protocol",
            ];
            for header in ws_headers {
                if !upstream_request.headers.contains_key(header) {
                    if let Some(value) = session.req_header().headers.get(header) {
                        debug!("Copying header {} for WebSocket", header);
                        upstream_request.insert_header(header, value).map_err(|e| {
                            error!("Failed to copy header {}: {}", header, e);
                            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                        })?;
                    }
                }
            }

            debug!(
                "Upstream Headers for WebSocket: {:?}",
                upstream_request.headers
            );
        }

        if ctx.is_http2_upstream {
            debug!("HTTP/2 upstream request, preserving protocol-specific headers");
            let is_grpc_content = session
                .req_header()
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("application/grpc"));
            if is_grpc_content && !upstream_request.headers.contains_key("te") {
                let _ = upstream_request.insert_header("te", "trailers");
            }
        }

        // Add X-Forwarded-For and X-Real-IP headers without allocating an intermediate String
        if let Some(client_addr) = session.client_addr() {
            if let Some(ip) = client_addr.as_inet() {
                let mut ip_buf = [0u8; 64];
                let ip_len = {
                    use std::io::Write;
                    let mut cursor = std::io::Cursor::new(&mut ip_buf[..]);
                    let _ = write!(cursor, "{}", ip.ip());
                    cursor.position() as usize
                };
                if let Ok(ip_hv) = http::HeaderValue::from_bytes(&ip_buf[..ip_len]) {
                    let is_loopback = ip.ip().is_loopback();
                    let has_real_ip = session.req_header().headers.get("X-Real-IP").is_some();
                    if !(is_loopback && has_real_ip) {
                        let _ = upstream_request.insert_header("X-Real-IP", ip_hv.clone());
                    }

                    if let Some(existing_xff) = session.req_header().headers.get("X-Forwarded-For")
                    {
                        if let Ok(xff_str) = existing_xff.to_str() {
                            if !is_loopback {
                                let ip_str =
                                    std::str::from_utf8(&ip_buf[..ip_len]).unwrap_or("");
                                let new_xff = format!("{}, {}", xff_str, ip_str);
                                let _ =
                                    upstream_request.insert_header("X-Forwarded-For", new_xff);
                            } else {
                                let _ = upstream_request
                                    .insert_header("X-Forwarded-For", existing_xff);
                            }
                        }
                    } else {
                        let _ = upstream_request.insert_header("X-Forwarded-For", ip_hv);
                    }
                }
            }
        }

        Ok(())
    }

    /// Modify response headers from upstream before sending to downstream
    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut pingora::http::ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<(), Box<pingora::Error>> {
        if let Some(route) = self.matched_route(ctx) {
            if !route.compiled_hide_headers.is_empty() {
                for header_name in &route.compiled_hide_headers {
                    upstream_response.remove_header(header_name);
                }
            } else {
                for header_name in &route.hide_headers {
                    upstream_response.remove_header(header_name);
                    debug!("Removed response header: {}", header_name);
                }
            }
        }

        // Advertise HTTP/3 support via pre-cached Alt-Svc header if enabled
        if let Some(alt_svc) = &self.alt_svc_header {
            let _ = upstream_response.insert_header("alt-svc", alt_svc.clone());
        }

        Ok(())
    }

    /// Log when request completes
    async fn logging(
        &self,
        session: &mut Session,
        _e: Option<&pingora::Error>,
        ctx: &mut Self::CTX,
    ) {
        if log::log_enabled!(log::Level::Info) {
            let req_header = session.req_header();
            let response_code = session.response_written().map(|r| r.status.as_u16());

            let upstream_info = self
                .matched_route(ctx)
                .map(|r| r.upstream.url.as_str())
                .unwrap_or("unknown");

            info!(
                "{} {} -> {} (upstream: {})",
                req_header.method,
                req_header.uri,
                response_code.unwrap_or(0),
                upstream_info
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RewriteConfig, UpstreamConfig};
    use pingora::upstreams::peer::Peer;

    #[test]
    fn test_rewrite_uri() {
        let pattern = "^/api/(.*)$";
        let regex = regex::Regex::new(pattern).unwrap();

        let route = RouteConfig {
            hosts: None,
            path_prefix: None,
            upstream: UpstreamConfig {
                url: "http://localhost".to_string(),
                protocol: Protocol::Http,
                max_h2_streams: None,
                h2_stream_window_size: None,
                h2_connection_window_size: None,
            },
            headers: Default::default(),
            hide_headers: Default::default(),
            force_https_redirect: None,
            rewrite: Some(RewriteConfig {
                pattern: pattern.to_string(),
                to: "/v1/$1".to_string(),
            }),
            rewrite_regex: Some(regex),
            rewrite_query: None,
            rewrite_query_regex: None,
            parsed_upstream: None,
            compiled_headers: Vec::new(),
            compiled_hide_headers: Vec::new(),
        };

        // Test match
        let uri = "/api/users".parse::<http::Uri>().unwrap();
        let new_uri = ProxyService::rewrite_uri(&uri, &route).unwrap();
        assert!(new_uri.is_some());
        assert_eq!(new_uri.unwrap().path(), "/v1/users");

        // Test no match
        let uri = "/other/users".parse::<http::Uri>().unwrap();
        let new_uri = ProxyService::rewrite_uri(&uri, &route).unwrap();
        assert!(new_uri.is_none());

        // Test query preservation
        let uri = "/api/users?query=1".parse::<http::Uri>().unwrap();
        let new_uri = ProxyService::rewrite_uri(&uri, &route).unwrap();
        assert!(new_uri.is_some());
        let u = new_uri.unwrap();
        assert_eq!(u.path(), "/v1/users");
        assert_eq!(u.query(), Some("query=1"));

        // Test empty query preservation
        let uri = "/api/users?".parse::<http::Uri>().unwrap();
        let new_uri = ProxyService::rewrite_uri(&uri, &route).unwrap();
        assert!(new_uri.is_some());
        let u = new_uri.unwrap();
        assert_eq!(u.path(), "/v1/users");
        assert_eq!(u.query(), Some(""));

        // Test query rewrite
        let mut route_q = route.clone();
        let q_pattern = "^(.*)scope=repository%3A(.*)$";
        route_q.rewrite_query = Some(RewriteConfig {
            pattern: q_pattern.to_string(),
            to: "${1}scope=repository%3Adocker-io%2F${2}".to_string(),
        });
        route_q.rewrite_query_regex = Some(regex::Regex::new(q_pattern).unwrap());

        let uri = "/service/token?scope=repository%3Aimage"
            .parse::<http::Uri>()
            .unwrap();
        let new_uri = ProxyService::rewrite_uri(&uri, &route_q).unwrap();
        assert!(new_uri.is_some());
        let u = new_uri.unwrap();
        assert_eq!(u.query(), Some("scope=repository%3Adocker-io%2Fimage"));
    }

    #[test]
    fn test_expand_header_value() {
        assert_eq!(
            ProxyService::expand_header_value("$host", Some("example.com")),
            "example.com"
        );
        assert_eq!(
            ProxyService::expand_header_value("https://$http_host/api", Some("example.com:8443")),
            "https://example.com:8443/api"
        );
        assert_eq!(ProxyService::expand_header_value("$host", None), "");
    }

    #[test]
    fn test_request_hosts_inline_and_overflow() {
        let mut hosts = RequestHosts::new();
        hosts.push("a.local");
        hosts.push("b.local");
        assert_eq!(&*hosts, &["a.local", "b.local"]);
        hosts.push("c.local");
        hosts.push("d.local");
        hosts.push("e.local");
        assert_eq!(
            &*hosts,
            &["a.local", "b.local", "c.local", "d.local", "e.local"]
        );
    }

    #[test]
    fn test_ipv6_upstream_peer_and_fallback_do_not_panic() {
        let mut route = RouteConfig {
            hosts: None,
            path_prefix: None,
            upstream: UpstreamConfig {
                url: "http://[::1]:18080/api".to_string(),
                protocol: Protocol::Http,
            },
            headers: Default::default(),
            hide_headers: Default::default(),
            force_https_redirect: None,
            rewrite: None,
            rewrite_regex: None,
            rewrite_query: None,
            rewrite_query_regex: None,
            parsed_upstream: None,
            compiled_headers: Vec::new(),
            compiled_hide_headers: Vec::new(),
        };

        // Fallback parse_upstream path (parsed_upstream = None)
        let (host, port, use_tls) = ProxyService::parse_upstream(&route).unwrap();
        assert_eq!(host, "::1");
        assert_eq!(port, 18080);
        assert!(!use_tls);
        assert!(ProxyService::is_local_upstream(&host));
        assert!(ProxyService::is_local_upstream("[::1]"));
        let peer_fallback = HttpPeer::new((host.as_str(), port), use_tls, host.clone());
        assert_eq!(
            peer_fallback.address().to_string(),
            "[::1]:18080"
        );

        // Pre-parsed path (parsed_upstream = Some(...))
        route.prepare_caches();
        let parsed = route.parsed_upstream.as_ref().unwrap();
        assert!(parsed.is_local);
        let peer_preparsed = HttpPeer::new(
            (parsed.host.as_str(), parsed.port),
            parsed.use_tls,
            parsed.host.clone(),
        );
        assert_eq!(
            peer_preparsed.address().to_string(),
            "[::1]:18080"
        );
    }
}
