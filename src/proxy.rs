use async_trait::async_trait;
use bytes::Bytes;
use log::{debug, error, info, warn};
use pingora::http::RequestHeader;
use pingora::prelude::*;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, oneshot};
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
    h2_pool: Arc<UpstreamH2Pool>,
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
            h2_pool: Arc::new(UpstreamH2Pool::new()),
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
            h2_pool: Arc::new(UpstreamH2Pool::new()),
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

        if let Some((idx, route)) = matched {
            ctx.route_index = Some(idx);

            if session.downstream_session.is_http2() {
                let req_header = session.req_header();
                let is_websocket = req_header
                    .headers
                    .get("upgrade")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                    || route.upstream.protocol.is_websocket();
                let is_http2_upstream = Self::should_use_h2_upstream(req_header, route);

                if is_http2_upstream && !is_websocket {
                    ctx.is_websocket = false;
                    ctx.is_http2_upstream = true;
                    self.handle_h2_bidi_proxy(session, idx).await?;
                    return Ok(true);
                }
            }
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

        // Use HTTP/2 upstream for explicit h2/h2c/grpc protocols, or detected gRPC over HTTPS.
        // Do not force cleartext h2c onto `protocol: http` backends when receiving gRPC content types.
        let is_http2_upstream = Self::should_use_h2_upstream(req_header, route);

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

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct H2PoolKey {
    host: String,
    port: u16,
    use_tls: bool,
    max_h2_streams: usize,
    stream_window: u32,
    conn_window: u32,
    ping_interval_secs: u64,
    idle_timeout_secs: u64,
}

#[derive(Clone, Debug)]
struct H2ConnectSpec {
    key: H2PoolKey,
    connect_timeout: Option<Duration>,
    total_connect_timeout: Option<Duration>,
}

struct PooledH2Conn {
    sender: h2::client::SendRequest<Bytes>,
    active_streams: Arc<AtomicUsize>,
    max_streams: usize,
    alive: Arc<AtomicBool>,
    last_used_ms: Arc<AtomicU64>,
}

impl PooledH2Conn {
    #[inline]
    fn now_epoch_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    #[inline]
    fn touch(&self) {
        self.last_used_ms
            .store(Self::now_epoch_ms(), Ordering::Relaxed);
    }

    fn try_reserve_stream(self: &Arc<Self>) -> Option<ActiveStreamGuard> {
        let limit = self
            .max_streams
            .min(self.sender.current_max_send_streams());
        if limit == 0 {
            return None;
        }
        let mut cur = self.active_streams.load(Ordering::Acquire);
        loop {
            if !self.alive.load(Ordering::Acquire) || cur >= limit {
                return None;
            }
            match self.active_streams.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.touch();
                    return Some(ActiveStreamGuard {
                        conn: Arc::clone(self),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

struct ActiveStreamGuard {
    conn: Arc<PooledH2Conn>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.conn.active_streams.fetch_sub(1, Ordering::AcqRel);
        self.conn.touch();
    }
}

struct H2EndpointPool {
    conns: Mutex<Vec<Arc<PooledH2Conn>>>,
    rr: AtomicUsize,
    create_locks: [tokio::sync::Mutex<()>; 8],
    create_rr: AtomicUsize,
}

impl H2EndpointPool {
    fn new() -> Self {
        Self {
            conns: Mutex::new(Vec::new()),
            rr: AtomicUsize::new(0),
            create_locks: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            create_rr: AtomicUsize::new(0),
        }
    }

    fn try_reserve_existing(
        &self,
    ) -> Option<(ActiveStreamGuard, h2::client::SendRequest<Bytes>)> {
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        conns.retain(|c| c.alive.load(Ordering::Acquire));
        let len = conns.len();
        if len == 0 {
            return None;
        }
        let start = self.rr.fetch_add(1, Ordering::Relaxed) % len;
        let mut best_idx: Option<usize> = None;
        let mut best_active = usize::MAX;
        for offset in 0..len {
            let idx = (start + offset) % len;
            let c = &conns[idx];
            if !c.alive.load(Ordering::Acquire) {
                continue;
            }
            let active = c.active_streams.load(Ordering::Acquire);
            let limit = c
                .max_streams
                .min(c.sender.current_max_send_streams());
            if active < limit && active < best_active {
                best_active = active;
                best_idx = Some(idx);
                if active == 0 {
                    break;
                }
            }
        }

        if let Some(idx) = best_idx {
            if let Some(guard) = conns[idx].try_reserve_stream() {
                let sender = conns[idx].sender.clone();
                return Some((guard, sender));
            }
        }

        for offset in 0..len {
            let idx = (start + offset) % len;
            if let Some(guard) = conns[idx].try_reserve_stream() {
                let sender = conns[idx].sender.clone();
                return Some((guard, sender));
            }
        }
        None
    }

    async fn acquire(
        &self,
        spec: &H2ConnectSpec,
    ) -> Result<(ActiveStreamGuard, h2::client::SendRequest<Bytes>), Box<pingora::Error>> {
        while let Some((guard, mut sender)) = self.try_reserve_existing() {
            match std::future::poll_fn(|cx| sender.poll_ready(cx)).await {
                Ok(()) => return Ok((guard, sender)),
                Err(e) => {
                    debug!(
                        "Evicting stale upstream H2 connection to {}:{}: {}",
                        spec.key.host, spec.key.port, e
                    );
                    guard.conn.alive.store(false, Ordering::Release);
                    drop(guard);
                }
            }
        }

        let lock_idx = self.create_rr.fetch_add(1, Ordering::Relaxed) % self.create_locks.len();
        let _create_guard = self.create_locks[lock_idx].lock().await;

        while let Some((guard, mut sender)) = self.try_reserve_existing() {
            match std::future::poll_fn(|cx| sender.poll_ready(cx)).await {
                Ok(()) => return Ok((guard, sender)),
                Err(_) => {
                    guard.conn.alive.store(false, Ordering::Release);
                    drop(guard);
                }
            }
        }

        let (conn_arc, mut sender) = connect_new_h2_conn(spec).await?;
        let guard = ActiveStreamGuard {
            conn: Arc::clone(&conn_arc),
        };
        {
            let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            conns.retain(|c| c.alive.load(Ordering::Acquire));
            conns.push(conn_arc);
        }
        drop(_create_guard);

        if let Err(e) = std::future::poll_fn(|cx| sender.poll_ready(cx)).await {
            guard.conn.alive.store(false, Ordering::Release);
            error!(
                "Newly connected upstream H2 stream to {}:{} not ready: {}",
                spec.key.host, spec.key.port, e
            );
            return Err(pingora::Error::new(pingora::ErrorType::ConnectError));
        }

        Ok((guard, sender))
    }
}

struct UpstreamH2Pool {
    endpoints: RwLock<HashMap<H2PoolKey, Arc<H2EndpointPool>>>,
}

impl UpstreamH2Pool {
    fn new() -> Self {
        Self {
            endpoints: RwLock::new(HashMap::new()),
        }
    }

    fn endpoint(&self, key: &H2PoolKey) -> Arc<H2EndpointPool> {
        {
            let map = self.endpoints.read().unwrap_or_else(|e| e.into_inner());
            if let Some(ep) = map.get(key) {
                return Arc::clone(ep);
            }
        }
        let mut map = self.endpoints.write().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(H2EndpointPool::new())),
        )
    }

    async fn acquire_and_send(
        &self,
        spec: &H2ConnectSpec,
        req: http::Request<()>,
        end_of_stream: bool,
    ) -> Result<
        (
            ActiveStreamGuard,
            h2::client::ResponseFuture,
            h2::SendStream<Bytes>,
        ),
        Box<pingora::Error>,
    > {
        let ep = self.endpoint(&spec.key);
        let (guard, mut sender) = ep.acquire(spec).await?;
        let retry_req = req.clone();
        match sender.send_request(req, end_of_stream) {
            Ok((resp_fut, send_stream)) => Ok((guard, resp_fut, send_stream)),
            Err(e) => {
                debug!(
                    "Upstream H2 send_request failed on {}:{}, retrying fresh connection: {}",
                    spec.key.host, spec.key.port, e
                );
                guard.conn.alive.store(false, Ordering::Release);
                drop(guard);

                let (guard2, mut sender2) = ep.acquire(spec).await?;
                match sender2.send_request(retry_req, end_of_stream) {
                    Ok((resp_fut, send_stream)) => Ok((guard2, resp_fut, send_stream)),
                    Err(e2) => {
                        guard2.conn.alive.store(false, Ordering::Release);
                        error!(
                            "Upstream H2 send_request retry failed on {}:{}: {}",
                            spec.key.host, spec.key.port, e2
                        );
                        Err(pingora::Error::new(pingora::ErrorType::ConnectError))
                    }
                }
            }
        }
    }
}

fn build_upstream_tls_connector() -> Result<boring::ssl::SslConnector, Box<pingora::Error>> {
    let mut builder =
        boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).map_err(|e| {
            error!("Failed to initialize BoringSSL upstream connector: {}", e);
            pingora::Error::new(pingora::ErrorType::InternalError)
        })?;
    if let Some(ca_file) = std::env::var_os("SSL_CERT_FILE") {
        let _ = builder.set_ca_file(ca_file);
    } else {
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
        ] {
            if std::path::Path::new(path).exists() {
                let _ = builder.set_ca_file(path);
                break;
            }
        }
    }
    let _ = builder.set_default_verify_paths();
    Ok(builder.build())
}

async fn connect_new_h2_conn(
    spec: &H2ConnectSpec,
) -> Result<(Arc<PooledH2Conn>, h2::client::SendRequest<Bytes>), Box<pingora::Error>> {
    let total_fut = async {
        let tcp_fut = tokio::net::TcpStream::connect((spec.key.host.as_str(), spec.key.port));
        let tcp = match spec.connect_timeout {
            Some(t) => tokio::time::timeout(t, tcp_fut)
                .await
                .map_err(|_| pingora::Error::new(pingora::ErrorType::ConnectTimedout))?
                .map_err(|e| {
                    debug!(
                        "Upstream TCP connect failed to {}:{}: {}",
                        spec.key.host, spec.key.port, e
                    );
                    pingora::Error::new(pingora::ErrorType::ConnectError)
                })?,
            None => tcp_fut.await.map_err(|e| {
                debug!(
                    "Upstream TCP connect failed to {}:{}: {}",
                    spec.key.host, spec.key.port, e
                );
                pingora::Error::new(pingora::ErrorType::ConnectError)
            })?,
        };
        let _ = tcp.set_nodelay(true);

        let mut builder = h2::client::Builder::new();
        builder
            .enable_push(false)
            .initial_max_send_streams(spec.key.max_h2_streams)
            .max_concurrent_streams(1)
            .max_frame_size(64 * 1024)
            .initial_window_size(spec.key.stream_window)
            .initial_connection_window_size(spec.key.conn_window);

        let alive = Arc::new(AtomicBool::new(true));
        let active_streams = Arc::new(AtomicUsize::new(1));
        let last_used_ms = Arc::new(AtomicU64::new(PooledH2Conn::now_epoch_ms()));

        if spec.key.use_tls {
            let connector = build_upstream_tls_connector()?;
            let mut conf = connector.configure().map_err(|e| {
                error!("Failed to configure upstream TLS session: {}", e);
                pingora::Error::new(pingora::ErrorType::InternalError)
            })?;
            conf.set_alpn_protos(b"\x02h2").map_err(|e| {
                error!("Failed to set H2 ALPN on upstream TLS session: {}", e);
                pingora::Error::new(pingora::ErrorType::InternalError)
            })?;
            conf.set_verify(boring::ssl::SslVerifyMode::PEER);
            let normalized_host = spec
                .key
                .host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&spec.key.host);
            if let Ok(ip) = normalized_host.parse::<std::net::IpAddr>() {
                conf.set_use_server_name_indication(false);
                conf.set_verify_hostname(false);
                let _ = conf.param_mut().set_ip(ip);
            }
            let tls_stream = tokio_boring::connect(conf, &spec.key.host, tcp)
                .await
                .map_err(|e| {
                    error!(
                        "Upstream TLS handshake failed to {}:{}: {}",
                        spec.key.host, spec.key.port, e
                    );
                    pingora::Error::new(pingora::ErrorType::TLSHandshakeFailure)
                })?;

            let (sender, conn) = builder.handshake(tls_stream).await.map_err(|e| {
                error!(
                    "Upstream H2 TLS handshake failed to {}:{}: {}",
                    spec.key.host, spec.key.port, e
                );
                pingora::Error::new(pingora::ErrorType::HandshakeError)
            })?;
            let conn_max = conn.max_concurrent_send_streams();
            tokio::spawn(drive_h2_upstream_conn(
                conn,
                Arc::clone(&alive),
                Arc::clone(&active_streams),
                Arc::clone(&last_used_ms),
                spec.key.ping_interval_secs,
                spec.key.idle_timeout_secs,
            ));
            let conn_arc = Arc::new(PooledH2Conn {
                sender: sender.clone(),
                active_streams,
                max_streams: spec.key.max_h2_streams.min(conn_max).max(1),
                alive,
                last_used_ms,
            });
            Ok((conn_arc, sender))
        } else {
            let (sender, conn) = builder.handshake(tcp).await.map_err(|e| {
                error!(
                    "Upstream H2c handshake failed to {}:{}: {}",
                    spec.key.host, spec.key.port, e
                );
                pingora::Error::new(pingora::ErrorType::HandshakeError)
            })?;
            let conn_max = conn.max_concurrent_send_streams();
            tokio::spawn(drive_h2_upstream_conn(
                conn,
                Arc::clone(&alive),
                Arc::clone(&active_streams),
                Arc::clone(&last_used_ms),
                spec.key.ping_interval_secs,
                spec.key.idle_timeout_secs,
            ));
            let conn_arc = Arc::new(PooledH2Conn {
                sender: sender.clone(),
                active_streams,
                max_streams: spec.key.max_h2_streams.min(conn_max).max(1),
                alive,
                last_used_ms,
            });
            Ok((conn_arc, sender))
        }
    };

    match spec.total_connect_timeout {
        Some(t) => tokio::time::timeout(t, total_fut)
            .await
            .map_err(|_| pingora::Error::new(pingora::ErrorType::ConnectTimedout))?,
        None => total_fut.await,
    }
}

async fn drive_h2_upstream_conn<S>(
    mut conn: h2::client::Connection<S>,
    alive: Arc<AtomicBool>,
    active_streams: Arc<AtomicUsize>,
    last_used_ms: Arc<AtomicU64>,
    ping_interval_secs: u64,
    idle_timeout_secs: u64,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let dropped = Arc::new(AtomicBool::new(false));
    let ping_rx = if ping_interval_secs > 0 {
        if let Some(mut pp) = conn.ping_pong() {
            let (tx, rx) = oneshot::channel::<()>();
            let dropped2 = Arc::clone(&dropped);
            let interval = Duration::from_secs(ping_interval_secs);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    if dropped2.load(Ordering::Acquire) {
                        break;
                    }
                    match tokio::time::timeout(Duration::from_secs(5), pp.ping(h2::Ping::opaque()))
                        .await
                    {
                        Ok(Ok(_)) => {}
                        _ => {
                            let _ = tx.send(());
                            break;
                        }
                    }
                }
            });
            Some(rx)
        } else {
            None
        }
    } else {
        None
    };

    let idle_timeout_ms = idle_timeout_secs.saturating_mul(1000);
    let tick_dur = if idle_timeout_ms > 0 {
        Duration::from_millis(idle_timeout_ms.clamp(500, 5000))
    } else {
        Duration::from_secs(3600)
    };
    let mut idle_tick = tokio::time::interval(tick_dur);
    idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume initial immediate tick
    idle_tick.tick().await;

    let mut ping_rx = ping_rx;
    loop {
        let wait_ping = async {
            match ping_rx.as_mut() {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            res = &mut conn => {
                if let Err(e) = res {
                    debug!("Upstream H2 connection closed with error: {}", e);
                }
                alive.store(false, Ordering::Release);
                break;
            }
            _ = wait_ping => {
                warn!("Upstream H2 PING timeout/error, closing pooled connection");
                alive.store(false, Ordering::Release);
                break;
            }
            _ = idle_tick.tick(), if idle_timeout_ms > 0 => {
                let elapsed = PooledH2Conn::now_epoch_ms()
                    .saturating_sub(last_used_ms.load(Ordering::Relaxed));
                if elapsed >= idle_timeout_ms && active_streams.load(Ordering::Acquire) == 0 {
                    if active_streams
                        .compare_exchange(0, usize::MAX, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        alive.store(false, Ordering::Release);
                        break;
                    }
                }
            }
        }
    }

    dropped.store(true, Ordering::Release);
    alive.store(false, Ordering::Release);
}

enum ReqForwardOutcome {
    HalfClosed,
    UpstreamWriteClosed,
    DownstreamAborted,
}

async fn forward_h2_req_to_upstream(
    v2: &mut pingora::protocols::http::v2::server::HttpSession,
    upstream_send: &mut h2::SendStream<Bytes>,
    pending_chunk: &mut Option<Bytes>,
) -> ReqForwardOutcome {
    loop {
        if let Some(chunk) = pending_chunk.as_mut() {
            if chunk.is_empty() {
                *pending_chunk = None;
                continue;
            }
            let want = chunk.len();
            upstream_send.reserve_capacity(want);
            let event = std::future::poll_fn(|cx| {
                if let std::task::Poll::Ready(_) = upstream_send.poll_reset(cx) {
                    return std::task::Poll::Ready(CapOrReset::Reset);
                }
                match upstream_send.poll_capacity(cx) {
                    std::task::Poll::Ready(cap) => std::task::Poll::Ready(CapOrReset::Cap(cap)),
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            })
            .await;
            match event {
                CapOrReset::Reset => {
                    debug!("Upstream H2 send stream reset during capacity wait");
                    return ReqForwardOutcome::UpstreamWriteClosed;
                }
                CapOrReset::Cap(Some(Ok(cap))) if cap > 0 => {
                    let to_send = chunk.split_to(want.min(cap));
                    let remove = chunk.is_empty();
                    if let Err(e) = upstream_send.send_data(to_send, false) {
                        debug!("Upstream H2 send_data error: {}", e);
                        return ReqForwardOutcome::UpstreamWriteClosed;
                    }
                    if remove {
                        *pending_chunk = None;
                    }
                }
                CapOrReset::Cap(Some(Ok(_))) => {}
                CapOrReset::Cap(Some(Err(e))) => {
                    debug!("Upstream H2 poll_capacity error: {}", e);
                    return ReqForwardOutcome::UpstreamWriteClosed;
                }
                CapOrReset::Cap(None) => {
                    debug!("Upstream H2 send stream closed");
                    return ReqForwardOutcome::UpstreamWriteClosed;
                }
            }
            continue;
        }

        let body_res = tokio::select! {
            biased;
            reset_res = std::future::poll_fn(|cx| upstream_send.poll_reset(cx)) => {
                debug!("Upstream H2 send stream reset while awaiting downstream body: {:?}", reset_res);
                return ReqForwardOutcome::UpstreamWriteClosed;
            }
            res = v2.read_body_bytes() => res,
        };

        match body_res {
            Ok(Some(bytes)) => {
                if !bytes.is_empty() {
                    *pending_chunk = Some(bytes);
                }
            }
            Ok(None) => {
                let _ = upstream_send.send_data(Bytes::new(), true);
                return ReqForwardOutcome::HalfClosed;
            }
            Err(e) => {
                debug!("Downstream H2 read_body_bytes error: {}", e);
                upstream_send.send_reset(h2::Reason::CANCEL);
                return ReqForwardOutcome::DownstreamAborted;
            }
        }
    }
}

enum CapOrReset {
    Reset,
    Cap(Option<Result<usize, h2::Error>>),
}

async fn write_h2_downstream_chunk(
    downstream_send: &mut h2::SendStream<Bytes>,
    mut chunk: Bytes,
    write_timeout: Option<Duration>,
) -> bool {
    let deadline = write_timeout.map(|d| tokio::time::Instant::now() + d);
    while !chunk.is_empty() {
        downstream_send.reserve_capacity(chunk.len());
        let event_fut = std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(_) = downstream_send.poll_reset(cx) {
                return std::task::Poll::Ready(CapOrReset::Reset);
            }
            match downstream_send.poll_capacity(cx) {
                std::task::Poll::Ready(cap) => std::task::Poll::Ready(CapOrReset::Cap(cap)),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        });
        let event = match deadline {
            Some(dl) => {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(dl) => {
                        warn!("Downstream H2 write timeout");
                        return false;
                    }
                    ev = event_fut => ev,
                }
            }
            None => event_fut.await,
        };
        match event {
            CapOrReset::Reset => return false,
            CapOrReset::Cap(Some(Ok(cap))) if cap > 0 => {
                let to_send = chunk.split_to(chunk.len().min(cap));
                if downstream_send.send_data(to_send, false).is_err() {
                    return false;
                }
            }
            CapOrReset::Cap(Some(Ok(_))) => continue,
            CapOrReset::Cap(_) => return false,
        }
    }
    true
}

async fn read_upstream_h2_chunk(
    recv_body: &mut h2::RecvStream,
    downstream_send: &mut h2::SendStream<Bytes>,
    read_timeout: Option<Duration>,
) -> Result<Option<Bytes>, ()> {
    let reset_fut = std::future::poll_fn(|cx| downstream_send.poll_reset(cx));
    let data_fut = recv_body.data();
    let res = match read_timeout {
        Some(t) => {
            tokio::select! {
                biased;
                _ = reset_fut => return Err(()),
                _ = tokio::time::sleep(t) => {
                    warn!("Upstream H2 read timeout");
                    return Err(());
                }
                r = data_fut => r,
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = reset_fut => return Err(()),
                r = data_fut => r,
            }
        }
    };
    match res {
        Some(Ok(chunk)) => Ok(Some(chunk)),
        Some(Err(e)) => {
            debug!("Upstream H2 response body read error: {}", e);
            Err(())
        }
        None => Ok(None),
    }
}

async fn forward_upstream_h2_resp_to_downstream(
    recv_body: &mut h2::RecvStream,
    downstream_send: &mut h2::SendStream<Bytes>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
) -> bool {
    loop {
        match read_upstream_h2_chunk(recv_body, downstream_send, read_timeout).await {
            Ok(Some(chunk)) => {
                let len = chunk.len();
                if len > 0 {
                    if !write_h2_downstream_chunk(downstream_send, chunk, write_timeout).await {
                        return false;
                    }
                    let _ = recv_body.flow_control().release_capacity(len);
                }
            }
            Ok(None) => break,
            Err(()) => {
                downstream_send.send_reset(h2::Reason::CANCEL);
                return false;
            }
        }
    }

    let trailers_fut = recv_body.trailers();
    let reset_fut = std::future::poll_fn(|cx| downstream_send.poll_reset(cx));
    let trailers_res = match read_timeout {
        Some(t) => {
            tokio::select! {
                biased;
                _ = reset_fut => return false,
                _ = tokio::time::sleep(t) => {
                    warn!("Upstream H2 trailers read timeout");
                    downstream_send.send_reset(h2::Reason::CANCEL);
                    return false;
                }
                r = trailers_fut => r,
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = reset_fut => return false,
                r = trailers_fut => r,
            }
        }
    };

    match trailers_res {
        Ok(Some(trailers)) if !trailers.is_empty() => {
            if let Err(e) = downstream_send.send_trailers(trailers) {
                debug!("Failed to write downstream H2 response trailers: {}", e);
                return false;
            }
            true
        }
        Ok(_) => {
            if let Err(e) = downstream_send.send_data(Bytes::new(), true) {
                debug!("Failed to finish downstream H2 response stream: {}", e);
                return false;
            }
            true
        }
        Err(e) => {
            debug!("Failed to read upstream H2 response trailers: {}", e);
            downstream_send.send_reset(h2::Reason::CANCEL);
            false
        }
    }
}

impl ProxyService {
    #[inline]
    fn should_use_h2_upstream(req_header: &RequestHeader, route: &RouteConfig) -> bool {
        if route.upstream.protocol.is_http2() {
            return true;
        }
        if matches!(route.upstream.protocol, Protocol::Https) {
            return req_header
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("application/grpc"));
        }
        false
    }

    #[inline]
    fn format_h2_authority(host_header: Option<String>, host: &str, port: u16) -> String {
        host_header.unwrap_or_else(|| {
            if host.contains(':') && !host.starts_with('[') {
                format!("[{}]:{}", host, port)
            } else {
                format!("{}:{}", host, port)
            }
        })
    }

    fn resolve_h2_upstream_parts(
        route: &RouteConfig,
    ) -> Result<(String, u16, bool, bool, Option<String>, Option<String>), Box<pingora::Error>>
    {
        if let Some(parsed) = &route.parsed_upstream {
            Ok((
                parsed.host.clone(),
                parsed.port,
                parsed.use_tls,
                parsed.is_local,
                parsed
                    .host_header
                    .as_ref()
                    .and_then(|hv| hv.to_str().ok())
                    .map(|s| s.to_string()),
                parsed.base_path.clone(),
            ))
        } else {
            let (h, p, tls) = Self::parse_upstream(route)?;
            let is_local = Self::is_local_upstream(&h);
            let parsed_url = Url::parse(&route.upstream.url).ok();
            let hh = parsed_url.as_ref().and_then(|u| {
                u.host_str().map(|hs| match u.port() {
                    Some(explicit_port) => format!("{}:{}", hs, explicit_port),
                    None => hs.to_string(),
                })
            });
            let bp = parsed_url.and_then(|u| {
                let up = u.path();
                if !up.is_empty() && up != "/" {
                    Some(up.to_string())
                } else {
                    None
                }
            });
            Ok((h, p, tls, is_local, hh, bp))
        }
    }

    fn build_h2_spec_and_request(
        &self,
        v2: &pingora::protocols::http::v2::server::HttpSession,
        route: &RouteConfig,
    ) -> Result<(H2ConnectSpec, http::Request<()>), Box<pingora::Error>> {
        let (host, port, use_tls, is_local, mut host_header, base_path) =
            Self::resolve_h2_upstream_parts(route)?;

        let req_header = v2.req_header();
        let rewritten_uri = if route.rewrite_regex.is_some() || route.rewrite_query_regex.is_some() {
            Self::rewrite_uri(&req_header.uri, route)?
        } else {
            None
        };
        let effective_uri = rewritten_uri.as_ref().unwrap_or(&req_header.uri);

        let path_and_query_str = if let Some(upstream_path) = base_path.as_deref() {
            let orig_path = effective_uri.path();
            let new_path = if orig_path == "/" {
                upstream_path.to_string()
            } else {
                format!("{}{}", upstream_path.trim_end_matches('/'), orig_path)
            };
            if let Some(query) = effective_uri.query() {
                format!("{}?{}", new_path, query)
            } else {
                new_path
            }
        } else {
            effective_uri
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/")
                .to_string()
        };

        let mut headers = http::HeaderMap::with_capacity(req_header.headers.len() + 4);
        for (name, val) in req_header.headers.iter() {
            let n = name.as_str();
            if n.starts_with(':')
                || n.eq_ignore_ascii_case("connection")
                || n.eq_ignore_ascii_case("keep-alive")
                || n.eq_ignore_ascii_case("transfer-encoding")
                || n.eq_ignore_ascii_case("upgrade")
                || n.eq_ignore_ascii_case("proxy-connection")
                || n.eq_ignore_ascii_case("host")
            {
                continue;
            }
            if n.eq_ignore_ascii_case("te") {
                if val
                    .to_str()
                    .map(|s| s.eq_ignore_ascii_case("trailers"))
                    .unwrap_or(false)
                {
                    headers.append(name.clone(), val.clone());
                }
                continue;
            }
            headers.append(name.clone(), val.clone());
        }

        if !route.compiled_headers.is_empty() {
            let mut original_host_cache: Option<Option<&str>> = None;
            for header in &route.compiled_headers {
                let hv = match &header.value {
                    CompiledHeaderValue::Static(hv) => hv.clone(),
                    CompiledHeaderValue::Dynamic(template) => {
                        let orig_host = *original_host_cache
                            .get_or_insert_with(|| Self::original_host(req_header));
                        let expanded = Self::expand_header_value(template, orig_host);
                        http::HeaderValue::from_bytes(expanded.as_bytes()).map_err(|e| {
                            error!("Invalid header value for '{}': {}", header.name, e);
                            pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                        })?
                    }
                };
                if header.name == http::header::HOST {
                    if let Ok(s) = hv.to_str() {
                        host_header = Some(s.to_string());
                    }
                } else {
                    headers.insert(header.name.clone(), hv);
                }
            }
        } else if !route.headers.is_empty() {
            let orig_host = Self::original_host(req_header);
            for (key, value) in &route.headers {
                let expanded = Self::expand_header_value(value, orig_host);
                let name = http::header::HeaderName::from_bytes(key.as_bytes()).map_err(|e| {
                    error!("Invalid header name '{}': {}", key, e);
                    pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                })?;
                let hv = http::HeaderValue::from_bytes(expanded.as_bytes()).map_err(|e| {
                    error!("Invalid header value for '{}': {}", key, e);
                    pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
                })?;
                if name == http::header::HOST {
                    host_header = Some(expanded);
                } else {
                    headers.insert(name, hv);
                }
            }
        }

        let is_grpc_content = headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/grpc"));
        if is_grpc_content && !headers.contains_key(http::header::TE) {
            headers.insert(http::header::TE, http::HeaderValue::from_static("trailers"));
        }

        if let Some(client_addr) = v2.client_addr() {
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
                    let has_real_ip = req_header.headers.get("X-Real-IP").is_some();
                    if !(is_loopback && has_real_ip) {
                        headers.insert(
                            http::header::HeaderName::from_static("x-real-ip"),
                            ip_hv.clone(),
                        );
                    }
                    if let Some(existing_xff) = req_header.headers.get("X-Forwarded-For") {
                        if let Ok(xff_str) = existing_xff.to_str() {
                            if !is_loopback {
                                let ip_str = std::str::from_utf8(&ip_buf[..ip_len]).unwrap_or("");
                                let new_xff = format!("{}, {}", xff_str, ip_str);
                                if let Ok(hv) = http::HeaderValue::from_str(&new_xff) {
                                    headers.insert(
                                        http::header::HeaderName::from_static("x-forwarded-for"),
                                        hv,
                                    );
                                }
                            } else {
                                headers.insert(
                                    http::header::HeaderName::from_static("x-forwarded-for"),
                                    existing_xff.clone(),
                                );
                            }
                        }
                    } else {
                        headers.insert(
                            http::header::HeaderName::from_static("x-forwarded-for"),
                            ip_hv,
                        );
                    }
                }
            }
        }

        let authority_str = Self::format_h2_authority(host_header, &host, port);
        let authority =
            http::uri::Authority::try_from(authority_str.as_str()).map_err(|e| {
                error!("Invalid upstream authority '{}': {}", authority_str, e);
                pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
            })?;
        if authority.as_str().contains('@') {
            return Err(pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader));
        }
        let scheme = if use_tls { "https" } else { "http" };
        let upstream_uri = http::uri::Builder::new()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(path_and_query_str.as_str())
            .build()
            .map_err(|e| {
                error!("Failed to build upstream H2 URI: {}", e);
                pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
            })?;

        let mut upstream_req = http::Request::builder()
            .method(req_header.method.clone())
            .uri(upstream_uri)
            .version(http::Version::HTTP_2)
            .body(())
            .map_err(|e| {
                error!("Failed to build upstream H2 request: {}", e);
                pingora::Error::new(pingora::ErrorType::InvalidHTTPHeader)
            })?;
        *upstream_req.headers_mut() = headers;

        let timeouts = &self.config.timeouts;
        let max_h2_streams = route
            .upstream
            .max_h2_streams
            .unwrap_or(DEFAULT_UPSTREAM_MAX_H2_STREAMS)
            .max(1);
        let stream_window = route
            .upstream
            .h2_stream_window_size
            .unwrap_or(DEFAULT_UPSTREAM_H2_STREAM_WINDOW)
            .max(1);
        let conn_window = route
            .upstream
            .h2_connection_window_size
            .unwrap_or(DEFAULT_UPSTREAM_H2_CONN_WINDOW)
            .max(1);
        let ping_interval_secs = timeouts.upstream_h2_ping_interval_secs.unwrap_or(0);
        let idle_timeout_secs = timeouts.upstream_idle_secs(is_local).unwrap_or(0);

        let spec = H2ConnectSpec {
            key: H2PoolKey {
                host,
                port,
                use_tls,
                max_h2_streams,
                stream_window,
                conn_window,
                ping_interval_secs,
                idle_timeout_secs,
            },
            connect_timeout: timeouts.upstream_connect_secs.map(Duration::from_secs),
            total_connect_timeout: timeouts.upstream_total_connect_secs.map(Duration::from_secs),
        };

        Ok((spec, upstream_req))
    }

    fn write_h2_bad_gateway(
        v2: &mut pingora::protocols::http::v2::server::HttpSession,
    ) -> Result<(), Box<pingora::Error>> {
        let mut hdr = pingora::http::ResponseHeader::build(502, Some(2))?;
        hdr.insert_header("content-type", "text/plain; charset=utf-8")?;
        v2.write_response_header(Box::new(hdr), true)
            .map_err(|e| e.into_down())
    }

    fn write_h2_gateway_timeout(
        v2: &mut pingora::protocols::http::v2::server::HttpSession,
    ) -> Result<(), Box<pingora::Error>> {
        let mut hdr = pingora::http::ResponseHeader::build(504, Some(2))?;
        hdr.insert_header("content-type", "text/plain; charset=utf-8")?;
        v2.write_response_header(Box::new(hdr), true)
            .map_err(|e| e.into_down())
    }

    async fn handle_h2_bidi_proxy(
        &self,
        session: &mut Session,
        route_idx: usize,
    ) -> Result<(), Box<pingora::Error>> {
        let route = &self.config.routes[route_idx];
        let pingora::protocols::http::server::Session::H2(v2) = &mut *session.downstream_session
        else {
            return Err(pingora::Error::new(pingora::ErrorType::InternalError));
        };

        let (spec, upstream_req) = self.build_h2_spec_and_request(v2, route)?;
        let req_empty = v2.is_body_empty();

        let (stream_guard, response_fut, mut upstream_send) = match self
            .h2_pool
            .acquire_and_send(&spec, upstream_req, req_empty)
            .await
        {
            Ok(parts) => parts,
            Err(_) => {
                return Self::write_h2_bad_gateway(v2);
            }
        };

        // Phase 1: concurrently stream request body frames while waiting for upstream response headers.
        // `pending_chunk` ensures full cancel-safety across the Phase 1 -> Phase 2 handoff.
        let mut pending_chunk: Option<Bytes> = None;
        let mut req_done = req_empty;
        let mut upstream_write_closed = false;
        let read_timeout = self.config.timeouts.upstream_read_secs.map(Duration::from_secs);

        enum Phase1Outcome {
            Response(Result<http::Response<h2::RecvStream>, h2::Error>),
            TimedOut,
            DownstreamAborted,
        }

        let phase1 = if req_done {
            match read_timeout {
                Some(t) => match tokio::time::timeout(t, response_fut).await {
                    Ok(res) => Phase1Outcome::Response(res),
                    Err(_) => Phase1Outcome::TimedOut,
                },
                None => Phase1Outcome::Response(response_fut.await),
            }
        } else {
            tokio::pin!(response_fut);
            let mut upload_fut = std::pin::pin!(forward_h2_req_to_upstream(
                v2,
                &mut upstream_send,
                &mut pending_chunk,
            ));
            let has_read_timeout = read_timeout.is_some();
            let header_sleep =
                tokio::time::sleep(read_timeout.unwrap_or_else(|| Duration::from_secs(3600)));
            tokio::pin!(header_sleep);
            loop {
                tokio::select! {
                    biased;
                    res = &mut response_fut => break Phase1Outcome::Response(res),
                    _ = &mut header_sleep, if has_read_timeout => break Phase1Outcome::TimedOut,
                    outcome = &mut upload_fut, if !req_done => {
                        req_done = true;
                        match outcome {
                            ReqForwardOutcome::HalfClosed => {}
                            ReqForwardOutcome::UpstreamWriteClosed => {
                                upstream_write_closed = true;
                            }
                            ReqForwardOutcome::DownstreamAborted => {
                                break Phase1Outcome::DownstreamAborted;
                            }
                        }
                    }
                }
            }
        };

        let upstream_resp = match phase1 {
            Phase1Outcome::Response(Ok(resp)) => resp,
            Phase1Outcome::Response(Err(e)) => {
                debug!("Upstream H2 response future failed: {}", e);
                if !req_done {
                    upstream_send.send_reset(h2::Reason::CANCEL);
                }
                drop(stream_guard);
                return Self::write_h2_bad_gateway(v2);
            }
            Phase1Outcome::TimedOut => {
                warn!(
                    "Upstream H2 response header timeout from {}:{}",
                    spec.key.host, spec.key.port
                );
                if !req_done {
                    upstream_send.send_reset(h2::Reason::CANCEL);
                }
                drop(stream_guard);
                return Self::write_h2_gateway_timeout(v2);
            }
            Phase1Outcome::DownstreamAborted => {
                v2.shutdown_with_reason(h2::Reason::CANCEL);
                drop(stream_guard);
                return Ok(());
            }
        };

        let (head, mut recv_body) = upstream_resp.into_parts();
        let mut resp_hdr = pingora::http::ResponseHeader::from(head);
        if !route.compiled_hide_headers.is_empty() {
            for header_name in &route.compiled_hide_headers {
                resp_hdr.remove_header(header_name);
            }
        } else {
            for header_name in &route.hide_headers {
                resp_hdr.remove_header(header_name);
            }
        }
        if let Some(alt_svc) = &self.alt_svc_header {
            let _ = resp_hdr.insert_header("alt-svc", alt_svc.clone());
        }

        let resp_eos = recv_body.is_end_stream();
        v2.write_response_header(Box::new(resp_hdr), resp_eos)
            .map_err(|e| e.into_down())?;

        if resp_eos {
            // Do NOT send RST_STREAM(NO_ERROR) when upstream already closed only the response side
            // (e.g. reverse tunnels where upstream finishes responding while still draining request data).
            // If upstream stopped reading the request side, `upstream_send.poll_reset()` resolves immediately.
            if !req_done && !upstream_write_closed {
                let _ = forward_h2_req_to_upstream(v2, &mut upstream_send, &mut pending_chunk).await;
            }
            drop(stream_guard);
            return Ok(());
        }

        let Some(mut downstream_send) = v2.take_response_body_writer() else {
            if !req_done {
                upstream_send.send_reset(h2::Reason::CANCEL);
            }
            drop(stream_guard);
            return Ok(());
        };

        // Phase 2: true disjoint full-duplex streaming (`&mut v2` + `upstream_send` vs `recv_body` + `downstream_send`).
        let cancel_upload = Notify::new();
        let cancel_resp = Notify::new();
        let read_timeout = self.config.timeouts.upstream_read_secs.map(Duration::from_secs);
        let write_timeout = self.config.timeouts.upstream_write_secs.map(Duration::from_secs);

        let req_fut = async {
            if req_done || upstream_write_closed {
                return;
            }
            tokio::select! {
                biased;
                _ = cancel_upload.notified() => {
                    upstream_send.send_reset(h2::Reason::CANCEL);
                }
                outcome = forward_h2_req_to_upstream(v2, &mut upstream_send, &mut pending_chunk) => {
                    match outcome {
                        ReqForwardOutcome::HalfClosed | ReqForwardOutcome::UpstreamWriteClosed => {}
                        ReqForwardOutcome::DownstreamAborted => {
                            cancel_resp.notify_one();
                        }
                    }
                }
            }
        };

        let resp_fut = async {
            tokio::select! {
                biased;
                _ = cancel_resp.notified() => {
                    downstream_send.send_reset(h2::Reason::CANCEL);
                }
                clean = forward_upstream_h2_resp_to_downstream(
                    &mut recv_body,
                    &mut downstream_send,
                    read_timeout,
                    write_timeout,
                ) => {
                    // Only abort upload when response failed/aborted; on clean response EOF,
                    // preserve RFC 9113 half-closed request forwarding until client EOF or upstream RST.
                    if !clean {
                        cancel_upload.notify_one();
                    }
                }
            }
        };

        tokio::join!(req_fut, resp_fut);
        drop(stream_guard);
        Ok(())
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
                max_h2_streams: None,
                h2_stream_window_size: None,
                h2_connection_window_size: None,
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

        // Verify H2 fast-path upstream parts and bracketed IPv6 authority fallback
        let (h2_host, h2_port, _tls, h2_local, hh, bp) =
            ProxyService::resolve_h2_upstream_parts(&route).unwrap();
        assert_eq!(h2_host, "::1");
        assert_eq!(h2_port, 18080);
        assert!(h2_local);
        assert_eq!(bp.as_deref(), Some("/api"));
        assert_eq!(
            ProxyService::format_h2_authority(hh, &h2_host, h2_port),
            "[::1]:18080"
        );
        assert_eq!(
            ProxyService::format_h2_authority(None, "::1", 18080),
            "[::1]:18080"
        );
        assert_eq!(
            ProxyService::format_h2_authority(None, "::ffff:127.0.0.1", 8080),
            "[::ffff:127.0.0.1]:8080"
        );
    }

    #[test]
    fn test_should_use_h2_upstream_only_forces_grpc_on_https_or_h2_protocols() {
        let mut req = RequestHeader::build("POST", b"/svc/Method", None).unwrap();
        req.insert_header("content-type", "application/grpc-web+proto")
            .unwrap();

        let make_route = |protocol: Protocol| RouteConfig {
            hosts: None,
            path_prefix: None,
            upstream: UpstreamConfig {
                url: "http://127.0.0.1:8080".to_string(),
                protocol,
                max_h2_streams: None,
                h2_stream_window_size: None,
                h2_connection_window_size: None,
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

        assert!(!ProxyService::should_use_h2_upstream(
            &req,
            &make_route(Protocol::Http)
        ));
        assert!(ProxyService::should_use_h2_upstream(
            &req,
            &make_route(Protocol::Https)
        ));
        assert!(ProxyService::should_use_h2_upstream(
            &req,
            &make_route(Protocol::H2c)
        ));
        assert!(ProxyService::should_use_h2_upstream(
            &req,
            &make_route(Protocol::Grpc)
        ));
    }

    #[tokio::test]
    async fn test_drive_h2_upstream_conn_does_not_flicker_alive_while_active() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(sock).await.unwrap();
            while let Some(Ok((_req, _respond))) = conn.accept().await {}
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (_sender, conn) = h2::client::handshake(tcp).await.unwrap();

        let alive = Arc::new(AtomicBool::new(true));
        let active_streams = Arc::new(AtomicUsize::new(1));
        let last_used_ms = Arc::new(AtomicU64::new(0)); // stale timestamp

        let driver = tokio::spawn(drive_h2_upstream_conn(
            conn,
            Arc::clone(&alive),
            Arc::clone(&active_streams),
            Arc::clone(&last_used_ms),
            0,
            1, // 1s idle timeout -> tick every 1s
        ));

        // Observe across >1.5s while active_streams == 1: alive must never drop to false
        for _ in 0..35 {
            assert!(
                alive.load(Ordering::Acquire),
                "alive flickered false while active_streams == 1"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Now drop active_streams to 0 with stale last_used_ms -> driver reaps cleanly
        active_streams.store(0, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(3), driver)
            .await
            .expect("idle driver should exit after active_streams drops to 0")
            .unwrap();
        assert!(!alive.load(Ordering::Acquire));

        server.abort();
    }
}
