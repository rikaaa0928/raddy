use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use url::Url;

/// Main configuration structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Listen configuration
    pub listen: ListenConfig,
    /// Proxy timeout configuration
    #[serde(default)]
    pub timeouts: TimeoutConfig,
    /// Optional Pingora runtime configuration (overridden by `-c/--conf` if supplied)
    #[serde(default)]
    pub server: ServerRuntimeConfig,
    /// Route configurations
    #[serde(deserialize_with = "deserialize_routes")]
    pub routes: Vec<RouteConfig>,
}

/// Optional Pingora server runtime defaults (overridden by `-c/--conf` if supplied).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerRuntimeConfig {
    /// Worker threads per listening service (defaults to available CPU parallelism).
    #[serde(default)]
    pub threads: Option<usize>,
    /// Whether worker threads steal tasks from each other (defaults to true / Tokio Steal runtime).
    #[serde(default)]
    pub work_stealing: Option<bool>,
    /// Number of accept tasks per listening socket (defaults to 1).
    #[serde(default)]
    pub listener_tasks_per_fd: Option<usize>,
    /// Upstream keepalive connection pool size multiplier per service.
    #[serde(default)]
    pub upstream_keepalive_pool_size: Option<usize>,
    /// Graceful shutdown grace period in seconds on SIGTERM (defaults to 5).
    #[serde(default)]
    pub grace_period_seconds: Option<u64>,
}

/// Proxy timeout configuration. Values are expressed in seconds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeoutConfig {
    /// Downstream keepalive timeout. Set to null to leave Pingora's default behavior.
    #[serde(default = "default_downstream_keepalive_secs")]
    pub downstream_keepalive_secs: Option<u64>,
    /// Timeout for establishing an upstream connection.
    #[serde(default = "default_upstream_connect_secs")]
    pub upstream_connect_secs: Option<u64>,
    /// Total timeout for establishing an upstream connection.
    #[serde(default = "default_upstream_total_connect_secs")]
    pub upstream_total_connect_secs: Option<u64>,
    /// Timeout for reading from upstream. Defaults to unset.
    #[serde(default)]
    pub upstream_read_secs: Option<u64>,
    /// Timeout for writing to upstream. Defaults to unset.
    #[serde(default)]
    pub upstream_write_secs: Option<u64>,
    /// Upstream idle timeout for local upstream hosts.
    #[serde(default = "default_local_upstream_idle_secs")]
    pub local_upstream_idle_secs: Option<u64>,
    /// Upstream idle timeout for non-local upstream hosts.
    #[serde(default = "default_remote_upstream_idle_secs")]
    pub remote_upstream_idle_secs: Option<u64>,
    /// HTTP/2 PING keep-alive interval in seconds for upstream H2/gRPC connections (defaults to 30s; null/0 disables).
    #[serde(default = "default_upstream_h2_ping_interval_secs")]
    pub upstream_h2_ping_interval_secs: Option<u64>,
    /// HTTP/3 (QUIC) max idle timeout in seconds (defaults to 90s).
    #[serde(
        default = "default_http3_max_idle_timeout_secs",
        alias = "quic_max_idle_timeout_secs"
    )]
    pub http3_max_idle_timeout_secs: Option<u64>,
    /// Whether the HTTP/3 server actively sends QUIC PING keep-alives (defaults to false for mobile power saving).
    #[serde(default = "default_http3_keep_alive", alias = "quic_keep_alive")]
    pub http3_keep_alive: bool,
    /// HTTP/3 server keep-alive PING interval in seconds when `http3_keep_alive` is true (defaults to 25s).
    #[serde(
        default = "default_http3_keep_alive_interval_secs",
        alias = "quic_keep_alive_interval_secs"
    )]
    pub http3_keep_alive_interval_secs: Option<u64>,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            downstream_keepalive_secs: default_downstream_keepalive_secs(),
            upstream_connect_secs: default_upstream_connect_secs(),
            upstream_total_connect_secs: default_upstream_total_connect_secs(),
            upstream_read_secs: None,
            upstream_write_secs: None,
            local_upstream_idle_secs: default_local_upstream_idle_secs(),
            remote_upstream_idle_secs: default_remote_upstream_idle_secs(),
            upstream_h2_ping_interval_secs: default_upstream_h2_ping_interval_secs(),
            http3_max_idle_timeout_secs: default_http3_max_idle_timeout_secs(),
            http3_keep_alive: default_http3_keep_alive(),
            http3_keep_alive_interval_secs: default_http3_keep_alive_interval_secs(),
        }
    }
}

/// Listen address configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenConfig {
    /// Bind address, e.g., "0.0.0.0"
    pub address: String,
    /// Legacy port number, treated as HTTP port if http_port is not specified
    pub port: Option<u16>,
    /// HTTP port number, e.g., 80 or 8080
    pub http_port: Option<u16>,
    /// HTTPS port number, e.g., 443 or 8443
    pub https_port: Option<u16>,
    /// TLS certificate configurations (required if https_port is specified)
    /// Each entry defines domains and their certificate source (ACME or file)
    pub tls: Option<Vec<TlsCertConfig>>,
    /// Global force HTTPS redirect
    #[serde(default)]
    pub force_https_redirect: bool,
    /// Enable HTTP/3 support over QUIC (defaults to true if TLS and https_port are configured)
    #[serde(default)]
    pub http3: Option<bool>,
    /// HTTP/3 UDP listen port (defaults to https_port if not specified)
    pub http3_port: Option<u16>,
    /// HTTP/2 TCP upstream target for HTTP/3 reverse proxy (e.g. "http://127.0.0.1:8080")
    /// Defaults to 127.0.0.1:{http_port} (cleartext h2c) when available, or an internal loopback h2c listener
    pub h2_target_addr: Option<String>,
    /// HTTP/3 QUIC congestion control algorithm ("bbr" default, or "cubic")
    #[serde(default)]
    pub http3_congestion_control: Option<String>,
    /// HTTP/3 maximum concurrent streams per QUIC connection (defaults to 512)
    #[serde(default)]
    pub http3_max_concurrent_streams: Option<u32>,
    /// HTTP/3 initial per-stream receive window in bytes (defaults to 8 MiB)
    #[serde(default)]
    pub http3_stream_window_size: Option<u32>,
    /// HTTP/3 connection-level receive/send window in bytes (defaults to 32 MiB)
    #[serde(default)]
    pub http3_connection_window_size: Option<u32>,
    /// Number of sharded local H2 connections for HTTP/3 -> H2 forwarding (defaults to (threads * 2).clamp(4, 16))
    #[serde(default)]
    pub http3_h2_pool_size: Option<usize>,
}

fn default_acme_directory() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_string()
}

fn default_cert_dir() -> String {
    "./certs".to_string()
}

fn default_renew_before_days() -> u32 {
    7
}

fn default_downstream_keepalive_secs() -> Option<u64> {
    Some(15)
}

fn default_upstream_connect_secs() -> Option<u64> {
    Some(3)
}

fn default_upstream_total_connect_secs() -> Option<u64> {
    Some(10)
}

fn default_local_upstream_idle_secs() -> Option<u64> {
    Some(5)
}

fn default_remote_upstream_idle_secs() -> Option<u64> {
    Some(15)
}

fn default_upstream_h2_ping_interval_secs() -> Option<u64> {
    Some(30)
}

fn default_http3_max_idle_timeout_secs() -> Option<u64> {
    Some(90)
}

fn default_http3_keep_alive() -> bool {
    false
}

fn default_http3_keep_alive_interval_secs() -> Option<u64> {
    Some(25)
}

impl TimeoutConfig {
    pub fn upstream_idle_secs(&self, is_local: bool) -> Option<u64> {
        if is_local {
            self.local_upstream_idle_secs
        } else {
            self.remote_upstream_idle_secs
        }
    }

    pub fn effective_http3_keep_alive_interval_secs(&self) -> Option<u64> {
        if self.http3_keep_alive {
            self.http3_keep_alive_interval_secs.filter(|&s| s > 0)
        } else {
            None
        }
    }
}

/// Per-domain TLS certificate configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCertConfig {
    /// Domains this certificate covers
    pub domains: Vec<String>,
    /// Certificate source (ACME or static file)
    pub source: CertSource,
}

/// Certificate source configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CertSource {
    /// ACME automatic certificate
    Acme(AcmeCertSource),
    /// Static certificate from files
    File(FileCertSource),
}

/// ACME certificate source configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeCertSource {
    /// Contact email for ACME account (required)
    pub email: String,
    /// ACME directory URL (defaults to Let's Encrypt production)
    #[serde(default = "default_acme_directory")]
    pub directory_url: String,
    /// Directory to store certificates
    #[serde(default = "default_cert_dir")]
    pub cert_dir: String,
    /// Days before expiration to renew certificate
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u32,
    /// Use Let's Encrypt staging environment (for testing)
    #[serde(default)]
    pub staging: bool,
}

/// Static file certificate source configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCertSource {
    /// Path to certificate file
    pub cert_path: String,
    /// Path to private key file
    pub key_path: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawRouteConfig {
    WithPaths {
        #[serde(
            default,
            alias = "host",
            deserialize_with = "deserialize_string_or_vec"
        )]
        hosts: Option<Vec<String>>,
        paths: Vec<RouteConfig>,
    },
    Single(Box<RouteConfig>),
}

fn deserialize_routes<'de, D>(deserializer: D) -> Result<Vec<RouteConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw_routes: Vec<RawRouteConfig> = Vec::deserialize(deserializer)?;
    let mut routes = Vec::new();

    for raw in raw_routes {
        match raw {
            RawRouteConfig::WithPaths { hosts, paths } => {
                for mut path in paths {
                    if path.hosts.is_none() {
                        path.hosts = hosts.clone();
                    }
                    path.prepare_caches();
                    routes.push(path);
                }
            }
            RawRouteConfig::Single(mut route) => {
                route.prepare_caches();
                routes.push(*route);
            }
        }
    }

    Ok(routes)
}

/// Pre-parsed upstream target metadata to avoid per-request `Url::parse` calls.
#[derive(Debug, Clone)]
pub struct ParsedUpstream {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub is_local: bool,
    pub host_header: Option<http::HeaderValue>,
    pub base_path: Option<String>,
}

/// Pre-compiled route custom header value.
#[derive(Debug, Clone)]
pub enum CompiledHeaderValue {
    Static(http::HeaderValue),
    Dynamic(String),
}

/// Pre-compiled route custom header entry.
#[derive(Debug, Clone)]
pub struct CompiledHeader {
    pub name: http::header::HeaderName,
    pub value: CompiledHeaderValue,
}

/// Route configuration for matching requests
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Host(s) to match (optional, matches all if not specified)
    /// Supports single string "example.com" or list ["a.com", "b.com"]
    #[serde(
        default,
        alias = "host",
        deserialize_with = "deserialize_string_or_vec"
    )]
    pub hosts: Option<Vec<String>>,
    /// Path prefix to match (optional, matches all if not specified)
    pub path_prefix: Option<String>,
    /// Upstream configuration
    pub upstream: UpstreamConfig,
    /// Custom headers to add/override on the request
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    /// Headers to remove from the upstream response
    #[serde(default)]
    pub hide_headers: Vec<String>,
    /// Force HTTPS redirect for this route (overrides global setting)
    pub force_https_redirect: Option<bool>,
    /// Path rewriting configuration
    pub rewrite: Option<RewriteConfig>,
    /// Compiled regex for path rewriting (internal use)
    #[serde(skip)]
    pub rewrite_regex: Option<regex::Regex>,
    /// Query rewriting configuration
    pub rewrite_query: Option<RewriteConfig>,
    /// Compiled regex for query rewriting (internal use)
    #[serde(skip)]
    pub rewrite_query_regex: Option<regex::Regex>,
    /// Pre-parsed upstream URL components (internal use)
    #[serde(skip)]
    pub parsed_upstream: Option<ParsedUpstream>,
    /// Pre-compiled custom request headers (internal use)
    #[serde(skip)]
    pub compiled_headers: Vec<CompiledHeader>,
    /// Pre-compiled response hide header names (internal use)
    #[serde(skip)]
    pub compiled_hide_headers: Vec<http::header::HeaderName>,
}

impl RouteConfig {
    /// Pre-parse upstream URL and static headers so request hot paths avoid allocations.
    pub fn prepare_caches(&mut self) {
        self.parsed_upstream = Self::try_parse_upstream(&self.upstream);
        self.compiled_headers = Self::try_compile_headers(&self.headers);
        self.compiled_hide_headers = Self::try_compile_hide_headers(&self.hide_headers);
    }

    pub(crate) fn is_local_host(host: &str) -> bool {
        let normalized = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if normalized.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
            return true;
        }
        match normalized.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => ip.is_loopback(),
            Ok(std::net::IpAddr::V6(ip)) => {
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
            Err(_) => false,
        }
    }

    fn try_parse_upstream(upstream: &UpstreamConfig) -> Option<ParsedUpstream> {
        let parsed = Url::parse(&upstream.url).ok()?;
        let header_host = parsed.host_str()?;
        let (connect_host, is_local) = match parsed.host()? {
            url::Host::Domain(domain) => (
                domain.to_string(),
                domain.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
            ),
            url::Host::Ipv4(ip) => (ip.to_string(), ip.is_loopback()),
            url::Host::Ipv6(ip) => (
                ip.to_string(),
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
            ),
        };
        let default_port = match upstream.protocol {
            Protocol::Http | Protocol::Ws | Protocol::H2c | Protocol::Grpc => 80,
            Protocol::Https | Protocol::Wss | Protocol::H2 | Protocol::GrpcTls => 443,
        };
        let port = parsed.port().unwrap_or(default_port);
        let use_tls = upstream.protocol.is_tls();
        let host_header = if let Some(explicit_port) = parsed.port() {
            http::HeaderValue::from_str(&format!("{}:{}", header_host, explicit_port)).ok()
        } else {
            http::HeaderValue::from_str(header_host).ok()
        };
        let upstream_path = parsed.path();
        let base_path = if !upstream_path.is_empty() && upstream_path != "/" {
            Some(upstream_path.to_string())
        } else {
            None
        };
        Some(ParsedUpstream {
            host: connect_host,
            port,
            use_tls,
            is_local,
            host_header,
            base_path,
        })
    }

    fn try_compile_headers(
        headers: &std::collections::HashMap<String, String>,
    ) -> Vec<CompiledHeader> {
        if headers.is_empty() {
            return Vec::new();
        }
        let mut compiled = Vec::with_capacity(headers.len());
        for (key, value) in headers {
            let Ok(name) = http::header::HeaderName::from_bytes(key.as_bytes()) else {
                return Vec::new();
            };
            let compiled_val = if !value.contains("$host") && !value.contains("$http_host") {
                let Ok(hv) = http::header::HeaderValue::from_bytes(value.as_bytes()) else {
                    return Vec::new();
                };
                CompiledHeaderValue::Static(hv)
            } else {
                CompiledHeaderValue::Dynamic(value.clone())
            };
            compiled.push(CompiledHeader {
                name,
                value: compiled_val,
            });
        }
        compiled
    }

    fn try_compile_hide_headers(hide_headers: &[String]) -> Vec<http::header::HeaderName> {
        if hide_headers.is_empty() {
            return Vec::new();
        }
        let mut compiled = Vec::with_capacity(hide_headers.len());
        for name in hide_headers {
            let Ok(hdr) = http::header::HeaderName::from_bytes(name.as_bytes()) else {
                return Vec::new();
            };
            compiled.push(hdr);
        }
        compiled
    }
}

/// Path rewriting configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteConfig {
    /// Regex pattern to match against the path
    pub pattern: String,
    /// Replacement string (can contain capture groups like $1, $2)
    pub to: String,
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
        String(String),
        Vec(Vec<String>),
    }

    let opt = Option::<StringOrVec>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(StringOrVec::String(s)) => Ok(Some(vec![s])),
        Some(StringOrVec::Vec(v)) => Ok(Some(v)),
    }
}

/// Upstream server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    /// Upstream URL, e.g., "https://backend.example.com:443"
    pub url: String,
    /// Protocol type
    pub protocol: Protocol,
    /// Maximum concurrent HTTP/2 streams per upstream connection (defaults to 16 for H2/gRPC upstreams)
    #[serde(default)]
    pub max_h2_streams: Option<usize>,
    /// Initial per-stream HTTP/2 receive window size in bytes for upstream connections (defaults to 8 MiB)
    #[serde(default)]
    pub h2_stream_window_size: Option<u32>,
    /// Initial connection-level HTTP/2 receive window size in bytes for upstream connections (defaults to 32 MiB)
    #[serde(default)]
    pub h2_connection_window_size: Option<u32>,
}

/// Supported upstream protocols
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Plain HTTP
    Http,
    /// HTTPS with TLS
    Https,
    /// HTTP/2 without TLS (h2c)
    H2c,
    /// HTTP/2 with TLS
    H2,
    /// gRPC over HTTP/2
    Grpc,
    /// gRPC over HTTP/2 with TLS
    GrpcTls,
    /// WebSocket
    Ws,
    /// WebSocket Secure (WSS)
    Wss,
}

impl Protocol {
    /// Returns true if this protocol uses TLS
    pub fn is_tls(&self) -> bool {
        matches!(
            self,
            Protocol::Https | Protocol::H2 | Protocol::GrpcTls | Protocol::Wss
        )
    }

    /// Returns true if this protocol is WebSocket based
    pub fn is_websocket(&self) -> bool {
        matches!(self, Protocol::Ws | Protocol::Wss)
    }

    /// Returns true if this protocol requires HTTP/2 upstream transport.
    pub fn is_http2(&self) -> bool {
        matches!(
            self,
            Protocol::H2c | Protocol::H2 | Protocol::Grpc | Protocol::GrpcTls
        )
    }
}

impl Config {
    /// Load configuration from a YAML file
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path.as_ref()).map_err(|e| ConfigError::IoError {
            path: path.as_ref().display().to_string(),
            source: e,
        })?;

        let mut config: Config =
            serde_yaml::from_str(&content).map_err(|e| ConfigError::ParseError {
                path: path.as_ref().display().to_string(),
                source: e,
            })?;

        // Compile regexes for rewrite rules and ensure upstream caches are prepared
        for (i, route) in config.routes.iter_mut().enumerate() {
            if let Some(rewrite) = &route.rewrite {
                let regex = regex::Regex::new(&rewrite.pattern).map_err(|e| {
                    ConfigError::ValidationError(format!(
                        "Invalid rewrite regex in route {}: {}",
                        i, e
                    ))
                })?;
                route.rewrite_regex = Some(regex);
            }
            if let Some(rewrite) = &route.rewrite_query {
                let regex = regex::Regex::new(&rewrite.pattern).map_err(|e| {
                    ConfigError::ValidationError(format!(
                        "Invalid rewrite_query regex in route {}: {}",
                        i, e
                    ))
                })?;
                route.rewrite_query_regex = Some(regex);
            }
            route.prepare_caches();
        }

        config.validate()?;
        Ok(config)
    }

    /// Validate the configuration
    fn validate(&self) -> Result<(), ConfigError> {
        if self.routes.is_empty() {
            return Err(ConfigError::ValidationError(
                "At least one route must be configured".to_string(),
            ));
        }

        for (i, route) in self.routes.iter().enumerate() {
            if route.upstream.url.is_empty() {
                return Err(ConfigError::ValidationError(format!(
                    "Route {} has empty upstream URL",
                    i
                )));
            }
        }

        Ok(())
    }

    /// Get the HTTP listen address as a string in "address:port" format
    pub fn http_addr(&self) -> Option<String> {
        self.listen
            .http_port
            .or(self.listen.port)
            .map(|port| format!("{}:{}", self.listen.address, port))
    }

    /// Get the HTTPS listen address as a string in "address:port" format
    pub fn https_addr(&self) -> Option<String> {
        self.listen
            .https_port
            .map(|port| format!("{}:{}", self.listen.address, port))
    }

    /// Returns true if HTTP/3 is enabled
    pub fn is_http3_enabled(&self) -> bool {
        self.listen.http3.unwrap_or(true)
            && self.listen.tls.is_some()
            && (self.listen.http3_port.is_some() || self.listen.https_port.is_some())
    }

    /// Get the HTTP/3 port if enabled
    pub fn http3_port(&self) -> Option<u16> {
        if self.is_http3_enabled() {
            self.listen.http3_port.or(self.listen.https_port)
        } else {
            None
        }
    }

    /// Get the HTTP/3 listen address as a string in "address:port" format
    pub fn http3_addr(&self) -> Option<String> {
        self.http3_port()
            .map(|port| format!("{}:{}", self.listen.address, port))
    }

    /// Get the HTTP/2 target address and whether it uses TLS: (target_addr, is_tls).
    ///
    /// Prefers explicit `h2_target_addr` if configured, otherwise reuses local `http_port`
    /// as cleartext `h2c` over loopback (avoiding double TLS). Returns `None` when no
    /// loopback `http_port` is configured so the server can bind an internal loopback-only
    /// `h2c` listener for HTTP/3.
    pub fn h2_target(&self) -> Option<(String, bool)> {
        if let Some(target) = &self.listen.h2_target_addr {
            let is_tls = target.starts_with("https://")
                || target.starts_with("tls://")
                || (!target.starts_with("http://") && !target.starts_with("h2c://"));
            let clean = target
                .trim_start_matches("https://")
                .trim_start_matches("tls://")
                .trim_start_matches("http://")
                .trim_start_matches("h2c://");
            return Some((clean.to_string(), is_tls));
        }

        // Prefer cleartext h2c via local http_port on loopback to avoid double TLS
        if let Some(port) = self.listen.http_port.or(self.listen.port) {
            let loopback_host = match self.listen.address.as_str() {
                "0.0.0.0" | "127.0.0.1" => Some("127.0.0.1"),
                "::" | "::1" | "[::]" | "[::1]" => Some("[::1]"),
                _ => None,
            };
            if let Some(host) = loopback_host {
                return Some((format!("{}:{}", host, port), false));
            }
        }

        None
    }

    #[inline]
    fn host_matches(req_host: &str, route_host: &str) -> bool {
        req_host == route_host
            || (req_host.len() > route_host.len()
                && req_host.starts_with(route_host)
                && req_host.as_bytes()[route_host.len()] == b':')
    }

    /// Find a matching route index and reference for the given host(s) and path.
    pub fn find_route_with_index(
        &self,
        hosts: &[&str],
        path: &str,
    ) -> Option<(usize, &RouteConfig)> {
        for (idx, route) in self.routes.iter().enumerate() {
            let host_matches = match &route.hosts {
                Some(route_hosts) => route_hosts.iter().any(|route_host| {
                    hosts
                        .iter()
                        .any(|req_host| Self::host_matches(req_host, route_host))
                }),
                None => true,
            };

            let path_matches = match &route.path_prefix {
                Some(prefix) => path.starts_with(prefix),
                None => true,
            };

            if host_matches && path_matches {
                return Some((idx, route));
            }
        }

        None
    }

    /// Find a matching route for the given host(s) and path
    pub fn find_route(&self, hosts: &[&str], path: &str) -> Option<&RouteConfig> {
        self.find_route_with_index(hosts, path).map(|(_, r)| r)
    }
}

/// Configuration errors
#[derive(Debug)]
#[allow(clippy::enum_variant_names)]
pub enum ConfigError {
    IoError {
        path: String,
        source: std::io::Error,
    },
    ParseError {
        path: String,
        source: serde_yaml::Error,
    },
    ValidationError(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::IoError { path, source } => {
                write!(f, "Failed to read config file '{}': {}", path, source)
            }
            ConfigError::ParseError { path, source } => {
                write!(f, "Failed to parse config file '{}': {}", path, source)
            }
            ConfigError::ValidationError(msg) => {
                write!(f, "Configuration validation error: {}", msg)
            }
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deserialize_single_host() {
        let yaml = r#"
upstream:
  url: "http://localhost:8080"
  protocol: http
host: example.com
"#;
        let config: RouteConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.hosts, Some(vec!["example.com".to_string()]));
    }

    #[test]
    fn test_deserialize_multiple_hosts() {
        let yaml = r#"
upstream:
  url: "http://localhost:8080"
  protocol: http
hosts:
  - example.com
  - api.example.com
"#;
        let config: RouteConfig = serde_yaml::from_str(yaml).unwrap();
        let hosts = config.hosts.unwrap();
        assert_eq!(hosts.len(), 2);
        assert!(hosts.contains(&"example.com".to_string()));
        assert!(hosts.contains(&"api.example.com".to_string()));
    }

    #[test]
    fn test_deserialize_no_host() {
        let yaml = r#"
upstream:
  url: "http://localhost:8080"
  protocol: http
"#;
        let config: RouteConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.hosts, None);
    }

    #[test]
    fn test_find_route() {
        let route1 = RouteConfig {
            hosts: Some(vec!["example.com".to_string(), "alias.com".to_string()]),
            path_prefix: None,
            upstream: UpstreamConfig {
                url: "u1".to_string(),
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

        let routes = vec![route1];

        let config = Config {
            listen: ListenConfig {
                address: "0.0.0.0".to_string(),
                port: Some(80),
                http_port: None,
                https_port: None,
                tls: None,
                force_https_redirect: false,
                http3: None,
                http3_port: None,
                h2_target_addr: None,
                http3_congestion_control: None,
                http3_max_concurrent_streams: None,
                http3_stream_window_size: None,
                http3_connection_window_size: None,
                http3_h2_pool_size: None,
            },
            timeouts: TimeoutConfig::default(),
            server: ServerRuntimeConfig::default(),
            routes,
        };

        // Match first host
        assert!(config.find_route(&["example.com"], "/").is_some());
        // Match host with port (zero-alloc prefix check)
        assert!(config.find_route(&["example.com:8443"], "/").is_some());
        // Avoid partial prefix false match without colon boundary
        assert!(config.find_route(&["example.com.evil"], "/").is_none());
        // Match second host
        assert!(config.find_route(&["alias.com"], "/").is_some());
        // No match
        assert!(config.find_route(&["other.com"], "/").is_none());
    }

    #[test]
    fn test_preparsed_upstream_and_headers() {
        let yaml = r#"
listen:
  address: "0.0.0.0"
  http_port: 80
routes:
  - host: "bench.local"
    upstream:
      url: "http://127.0.0.1:18080/api"
      protocol: http
    headers:
      X-Static: "ok"
      Host: "$host"
    hide_headers:
      - "X-Powered-By"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        let parsed = config.routes[0]
            .parsed_upstream
            .as_ref()
            .expect("upstream should be pre-parsed");
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 18080);
        assert!(!parsed.use_tls);
        assert!(parsed.is_local);
        assert_eq!(
            parsed.host_header.as_ref().and_then(|v| v.to_str().ok()),
            Some("127.0.0.1:18080")
        );
        assert_eq!(parsed.base_path.as_deref(), Some("/api"));
        assert_eq!(config.routes[0].compiled_headers.len(), 2);
        assert_eq!(config.routes[0].compiled_hide_headers.len(), 1);
    }

    #[test]
    fn test_preparsed_upstream_ipv6_loopback_and_remote() {
        let yaml = r#"
listen:
  address: "0.0.0.0"
  http_port: 80
routes:
  - host: "v6-local.example"
    upstream:
      url: "http://[::1]:18080/api"
      protocol: http
  - host: "v6-default-port.example"
    upstream:
      url: "https://[::1]/v2"
      protocol: https
  - host: "v6-mapped.example"
    upstream:
      url: "http://[::ffff:127.0.0.1]:8080"
      protocol: http
  - host: "v6-remote.example"
    upstream:
      url: "http://[2001:db8::1]:8080"
      protocol: http
  - host: "localhost-upper.example"
    upstream:
      url: "http://LOCALHOST.:3000"
      protocol: http
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();

        let p0 = config.routes[0].parsed_upstream.as_ref().unwrap();
        assert_eq!(p0.host, "::1");
        assert_eq!(p0.port, 18080);
        assert!(p0.is_local);
        assert_eq!(
            p0.host_header.as_ref().and_then(|v| v.to_str().ok()),
            Some("[::1]:18080")
        );
        assert_eq!(p0.base_path.as_deref(), Some("/api"));

        let p1 = config.routes[1].parsed_upstream.as_ref().unwrap();
        assert_eq!(p1.host, "::1");
        assert_eq!(p1.port, 443);
        assert!(p1.use_tls);
        assert!(p1.is_local);
        assert_eq!(
            p1.host_header.as_ref().and_then(|v| v.to_str().ok()),
            Some("[::1]")
        );

        let p2 = config.routes[2].parsed_upstream.as_ref().unwrap();
        assert_eq!(p2.host, "::ffff:127.0.0.1");
        assert!(p2.is_local);
        assert_eq!(
            p2.host_header.as_ref().and_then(|v| v.to_str().ok()),
            Some("[::ffff:7f00:1]:8080")
        );

        let p3 = config.routes[3].parsed_upstream.as_ref().unwrap();
        assert_eq!(p3.host, "2001:db8::1");
        assert!(!p3.is_local);
        assert_eq!(
            p3.host_header.as_ref().and_then(|v| v.to_str().ok()),
            Some("[2001:db8::1]:8080")
        );

        let p4 = config.routes[4].parsed_upstream.as_ref().unwrap();
        assert!(p4.is_local);
    }

    #[test]
    fn test_deserialize_tls_certs_acme() {
        let yaml = r#"
domains:
  - "test.example.com"
  - "test2.example.com"
source:
  type: acme
  email: "admin@example.com"
  staging: true
"#;
        let cert_config: TlsCertConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(cert_config.domains.len(), 2);
        assert!(cert_config
            .domains
            .contains(&"test.example.com".to_string()));

        match &cert_config.source {
            CertSource::Acme(acme) => {
                assert_eq!(acme.email, "admin@example.com");
                assert!(acme.staging);
            }
            _ => panic!("Expected ACME source"),
        }
    }

    #[test]
    fn test_deserialize_tls_certs_file() {
        let yaml = r#"
domains:
  - "static.example.com"
source:
  type: file
  cert_path: "/path/to/cert.pem"
  key_path: "/path/to/key.pem"
"#;
        let cert_config: TlsCertConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(cert_config.domains.len(), 1);
        assert_eq!(cert_config.domains[0], "static.example.com");

        match &cert_config.source {
            CertSource::File(file) => {
                assert_eq!(file.cert_path, "/path/to/cert.pem");
                assert_eq!(file.key_path, "/path/to/key.pem");
            }
            _ => panic!("Expected File source"),
        }
    }

    #[test]
    fn test_deserialize_tls_certs_list() {
        let yaml = r#"
- domains:
    - "acme.example.com"
  source:
    type: acme
    email: "admin@example.com"
- domains:
    - "static.example.com"
  source:
    type: file
    cert_path: "/path/to/cert.pem"
    key_path: "/path/to/key.pem"
"#;
        let tls_certs: Vec<TlsCertConfig> = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(tls_certs.len(), 2);

        // First cert should be ACME
        assert!(matches!(&tls_certs[0].source, CertSource::Acme(_)));
        // Second cert should be File
        assert!(matches!(&tls_certs[1].source, CertSource::File(_)));
    }

    #[test]
    fn test_deserialize_routes_with_paths() {
        let yaml = r#"
listen:
  address: "0.0.0.0"
  port: 80
routes:
  - hosts: ["example.com"]
    paths:
      - path_prefix: "/api"
        upstream:
          url: "127.0.0.1:8080"
          protocol: http
      - path_prefix: "/static"
        upstream:
          url: "127.0.0.1:8081"
          protocol: http
  - host: "test.com"
    path_prefix: "/v1"
    upstream:
      url: "127.0.0.1:8082"
      protocol: http
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.routes.len(), 3);

        let r1 = &config.routes[0];
        assert_eq!(r1.hosts, Some(vec!["example.com".to_string()]));
        assert_eq!(r1.path_prefix, Some("/api".to_string()));
        assert_eq!(r1.upstream.url, "127.0.0.1:8080");

        let r2 = &config.routes[1];
        assert_eq!(r2.hosts, Some(vec!["example.com".to_string()]));
        assert_eq!(r2.path_prefix, Some("/static".to_string()));
        assert_eq!(r2.upstream.url, "127.0.0.1:8081");

        let r3 = &config.routes[2];
        assert_eq!(r3.hosts, Some(vec!["test.com".to_string()]));
        assert_eq!(r3.path_prefix, Some("/v1".to_string()));
        assert_eq!(r3.upstream.url, "127.0.0.1:8082");
    }

    #[test]
    fn test_deserialize_http2_upstream_protocols() {
        let h2c: Protocol = serde_yaml::from_str("h2c").unwrap();
        let h2: Protocol = serde_yaml::from_str("h2").unwrap();

        assert_eq!(h2c, Protocol::H2c);
        assert!(h2c.is_http2());
        assert!(!h2c.is_tls());

        assert_eq!(h2, Protocol::H2);
        assert!(h2.is_http2());
        assert!(h2.is_tls());
    }

    #[test]
    fn test_timeout_defaults() {
        let yaml = r#"
listen:
  address: "0.0.0.0"
  http_port: 80
routes:
  - host: "example.com"
    upstream:
      url: "http://127.0.0.1:8080"
      protocol: http
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();

        assert_eq!(config.timeouts.downstream_keepalive_secs, Some(15));
        assert_eq!(config.timeouts.upstream_connect_secs, Some(3));
        assert_eq!(config.timeouts.upstream_total_connect_secs, Some(10));
        assert_eq!(config.timeouts.upstream_read_secs, None);
        assert_eq!(config.timeouts.upstream_write_secs, None);
        assert_eq!(config.timeouts.local_upstream_idle_secs, Some(5));
        assert_eq!(config.timeouts.remote_upstream_idle_secs, Some(15));
        assert_eq!(config.timeouts.upstream_h2_ping_interval_secs, Some(30));
        assert_eq!(config.timeouts.http3_max_idle_timeout_secs, Some(90));
        assert!(!config.timeouts.http3_keep_alive);
        assert_eq!(config.timeouts.effective_http3_keep_alive_interval_secs(), None);
    }

    #[test]
    fn test_timeout_overrides_and_nulls() {
        let yaml = r#"
listen:
  address: "0.0.0.0"
  http_port: 80
timeouts:
  downstream_keepalive_secs: null
  upstream_connect_secs: 7
  upstream_total_connect_secs: 20
  upstream_read_secs: 60
  upstream_write_secs: null
  local_upstream_idle_secs: null
  remote_upstream_idle_secs: 30
routes:
  - host: "example.com"
    upstream:
      url: "http://127.0.0.1:8080"
      protocol: http
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();

        assert_eq!(config.timeouts.downstream_keepalive_secs, None);
        assert_eq!(config.timeouts.upstream_connect_secs, Some(7));
        assert_eq!(config.timeouts.upstream_total_connect_secs, Some(20));
        assert_eq!(config.timeouts.upstream_read_secs, Some(60));
        assert_eq!(config.timeouts.upstream_write_secs, None);
        assert_eq!(config.timeouts.local_upstream_idle_secs, None);
        assert_eq!(config.timeouts.remote_upstream_idle_secs, Some(30));
    }

    #[test]
    fn test_http3_config_defaults_and_overrides() {
        // Default: enabled when https_port and tls are present
        let yaml1 = r#"
listen:
  address: "0.0.0.0"
  https_port: 8443
  tls:
    - domains: ["example.com"]
      source:
        type: file
        cert_path: "cert.pem"
        key_path: "key.pem"
routes:
  - host: "example.com"
    upstream:
      url: "http://127.0.0.1:8080"
      protocol: http
"#;
        let config1: Config = serde_yaml::from_str(yaml1).unwrap();
        assert!(config1.is_http3_enabled());
        assert_eq!(config1.http3_port(), Some(8443));
        assert_eq!(config1.http3_addr(), Some("0.0.0.0:8443".to_string()));
        // Without http_port or h2_target_addr, main() binds an internal loopback h2c listener
        assert_eq!(config1.h2_target(), None);

        // When http_port is configured on wildcard/loopback, h2_target() prefers cleartext h2c
        let yaml1b = r#"
listen:
  address: "0.0.0.0"
  http_port: 8080
  https_port: 8443
  tls:
    - domains: ["example.com"]
      source:
        type: file
        cert_path: "cert.pem"
        key_path: "key.pem"
routes:
  - host: "example.com"
    upstream:
      url: "http://127.0.0.1:8080"
      protocol: grpc
      max_h2_streams: 32
      h2_connection_window_size: 67108864
"#;
        let config1b: Config = serde_yaml::from_str(yaml1b).unwrap();
        assert_eq!(config1b.h2_target(), Some(("127.0.0.1:8080".to_string(), false)));
        assert_eq!(config1b.routes[0].upstream.max_h2_streams, Some(32));
        assert_eq!(
            config1b.routes[0].upstream.h2_connection_window_size,
            Some(67_108_864)
        );

        // Explicitly disabled
        let yaml2 = r#"
listen:
  address: "0.0.0.0"
  https_port: 8443
  http3: false
  tls:
    - domains: ["example.com"]
      source:
        type: file
        cert_path: "cert.pem"
        key_path: "key.pem"
routes:
  - host: "example.com"
    upstream:
      url: "http://127.0.0.1:8080"
      protocol: http
"#;
        let config2: Config = serde_yaml::from_str(yaml2).unwrap();
        assert!(!config2.is_http3_enabled());
        assert_eq!(config2.http3_port(), None);
        assert_eq!(config2.http3_addr(), None);

        // Custom http3 port and custom h2 target
        let yaml3 = r#"
listen:
  address: "127.0.0.1"
  https_port: 8443
  http3_port: 9443
  h2_target_addr: "http://127.0.0.1:8080"
  tls:
    - domains: ["example.com"]
      source:
        type: file
        cert_path: "cert.pem"
        key_path: "key.pem"
routes:
  - host: "example.com"
    upstream:
      url: "http://127.0.0.1:8080"
      protocol: http
"#;
        let config3: Config = serde_yaml::from_str(yaml3).unwrap();
        assert!(config3.is_http3_enabled());
        assert_eq!(config3.http3_port(), Some(9443));
        assert_eq!(config3.http3_addr(), Some("127.0.0.1:9443".to_string()));
        assert_eq!(config3.h2_target(), Some(("127.0.0.1:8080".to_string(), false)));

        let yaml4 = r#"
listen:
  address: "[::]"
  http_port: 80
  https_port: 443
  http3: true
  tls:
    - domains: ["example.com"]
      source:
        type: file
        cert_path: "cert.pem"
        key_path: "key.pem"
routes:
  - host: "example.com"
    upstream:
      url: "http://127.0.0.1:54321"
      protocol: h2c
"#;
        let config4: Config = serde_yaml::from_str(yaml4).unwrap();
        assert_eq!(config4.http3_addr(), Some("[::]:443".to_string()));
        assert_eq!(config4.h2_target(), Some(("[::1]:80".to_string(), false)));
    }
}
