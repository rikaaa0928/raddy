//! HTTP/3 Support via Quinn and h3
//!
//! This module provides HTTP/3 (over QUIC/UDP) proxying powered by `quinn` and `h3`.
//! It dynamically resolves TLS certificates from `CertStore` via SNI (`ResolvesServerCert`),
//! terminates HTTP/3 connections, and reverse-proxies requests over a sharded pool of local
//! HTTP/2 (`h2c` by default) connections with full-duplex streaming, trailers forwarding,
//! structured bidirectional cancellation, and `X-Forwarded-*` / `X-Real-IP` headers.

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use log::{debug, error, info, trace, warn};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};

use crate::acme::CertStore;
use crate::config::Config;

const H2_STREAM_WINDOW_SIZE: u32 = 8 * 1024 * 1024;
const H2_CONNECTION_WINDOW_SIZE: u32 = 32 * 1024 * 1024;
const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
const DEFAULT_HTTP3_MAX_CONCURRENT_STREAMS: u32 = 512;

/// Dynamic SNI certificate resolver for Quinn / Rustls backed by `CertStore`.
pub struct DynamicQuicCertResolver {
    cert_store: Arc<CertStore>,
}

impl std::fmt::Debug for DynamicQuicCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicQuicCertResolver").finish()
    }
}

impl DynamicQuicCertResolver {
    pub fn new(cert_store: Arc<CertStore>) -> Self {
        Self { cert_store }
    }
}

impl rustls::server::ResolvesServerCert for DynamicQuicCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let sni = client_hello
            .server_name()
            .map(|s| s.trim_end_matches('.').to_ascii_lowercase());

        let parsed = if let Some(domain) = sni.as_deref() {
            self.cert_store.get_parsed_for_domain(domain)
        } else {
            None
        }
        .or_else(|| self.cert_store.get_any_parsed_cert());

        match parsed {
            Some(cert) => {
                debug!("HTTP/3 loaded certificate for SNI: {:?}", sni);
                Some(cert.rustls_cert.clone())
            }
            None => {
                warn!("HTTP/3 TLS handshake rejected: no certificate for SNI {:?}", sni);
                None
            }
        }
    }
}

#[derive(Clone)]
struct PooledH2Sender {
    id: u64,
    sender: h2::client::SendRequest<Bytes>,
}

struct H2Shard {
    sender: Mutex<Option<PooledH2Sender>>,
    connect_lock: Mutex<()>,
}

impl H2Shard {
    fn new() -> Self {
        Self {
            sender: Mutex::new(None),
            connect_lock: Mutex::new(()),
        }
    }
}

/// Sharded, non-blocking connection pool for local HTTP/2 requests.
///
/// Mutexes are never held across network connect, TLS/H2 handshakes, or `poll_ready` awaits.
#[derive(Clone)]
struct H2ClientPool {
    target_addr: String,
    is_tls: bool,
    stream_window_size: u32,
    connection_window_size: u32,
    max_concurrent_streams: usize,
    tls_connector: Option<boring::ssl::SslConnector>,
    shards: Arc<Vec<H2Shard>>,
    rr_index: Arc<AtomicUsize>,
    next_conn_id: Arc<AtomicU64>,
}

impl H2ClientPool {
    fn new(
        target_addr: String,
        is_tls: bool,
        stream_window_size: u32,
        connection_window_size: u32,
        max_concurrent_streams: usize,
        pool_size: usize,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let tls_connector = if is_tls {
            let mut builder = boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls())?;
            builder.set_verify(boring::ssl::SslVerifyMode::NONE);
            builder.set_alpn_protos(b"\x02h2")?;
            Some(builder.build())
        } else {
            None
        };

        let shard_count = pool_size.max(1);
        let shards = (0..shard_count).map(|_| H2Shard::new()).collect();

        Ok(Self {
            target_addr,
            is_tls,
            stream_window_size,
            connection_window_size,
            max_concurrent_streams: max_concurrent_streams.max(1),
            tls_connector,
            shards: Arc::new(shards),
            rr_index: Arc::new(AtomicUsize::new(0)),
            next_conn_id: Arc::new(AtomicU64::new(1)),
        })
    }

    fn h2_client_builder(&self) -> h2::client::Builder {
        let mut builder = h2::client::Builder::new();
        builder
            .enable_push(false)
            .initial_max_send_streams(self.max_concurrent_streams)
            .initial_window_size(self.stream_window_size)
            .initial_connection_window_size(self.connection_window_size)
            .max_frame_size(H2_MAX_FRAME_SIZE);
        builder
    }

    async fn connect_sender(
        &self,
        sni: &str,
    ) -> Result<h2::client::SendRequest<Bytes>, Box<dyn std::error::Error + Send + Sync>> {
        let mut last_err = None;
        let mut tcp = None;
        for attempt in 0..4 {
            match tokio::net::TcpStream::connect(&self.target_addr).await {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused && attempt < 3 => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(5 * (attempt as u64 + 1))).await;
                }
                Err(e) => return Err(Box::new(e)),
            }
        }
        let tcp = match tcp {
            Some(s) => s,
            None => return Err(Box::new(last_err.expect("connect error recorded"))),
        };
        let _ = tcp.set_nodelay(true);
        let h2_builder = self.h2_client_builder();

        let sender = if self.is_tls {
            let connector = self.tls_connector.as_ref().expect("TLS connector present");
            let mut conf = connector.configure()?;
            conf.set_use_server_name_indication(true);
            let tls = tokio_boring::connect(conf, sni, tcp).await?;
            let (sender, conn) = h2_builder.handshake(tls).await?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    debug!("Local H2 TLS connection closed: {}", e);
                }
            });
            sender
        } else {
            let (sender, conn) = h2_builder.handshake(tcp).await?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    debug!("Local H2 cleartext connection closed: {}", e);
                }
            });
            sender
        };

        Ok(sender)
    }

    async fn evict_if_same(&self, shard_idx: usize, conn_id: u64) {
        if let Some(shard) = self.shards.get(shard_idx) {
            let mut guard = shard.sender.lock().await;
            if guard.as_ref().is_some_and(|c| c.id == conn_id) {
                *guard = None;
            }
        }
    }

    async fn acquire_sender(
        &self,
        sni: &str,
    ) -> Result<(usize, PooledH2Sender), Box<dyn std::error::Error + Send + Sync>> {
        let len = self.shards.len();
        let start = self.rr_index.fetch_add(1, Ordering::Relaxed) % len;

        // Fast pass: inspect unlocked shards and await poll_ready without holding any lock.
        for offset in 0..len {
            let idx = (start + offset) % len;
            let candidate = match self.shards[idx].sender.try_lock() {
                Ok(guard) => guard.clone(),
                Err(_) => None,
            };
            if let Some(mut pooled) = candidate {
                if std::future::poll_fn(|cx| pooled.sender.poll_ready(cx))
                    .await
                    .is_ok()
                {
                    return Ok((idx, pooled));
                }
                self.evict_if_same(idx, pooled.id).await;
            }
        }

        // Slow pass: serialize connection establishment on the chosen shard only.
        let shard = &self.shards[start];
        let _connect_guard = shard.connect_lock.lock().await;

        let existing = shard.sender.lock().await.clone();
        if let Some(mut pooled) = existing {
            if std::future::poll_fn(|cx| pooled.sender.poll_ready(cx))
                .await
                .is_ok()
            {
                return Ok((start, pooled));
            }
            self.evict_if_same(start, pooled.id).await;
        }

        let mut sender = self.connect_sender(sni).await?;
        std::future::poll_fn(|cx| sender.poll_ready(cx)).await?;
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let pooled = PooledH2Sender { id, sender };
        *shard.sender.lock().await = Some(pooled.clone());
        Ok((start, pooled))
    }
}

/// HTTP/3 Background Service for Pingora powered by Quinn
pub struct Http3Service {
    config: Arc<Config>,
    cert_store: Arc<CertStore>,
    listen_addr: String,
    h2_target: (String, bool),
    h2_pool_size: usize,
}

impl Http3Service {
    pub fn new(
        config: Arc<Config>,
        cert_store: Arc<CertStore>,
        listen_addr: String,
        h2_target: (String, bool),
    ) -> Self {
        let default_pool_size = config
            .listen
            .http3_h2_pool_size
            .unwrap_or_else(|| {
                let threads = config
                    .server
                    .threads
                    .unwrap_or_else(|| {
                        std::thread::available_parallelism()
                            .map(|n| n.get())
                            .unwrap_or(1)
                    })
                    .max(1);
                (threads * 2).clamp(4, 16)
            })
            .max(1);

        Self {
            config,
            cert_store,
            listen_addr,
            h2_target,
            h2_pool_size: default_pool_size,
        }
    }

    pub fn with_h2_pool_size(mut self, pool_size: usize) -> Self {
        self.h2_pool_size = pool_size.max(1);
        self
    }

    fn create_quinn_server_config(
        &self,
    ) -> Result<quinn::ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
        // Keep rustls on ring to avoid aws-lc-sys symbol conflicts with BoringSSL (boring-sys)
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(DynamicQuicCertResolver::new(
                self.cert_store.clone(),
            )));

        tls_config.alpn_protocols = vec![b"h3".to_vec()];
        tls_config.max_early_data_size = u32::MAX;

        let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));

        let mut transport = quinn::TransportConfig::default();
        let use_bbr = self
            .config
            .listen
            .http3_congestion_control
            .as_deref()
            .map(|s| !s.eq_ignore_ascii_case("cubic"))
            .unwrap_or(true);
        if use_bbr {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }

        if let Some(idle_secs) = self
            .config
            .timeouts
            .http3_max_idle_timeout_secs
            .filter(|&s| s > 0)
        {
            transport.max_idle_timeout(Some(Duration::from_secs(idle_secs).try_into()?));
        } else {
            transport.max_idle_timeout(None);
        }

        let keep_alive = self
            .config
            .timeouts
            .effective_http3_keep_alive_interval_secs()
            .map(Duration::from_secs);
        transport.keep_alive_interval(keep_alive);

        let conn_win = self
            .config
            .listen
            .http3_connection_window_size
            .unwrap_or(H2_CONNECTION_WINDOW_SIZE);
        let stream_win = self
            .config
            .listen
            .http3_stream_window_size
            .unwrap_or(H2_STREAM_WINDOW_SIZE);
        let max_streams = self
            .config
            .listen
            .http3_max_concurrent_streams
            .unwrap_or(DEFAULT_HTTP3_MAX_CONCURRENT_STREAMS);

        transport.receive_window(quinn::VarInt::from_u32(conn_win));
        transport.stream_receive_window(quinn::VarInt::from_u32(stream_win));
        transport.send_window(u64::from(conn_win));
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(max_streams));
        transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(max_streams));

        server_config.transport_config(Arc::new(transport));
        Ok(server_config)
    }
}

#[async_trait]
impl BackgroundService for Http3Service {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        info!("Starting HTTP/3 (Quinn) listener on UDP {}", self.listen_addr);
        info!(
            "HTTP/3 will reverse-proxy requests to HTTP/2 at {} (TLS: {}, pool_shards: {})",
            self.h2_target.0, self.h2_target.1, self.h2_pool_size
        );

        let listen_sock_addr: SocketAddr = match self.listen_addr.parse() {
            Ok(a) => a,
            Err(e) => {
                error!("Invalid HTTP/3 listen address '{}': {}", self.listen_addr, e);
                return;
            }
        };

        let server_config = match self.create_quinn_server_config() {
            Ok(cfg) => cfg,
            Err(e) => {
                error!("Failed to initialize Quinn server config: {}", e);
                return;
            }
        };

        let endpoint = match quinn::Endpoint::server(server_config, listen_sock_addr) {
            Ok(ep) => ep,
            Err(e) => {
                error!(
                    "Failed to bind HTTP/3 Quinn UDP endpoint on {}: {}",
                    self.listen_addr, e
                );
                return;
            }
        };

        let h3_listen_port = endpoint
            .local_addr()
            .map(|a| a.port())
            .unwrap_or_else(|_| listen_sock_addr.port());

        let stream_win = self
            .config
            .listen
            .http3_stream_window_size
            .unwrap_or(H2_STREAM_WINDOW_SIZE);
        let conn_win = self
            .config
            .listen
            .http3_connection_window_size
            .unwrap_or(H2_CONNECTION_WINDOW_SIZE);
        let max_streams = self
            .config
            .listen
            .http3_max_concurrent_streams
            .unwrap_or(DEFAULT_HTTP3_MAX_CONCURRENT_STREAMS) as usize;

        let h2_pool = match H2ClientPool::new(
            self.h2_target.0.clone(),
            self.h2_target.1,
            stream_win,
            conn_win,
            max_streams,
            self.h2_pool_size,
        ) {
            Ok(pool) => pool,
            Err(e) => {
                error!("Failed to initialize local H2 client pool: {}", e);
                return;
            }
        };

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    info!("HTTP/3 listener shutting down");
                    endpoint.close(0u32.into(), b"server shutting down");
                    break;
                }
                incoming_opt = endpoint.accept() => {
                    let Some(incoming) = incoming_opt else {
                        break;
                    };
                    let peer_addr = incoming.remote_address();
                    let h2_pool = h2_pool.clone();

                    tokio::spawn(async move {
                        let quinn_conn = match incoming.await {
                            Ok(c) => c,
                            Err(e) => {
                                trace!("QUIC handshake failed from {}: {}", peer_addr, e);
                                return;
                            }
                        };

                        debug!("QUIC connection established from {}", peer_addr);
                        let mut h3_builder = h3::server::builder();
                        h3_builder.send_grease(false);
                        let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
                            match h3_builder.build(h3_quinn::Connection::new(quinn_conn)).await {
                                Ok(c) => c,
                                Err(e) => {
                                    debug!(
                                        "Failed to initialize HTTP/3 connection from {}: {}",
                                        peer_addr, e
                                    );
                                    return;
                                }
                            };

                        loop {
                            match h3_conn.accept().await {
                                Ok(Some(resolver)) => {
                                    let h2_pool = h2_pool.clone();
                                    tokio::spawn(async move {
                                        match resolver.resolve_request().await {
                                            Ok((req, stream)) => {
                                                handle_h3_stream(
                                                    req,
                                                    stream,
                                                    peer_addr,
                                                    h3_listen_port,
                                                    h2_pool,
                                                )
                                                .await;
                                            }
                                            Err(e) => {
                                                debug!(
                                                    "Failed to resolve HTTP/3 request from {}: {}",
                                                    peer_addr, e
                                                );
                                            }
                                        }
                                    });
                                }
                                Ok(None) => {
                                    debug!("HTTP/3 connection closed cleanly by {}", peer_addr);
                                    break;
                                }
                                Err(e) => {
                                    trace!("HTTP/3 accept error from {}: {}", peer_addr, e);
                                    break;
                                }
                            }
                        }
                    });
                }
            }
        }
    }
}

async fn send_h3_error(
    send_stream: &mut h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    status: u16,
    message: &str,
) {
    if let Ok(resp) = http::Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(())
    {
        if send_stream.send_response(resp).await.is_ok() {
            let _ = send_stream
                .send_data(Bytes::copy_from_slice(message.as_bytes()))
                .await;
            let _ = send_stream.finish().await;
        }
    }
}

enum H2CapOrReset {
    Reset,
    Cap(Option<Result<usize, h2::Error>>),
}

async fn send_h2_data_with_flow_control(
    h2_send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_of_stream: bool,
) -> Result<(), h2::Error> {
    if data.is_empty() {
        return h2_send.send_data(data, end_of_stream);
    }
    while !data.is_empty() {
        let want = data.len();
        h2_send.reserve_capacity(want);
        let ev = std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(_) = h2_send.poll_reset(cx) {
                return std::task::Poll::Ready(H2CapOrReset::Reset);
            }
            match h2_send.poll_capacity(cx) {
                std::task::Poll::Ready(cap) => std::task::Poll::Ready(H2CapOrReset::Cap(cap)),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        })
        .await;
        match ev {
            H2CapOrReset::Reset | H2CapOrReset::Cap(None) => {
                return Err(h2::Reason::CANCEL.into());
            }
            H2CapOrReset::Cap(Some(Ok(cap))) if cap > 0 => {
                let to_send = data.split_to(want.min(cap));
                let is_last = data.is_empty() && end_of_stream;
                h2_send.send_data(to_send, is_last)?;
            }
            H2CapOrReset::Cap(Some(Ok(_))) => {}
            H2CapOrReset::Cap(Some(Err(e))) => return Err(e),
        }
    }
    Ok(())
}

enum ReqForwardOutcome {
    HalfClosed,
    UpstreamWriteClosed,
    DownstreamAborted,
}

async fn forward_h3_req_to_h2(
    h3_recv: &mut h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    h2_send_stream: &mut h2::SendStream<Bytes>,
    first_chunk: Option<Bytes>,
    client_addr: SocketAddr,
) -> ReqForwardOutcome {
    if let Some(first_bytes) = first_chunk {
        if let Err(e) = send_h2_data_with_flow_control(h2_send_stream, first_bytes, false).await {
            debug!(
                "Error forwarding initial H3 request chunk to local H2 for {}: {}",
                client_addr, e
            );
            return ReqForwardOutcome::UpstreamWriteClosed;
        }
    }

    loop {
        let recv_res = tokio::select! {
            biased;
            reset_res = std::future::poll_fn(|cx| h2_send_stream.poll_reset(cx)) => {
                debug!(
                    "Local H2 send stream reset while reading H3 request for {}: {:?}",
                    client_addr, reset_res
                );
                return ReqForwardOutcome::UpstreamWriteClosed;
            }
            res = h3_recv.recv_data() => res,
        };
        match recv_res {
            Ok(Some(mut buf)) => {
                let len = buf.remaining();
                if len > 0 {
                    let chunk = buf.copy_to_bytes(len);
                    if let Err(e) =
                        send_h2_data_with_flow_control(h2_send_stream, chunk, false).await
                    {
                        debug!(
                            "Local H2 send closed while streaming H3 body for {}: {}",
                            client_addr, e
                        );
                        return ReqForwardOutcome::UpstreamWriteClosed;
                    }
                }
            }
            Ok(None) => match h3_recv.recv_trailers().await {
                Ok(Some(trailers)) if !trailers.is_empty() => {
                    let _ = h2_send_stream.send_trailers(trailers);
                    return ReqForwardOutcome::HalfClosed;
                }
                Ok(_) => {
                    let _ = h2_send_stream.send_data(Bytes::new(), true);
                    return ReqForwardOutcome::HalfClosed;
                }
                Err(e) => {
                    debug!("Error reading H3 request trailers from {}: {}", client_addr, e);
                    h2_send_stream.send_reset(h2::Reason::CANCEL);
                    return ReqForwardOutcome::DownstreamAborted;
                }
            },
            Err(e) => {
                debug!("Error streaming H3 request body from {}: {}", client_addr, e);
                h2_send_stream.send_reset(h2::Reason::CANCEL);
                return ReqForwardOutcome::DownstreamAborted;
            }
        }
    }
}

async fn forward_h2_resp_to_h3(
    response_fut: h2::client::ResponseFuture,
    h3_send: &mut h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    client_addr: SocketAddr,
) -> bool {
    let (head, mut recv_body) = match response_fut.await {
        Ok(r) => r.into_parts(),
        Err(e) => {
            error!("Error receiving response from local HTTP/2: {}", e);
            send_h3_error(
                h3_send,
                502,
                "Bad Gateway: error receiving response from local HTTP/2",
            )
            .await;
            return false;
        }
    };

    let mut resp_builder = http::Response::builder().status(head.status);
    for (name, val) in head.headers.iter() {
        let n_str = name.as_str();
        if n_str.eq_ignore_ascii_case("connection")
            || n_str.eq_ignore_ascii_case("keep-alive")
            || n_str.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        resp_builder = resp_builder.header(name, val);
    }

    let h3_response = match resp_builder.body(()) {
        Ok(r) => r,
        Err(e) => {
            error!("Failed to build HTTP/3 response header: {}", e);
            h3_send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return false;
        }
    };

    if let Err(e) = h3_send.send_response(h3_response).await {
        debug!("Failed to send HTTP/3 response headers to {}: {}", client_addr, e);
        return false;
    }

    while let Some(chunk_res) = recv_body.data().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                error!("Error reading response body chunk from HTTP/2: {}", e);
                h3_send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                return false;
            }
        };

        let chunk_len = chunk.len();
        if chunk_len > 0 {
            if let Err(e) = h3_send.send_data(chunk).await {
                debug!("Failed to send HTTP/3 response body to {}: {}", client_addr, e);
                return false;
            }
            let _ = recv_body.flow_control().release_capacity(chunk_len);
        }
    }

    match recv_body.trailers().await {
        Ok(Some(trailers)) if !trailers.is_empty() => {
            if let Err(e) = h3_send.send_trailers(trailers).await {
                debug!("Failed to send HTTP/3 trailers to {}: {}", client_addr, e);
                return false;
            }
        }
        Ok(_) => {}
        Err(e) => {
            debug!("Error reading HTTP/2 response trailers for {}: {}", client_addr, e);
            h3_send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return false;
        }
    }

    if let Err(e) = h3_send.finish().await {
        trace!("Failed to finish HTTP/3 stream for {}: {}", client_addr, e);
        return false;
    }
    true
}

async fn handle_h3_stream(
    req: http::Request<()>,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    client_addr: SocketAddr,
    h3_listen_port: u16,
    h2_pool: H2ClientPool,
) {
    let (mut h3_send, mut h3_recv) = stream.split();

    let (parts, _) = req.into_parts();
    let method = parts.method;
    let orig_uri = parts.uri;

    let scheme = orig_uri.scheme_str().unwrap_or("https").to_string();
    let authority = orig_uri
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            parts
                .headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "localhost".to_string());

    let path_and_query = orig_uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    let uri_str = if path_and_query.starts_with('/') {
        format!("{}://{}{}", scheme, authority, path_and_query)
    } else {
        format!("{}://{}/{}", scheme, authority, path_and_query)
    };

    let target_uri: http::Uri = match uri_str.parse() {
        Ok(u) => u,
        Err(_) => {
            send_h3_error(&mut h3_send, 400, "Bad Request URI").await;
            return;
        }
    };

    let is_typically_bodyless = matches!(
        method,
        http::Method::GET
            | http::Method::HEAD
            | http::Method::DELETE
            | http::Method::OPTIONS
            | http::Method::TRACE
    ) && parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
        == 0;

    let mut req_builder = http::Request::builder().method(method).uri(target_uri);

    let mut has_host = false;
    let mut has_te = false;
    let mut is_grpc_content = false;
    let mut existing_xff: Option<String> = None;
    let mut existing_via: Option<String> = None;

    for (name, val) in parts.headers.iter() {
        let n_str = name.as_str();
        if n_str.starts_with(':') {
            continue;
        }
        if n_str.eq_ignore_ascii_case("connection")
            || n_str.eq_ignore_ascii_case("keep-alive")
            || n_str.eq_ignore_ascii_case("transfer-encoding")
            || n_str.eq_ignore_ascii_case("upgrade")
            || n_str.eq_ignore_ascii_case("x-real-ip")
            || n_str.eq_ignore_ascii_case("x-forwarded-proto")
            || n_str.eq_ignore_ascii_case("x-forwarded-port")
            || n_str.eq_ignore_ascii_case("x-forwarded-host")
        {
            continue;
        }
        if n_str.eq_ignore_ascii_case("x-forwarded-for") {
            if let Ok(v_str) = val.to_str() {
                existing_xff = Some(v_str.to_string());
            }
            continue;
        }
        if n_str.eq_ignore_ascii_case("via") {
            if let Ok(v_str) = val.to_str() {
                existing_via = Some(v_str.to_string());
            }
            continue;
        }
        if n_str.eq_ignore_ascii_case("host") {
            has_host = true;
        } else if n_str.eq_ignore_ascii_case("te") {
            has_te = true;
        } else if n_str.eq_ignore_ascii_case("content-type") {
            if let Ok(v_str) = val.to_str() {
                is_grpc_content = v_str.starts_with("application/grpc");
            }
        }
        req_builder = req_builder.header(name, val);
    }

    if !has_host {
        req_builder = req_builder.header("host", &authority);
    }
    if is_grpc_content && !has_te {
        req_builder = req_builder.header("te", "trailers");
    }

    let client_ip_str = client_addr.ip().to_string();
    let new_xff = match existing_xff {
        Some(xff) => format!("{}, {}", xff, client_ip_str),
        None => client_ip_str.clone(),
    };
    let new_via = match existing_via {
        Some(via) => format!("{}, HTTP/3 raddy", via),
        None => "HTTP/3 raddy".to_string(),
    };

    req_builder = req_builder
        .header("x-forwarded-for", new_xff)
        .header("x-real-ip", &client_ip_str)
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-port", h3_listen_port.to_string())
        .header("x-forwarded-host", &authority)
        .header("via", new_via);

    let h2_request = match req_builder.body(()) {
        Ok(r) => r,
        Err(e) => {
            send_h3_error(
                &mut h3_send,
                500,
                &format!("Failed to build proxy request: {e}"),
            )
            .await;
            return;
        }
    };

    // For GET/HEAD/DELETE without content-length, peek to see if stream is already finished.
    // For POST/PUT/streaming requests, open the H2 stream immediately without blocking on first body frame.
    let first_chunk = if is_typically_bodyless {
        match h3_recv.recv_data().await {
            Ok(Some(mut buf)) => {
                let len = buf.remaining();
                if len > 0 {
                    Some(buf.copy_to_bytes(len))
                } else {
                    None
                }
            }
            Ok(None) => None,
            Err(e) => {
                debug!("Error reading HTTP/3 request body from {}: {}", client_addr, e);
                return;
            }
        }
    } else {
        None
    };

    let sni_host = authority.split(':').next().unwrap_or("localhost");
    let is_body_empty = is_typically_bodyless && first_chunk.is_none();

    let (response_fut, mut h2_send_stream) = {
        let (shard_idx, mut pooled) = match h2_pool.acquire_sender(sni_host).await {
            Ok(pair) => pair,
            Err(e) => {
                error!("Failed to connect to local HTTP/2 listener: {}", e);
                send_h3_error(
                    &mut h3_send,
                    502,
                    "Bad Gateway: unable to connect to local HTTP/2 listener",
                )
                .await;
                return;
            }
        };

        let retry_req = h2_request.clone();
        match pooled.sender.send_request(h2_request, is_body_empty) {
            Ok(res) => res,
            Err(first_err) => {
                h2_pool.evict_if_same(shard_idx, pooled.id).await;
                let (retry_idx, mut retry_pooled) = match h2_pool.acquire_sender(sni_host).await {
                    Ok(pair) => pair,
                    Err(e) => {
                        error!(
                            "Failed to reconnect to local HTTP/2 listener after '{}': {}",
                            first_err, e
                        );
                        send_h3_error(
                            &mut h3_send,
                            502,
                            "Bad Gateway: unable to connect to local HTTP/2 listener",
                        )
                        .await;
                        return;
                    }
                };
                match retry_pooled.sender.send_request(retry_req, is_body_empty) {
                    Ok(res) => res,
                    Err(e) => {
                        h2_pool.evict_if_same(retry_idx, retry_pooled.id).await;
                        error!("Failed to send request to local HTTP/2: {}", e);
                        send_h3_error(
                            &mut h3_send,
                            502,
                            "Bad Gateway: error sending request to local HTTP/2",
                        )
                        .await;
                        return;
                    }
                }
            }
        }
    };

    if is_body_empty {
        forward_h2_resp_to_h3(response_fut, &mut h3_send, client_addr).await;
        return;
    }

    let cancel_upload = Notify::new();
    let cancel_resp = Notify::new();

    let req_fut = async {
        tokio::select! {
            biased;
            _ = cancel_upload.notified() => {
                h2_send_stream.send_reset(h2::Reason::CANCEL);
                h3_recv.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            }
            outcome = forward_h3_req_to_h2(
                &mut h3_recv,
                &mut h2_send_stream,
                first_chunk,
                client_addr,
            ) => {
                match outcome {
                    ReqForwardOutcome::HalfClosed => {}
                    ReqForwardOutcome::UpstreamWriteClosed => {
                        h3_recv.stop_sending(h3::error::Code::H3_NO_ERROR);
                    }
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
                h3_send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            }
            clean = forward_h2_resp_to_h3(response_fut, &mut h3_send, client_addr) => {
                if !clean {
                    cancel_upload.notify_one();
                }
            }
        }
    };

    tokio::join!(req_fut, resp_fut);
}
