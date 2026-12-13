use bytes::Bytes;
use pingora::apps::{HttpServerOptions, ServerApp};
use pingora::protocols::l4::stream::Stream;
use pingora::protocols::{GetSocketDigest, SocketDigest};
use pingora::proxy::HttpProxy;
use pingora::server::configuration::ServerConf;
use std::net::SocketAddr;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Barrier, Notify};

async fn spawn_raddy_h2c_proxy(
    config: Arc<raddy::config::Config>,
    is_tls_mode: bool,
) -> (SocketAddr, tokio::sync::watch::Sender<bool>) {
    let challenge_store = Arc::new(raddy::acme::ChallengeStore::new());
    let proxy_service = if is_tls_mode {
        raddy::proxy::ProxyService::new(config, true, challenge_store)
    } else {
        raddy::proxy::ProxyService::new_internal_h3(config, challenge_store)
    };

    let mut http_proxy = HttpProxy::new(proxy_service, Arc::new(ServerConf::default()));
    http_proxy.handle_init_modules();
    let mut server_opts = HttpServerOptions::default();
    server_opts.h2c = true;
    http_proxy.server_options = Some(server_opts);

    let mut h2_opts = pingora::protocols::http::v2::server::default_h2_options();
    h2_opts.initial_window_size(8 * 1024 * 1024);
    h2_opts.initial_connection_window_size(32 * 1024 * 1024);
    h2_opts.max_frame_size(64 * 1024);
    h2_opts.max_concurrent_streams(512);
    http_proxy.h2_options = Some(h2_opts);

    let app = Arc::new(http_proxy);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    tokio::spawn(async move {
        let mut rx = shutdown_rx.clone();
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let _ = tcp.set_nodelay(true);
                    let app_c = Arc::clone(&app);
                    let sd = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let raw_fd = tcp.as_raw_fd();
                        let mut stream = Stream::from(tcp);
                        stream.set_socket_digest(SocketDigest::from_raw_fd(raw_fd));
                        let _ = ServerApp::process_new(&app_c, Box::new(stream), &sd).await;
                    });
                }
            }
        }
    });

    (addr, shutdown_tx)
}

#[tokio::test]
async fn test_h2_bidi_unbounded_20mib_full_duplex_and_grpc_trailers() {
    let _ = env_logger::builder().is_test(true).try_init();

    // 1. Upstream H2 gRPC echo server verifying headers, path/host rewrite, trailers, and reset
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let saw_expected_req = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let aborted_seen = Arc::new(Notify::new());
    let saw_expected_clone = Arc::clone(&saw_expected_req);
    let aborted_clone = Arc::clone(&aborted_seen);

    tokio::spawn(async move {
        while let Ok((socket, _)) = upstream_listener.accept().await {
            let _ = socket.set_nodelay(true);
            let saw_expected = Arc::clone(&saw_expected_clone);
            let aborted = Arc::clone(&aborted_clone);
            tokio::spawn(async move {
                let mut builder = h2::server::Builder::new();
                builder
                    .initial_window_size(8 * 1024 * 1024)
                    .initial_connection_window_size(32 * 1024 * 1024)
                    .max_frame_size(64 * 1024);
                if let Ok(mut conn) = builder.handshake(socket).await {
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let saw_expected = Arc::clone(&saw_expected);
                        let aborted = Arc::clone(&aborted);
                        tokio::spawn(async move {
                            let te_ok = req
                                .headers()
                                .get("te")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| v.eq_ignore_ascii_case("trailers"));
                            let path_ok = req.uri().path() == "/v2/Echo/Stream";
                            let auth_ok = req
                                .uri()
                                .authority()
                                .map(|a| a.as_str())
                                == Some("custom.internal");
                            let xff_ok = req.headers().get("x-forwarded-for").is_some();
                            if te_ok && path_ok && auth_ok && xff_ok {
                                saw_expected.store(true, Ordering::Release);
                            }

                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("x-secret-upstream", "should-be-hidden")
                                .body(())
                                .unwrap();
                            let mut send = respond.send_response(resp, false).unwrap();
                            let mut recv = req.into_body();

                            while let Some(item) = recv.data().await {
                                match item {
                                    Ok(mut chunk) => {
                                        let len = chunk.len();
                                        while !chunk.is_empty() {
                                            let want = chunk.len();
                                            send.reserve_capacity(want);
                                            match std::future::poll_fn(|cx| send.poll_capacity(cx))
                                                .await
                                            {
                                                Some(Ok(cap)) if cap > 0 => {
                                                    let piece = chunk.split_to(want.min(cap));
                                                    if send.send_data(piece, false).is_err() {
                                                        return;
                                                    }
                                                }
                                                _ => return,
                                            }
                                        }
                                        let _ = recv.flow_control().release_capacity(len);
                                    }
                                    Err(_) => {
                                        aborted.notify_waiters();
                                        return;
                                    }
                                }
                            }

                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            trailers.insert("grpc-message", "ok".parse().unwrap());
                            let _ = send.send_trailers(trailers);
                        });
                    }
                }
            });
        }
    });

    // 2. Start raddy ProxyService over Pingora H2 server
    let yaml = format!(
        r#"
listen:
  address: "127.0.0.1"
  https_port: 8443
  http3: true
  tls:
    - domains: ["grpc.example.com"]
      source:
        type: file
        cert_path: "none"
        key_path: "none"
routes:
  - host: "grpc.example.com"
    upstream:
      url: "http://{upstream_addr}"
      protocol: grpc
    rewrite:
      pattern: "^/old/(.*)$"
      to: "/v2/$1"
    headers:
      Host: "custom.internal"
    hide_headers:
      - "x-secret-upstream"
"#
    );
    let mut cfg: raddy::config::Config = serde_yaml::from_str(&yaml).unwrap();
    cfg.routes[0].rewrite_regex = Some(regex::Regex::new("^/old/(.*)$").unwrap());
    let config: Arc<raddy::config::Config> = Arc::new(cfg);
    let (proxy_addr, shutdown_tx) = spawn_raddy_h2c_proxy(config, true).await;

    // 3. Connect downstream H2 client
    let tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let mut cbuilder = h2::client::Builder::new();
    cbuilder
        .initial_window_size(8 * 1024 * 1024)
        .initial_connection_window_size(32 * 1024 * 1024)
        .max_frame_size(64 * 1024);
    let (mut client, conn) = cbuilder.handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 4. Unthrottled 20 MiB (> 2.5x 8 MiB H2 stream window!) full-duplex streaming test!
    // Under Pingora's old single-select `proxy_h2`, this deadlocks around ~8 MiB.
    const CHUNK_SIZE: usize = 64 * 1024;
    const CHUNKS: usize = 320; // 20 MiB
    const TOTAL_BYTES: usize = CHUNK_SIZE * CHUNKS;

    let req = http::Request::builder()
        .method("POST")
        .uri("https://grpc.example.com/old/Echo/Stream")
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (resp_fut, mut c_send) = client.send_request(req, false).unwrap();

    let send_task = tokio::spawn(async move {
        let payload = vec![0xA5u8; CHUNK_SIZE];
        for i in 0..CHUNKS {
            let mut chunk = payload.clone();
            chunk[0] = (i & 0xFF) as u8;
            let mut bytes = Bytes::from(chunk);
            while !bytes.is_empty() {
                let want = bytes.len();
                c_send.reserve_capacity(want);
                let cap = std::future::poll_fn(|cx| c_send.poll_capacity(cx))
                    .await
                    .unwrap()
                    .unwrap();
                let piece = bytes.split_to(want.min(cap));
                c_send.send_data(piece, false).unwrap();
            }
        }
        c_send.send_data(Bytes::new(), true).unwrap();
    });

    let recv_task = tokio::spawn(async move {
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert!(
            resp.headers().get("x-secret-upstream").is_none(),
            "hide_headers should strip x-secret-upstream"
        );
        assert_eq!(
            resp.headers().get("alt-svc").and_then(|v| v.to_str().ok()),
            Some("h3=\":8443\"; ma=86400")
        );
        let mut body = resp.into_body();
        let mut total = 0usize;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let len = chunk.len();
            total += len;
            let _ = body.flow_control().release_capacity(len);
        }
        assert_eq!(total, TOTAL_BYTES);
        let trailers = body.trailers().await.unwrap().expect("expected grpc trailers");
        assert_eq!(
            trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
            Some("0")
        );
        assert_eq!(
            trailers.get("grpc-message").and_then(|v| v.to_str().ok()),
            Some("ok")
        );
    });

    let (send_res, recv_res) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(send_task, recv_task)
    })
    .await
    .expect("20 MiB full-duplex H2 stream must complete without deadlock");
    send_res.unwrap();
    recv_res.unwrap();

    assert!(
        saw_expected_req.load(Ordering::Acquire),
        "upstream did not observe expected te:trailers, rewritten path, custom Host, or XFF"
    );

    // 5. Client stream cancellation mid-stream propagates reset promptly to upstream
    let req2 = http::Request::builder()
        .method("POST")
        .uri("https://grpc.example.com/old/Echo/Stream")
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (resp_fut2, mut c_send2) = client.send_request(req2, false).unwrap();
    c_send2.send_data(Bytes::from("hello"), false).unwrap();
    let resp2 = resp_fut2.await.unwrap();
    assert_eq!(resp2.status().as_u16(), 200);
    drop(resp2);
    c_send2.send_reset(h2::Reason::CANCEL);

    tokio::time::timeout(Duration::from_secs(2), aborted_seen.notified())
        .await
        .expect("upstream H2 stream should observe client cancellation promptly");

    drop(shutdown_tx);
}

#[tokio::test]
async fn test_h2_bidi_128_concurrent_streams_pool_scaling() {
    let _ = env_logger::builder().is_test(true).try_init();

    // Upstream counting distinct TCP connections & synchronizing 64+ concurrent open streams
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let upstream_conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_clone = Arc::clone(&upstream_conn_count);

    const TOTAL_STREAMS: usize = 128;
    // Barrier ensures all 128 streams are simultaneously open across upstream connections!
    let open_barrier = Arc::new(Barrier::new(TOTAL_STREAMS));

    tokio::spawn(async move {
        while let Ok((socket, _)) = upstream_listener.accept().await {
            let _ = socket.set_nodelay(true);
            conn_count_clone.fetch_add(1, Ordering::AcqRel);
            let barrier = Arc::clone(&open_barrier);
            tokio::spawn(async move {
                let mut builder = h2::server::Builder::new();
                builder.max_concurrent_streams(256);
                if let Ok(mut conn) = builder.handshake(socket).await {
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let barrier = Arc::clone(&barrier);
                        tokio::spawn(async move {
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let mut send = respond.send_response(resp, false).unwrap();
                            barrier.wait().await;
                            let mut recv = req.into_body();
                            while let Some(Ok(chunk)) = recv.data().await {
                                let _ = recv.flow_control().release_capacity(chunk.len());
                                if send.send_data(chunk, false).is_err() {
                                    return;
                                }
                            }
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            let _ = send.send_trailers(trailers);
                        });
                    }
                }
            });
        }
    });

    // Configure max_h2_streams = 8 -> 128 concurrent streams must elastically scale to >= 16 conns!
    let yaml = format!(
        r#"
listen:
  address: "127.0.0.1"
routes:
  - host: "pool.example.com"
    upstream:
      url: "http://{upstream_addr}"
      protocol: grpc
      max_h2_streams: 8
"#
    );
    let config: Arc<raddy::config::Config> = Arc::new(serde_yaml::from_str(&yaml).unwrap());
    let (proxy_addr, shutdown_tx) = spawn_raddy_h2c_proxy(config, false).await;

    // Downstream client with 2 connections (max 512 streams each) launching 128 concurrent streams
    let mut clients = Vec::new();
    for _ in 0..2 {
        let tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let (client, conn) = h2::client::Builder::new()
            .initial_window_size(1024 * 1024)
            .handshake(tcp)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        clients.push(client);
    }

    let mut handles = Vec::with_capacity(TOTAL_STREAMS);
    for i in 0..TOTAL_STREAMS {
        let mut client = clients[i % clients.len()].clone();
        handles.push(tokio::spawn(async move {
            let req = http::Request::builder()
                .method("POST")
                .uri("http://pool.example.com/Echo/Stream")
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let (resp_fut, mut send) = client.send_request(req, false).unwrap();
            let payload = format!("stream-{i:03}");
            send.send_data(Bytes::from(payload.clone()), false).unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            send.send_data(Bytes::new(), true).unwrap();
            let mut body = resp.into_body();
            let mut got = Vec::new();
            while let Some(chunk) = body.data().await {
                let c = chunk.unwrap();
                let len = c.len();
                got.extend_from_slice(&c);
                let _ = body.flow_control().release_capacity(len);
            }
            assert_eq!(got, payload.as_bytes());
            let trailers = body.trailers().await.unwrap().unwrap();
            assert_eq!(
                trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
                Some("0")
            );
        }));
    }

    tokio::time::timeout(Duration::from_secs(15), async {
        for h in handles {
            h.await.unwrap();
        }
    })
    .await
    .expect("128 concurrent streams across max_h2_streams=8 should complete without deadlock");

    let opened = upstream_conn_count.load(Ordering::Acquire);
    assert!(
        opened >= 16,
        "expected elastic H2 pool to open >= 16 upstream connections for 128 concurrent streams at max_h2_streams=8, got {opened}"
    );

    drop(shutdown_tx);
}

#[tokio::test]
async fn test_h2_bidi_half_close_response_before_request_eof() {
    let _ = env_logger::builder().is_test(true).try_init();

    // Simulates rev_grpc: upstream finishes response (END_STREAM + trailers or headers-only EOS)
    // FIRST, while keeping request RecvStream open to receive the remaining MiBs from downstream.
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let case1_bytes = Arc::new(AtomicUsize::new(0));
    let case1_done = Arc::new(Notify::new());
    let case2_bytes = Arc::new(AtomicUsize::new(0));
    let case2_done = Arc::new(Notify::new());

    let c1_bytes_srv = Arc::clone(&case1_bytes);
    let c1_done_srv = Arc::clone(&case1_done);
    let c2_bytes_srv = Arc::clone(&case2_bytes);
    let c2_done_srv = Arc::clone(&case2_done);

    tokio::spawn(async move {
        while let Ok((socket, _)) = upstream_listener.accept().await {
            let _ = socket.set_nodelay(true);
            let c1_b = Arc::clone(&c1_bytes_srv);
            let c1_d = Arc::clone(&c1_done_srv);
            let c2_b = Arc::clone(&c2_bytes_srv);
            let c2_d = Arc::clone(&c2_done_srv);
            tokio::spawn(async move {
                let mut builder = h2::server::Builder::new();
                builder
                    .initial_window_size(8 * 1024 * 1024)
                    .initial_connection_window_size(32 * 1024 * 1024);
                if let Ok(mut conn) = builder.handshake(socket).await {
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let path = req.uri().path().to_string();
                        let c1_b = Arc::clone(&c1_b);
                        let c1_d = Arc::clone(&c1_d);
                        let c2_b = Arc::clone(&c2_b);
                        let c2_d = Arc::clone(&c2_d);
                        tokio::spawn(async move {
                            match path.as_str() {
                                "/half-close-with-trailers" => {
                                    // Immediately send response body + END_STREAM trailers BEFORE draining request
                                    let resp = http::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/grpc")
                                        .body(())
                                        .unwrap();
                                    let mut send = respond.send_response(resp, false).unwrap();
                                    send.send_data(Bytes::from_static(b"resp-first"), false)
                                        .unwrap();
                                    let mut trailers = http::HeaderMap::new();
                                    trailers.insert("grpc-status", "0".parse().unwrap());
                                    send.send_trailers(trailers).unwrap();

                                    // Now keep draining remaining 8 MiB from request RecvStream
                                    let mut recv = req.into_body();
                                    while let Some(item) = recv.data().await {
                                        let chunk = item.expect("upstream request stream must not be reset on clean response EOF");
                                        let len = chunk.len();
                                        c1_b.fetch_add(len, Ordering::AcqRel);
                                        let _ = recv.flow_control().release_capacity(len);
                                    }
                                    c1_d.notify_waiters();
                                }
                                "/half-close-headers-eos" => {
                                    // Send headers with END_STREAM immediately (`resp_eos = true`)
                                    let resp = http::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/grpc")
                                        .header("grpc-status", "0")
                                        .body(())
                                        .unwrap();
                                    let _ = respond.send_response(resp, true).unwrap();

                                    // Keep draining remaining 2 MiB from request RecvStream
                                    let mut recv = req.into_body();
                                    while let Some(item) = recv.data().await {
                                        let chunk = item.expect("upstream request stream must not be reset after headers-only EOS");
                                        let len = chunk.len();
                                        c2_b.fetch_add(len, Ordering::AcqRel);
                                        let _ = recv.flow_control().release_capacity(len);
                                    }
                                    c2_d.notify_waiters();
                                }
                                _ => {
                                    // Normal server ignoring request body: drops RecvStream -> sends RST_STREAM(NO_ERROR)
                                    drop(req);
                                    let resp = http::Response::builder().status(200).body(()).unwrap();
                                    let mut send = respond.send_response(resp, false).unwrap();
                                    send.send_data(Bytes::from_static(b"ignored-req"), true)
                                        .unwrap();
                                }
                            }
                        });
                    }
                }
            });
        }
    });

    let yaml = format!(
        r#"
listen:
  address: "127.0.0.1"
routes:
  - host: "rev.example.com"
    upstream:
      url: "http://{upstream_addr}"
      protocol: grpc
"#
    );
    let config: Arc<raddy::config::Config> = Arc::new(serde_yaml::from_str(&yaml).unwrap());
    let (proxy_addr, shutdown_tx) = spawn_raddy_h2c_proxy(config, false).await;

    let tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let (mut client, conn) = h2::client::Builder::new()
        .initial_window_size(8 * 1024 * 1024)
        .initial_connection_window_size(32 * 1024 * 1024)
        .handshake(tcp)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Case 1: Client receives full response + END_STREAM trailers FIRST, THEN sends 8 MiB tail!
    let req1 = http::Request::builder()
        .method("POST")
        .uri("http://rev.example.com/half-close-with-trailers")
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (resp_fut1, mut send1) = client.send_request(req1, false).unwrap();
    let resp1 = resp_fut1.await.unwrap();
    assert_eq!(resp1.status().as_u16(), 200);
    let mut body1 = resp1.into_body();
    let mut resp_bytes = Vec::new();
    while let Some(c) = body1.data().await {
        let c = c.unwrap();
        resp_bytes.extend_from_slice(&c);
        let _ = body1.flow_control().release_capacity(c.len());
    }
    assert_eq!(&resp_bytes, b"resp-first");
    let tr1 = body1.trailers().await.unwrap().unwrap();
    assert_eq!(tr1.get("grpc-status").and_then(|v| v.to_str().ok()), Some("0"));

    const TAIL1_BYTES: usize = 8 * 1024 * 1024;
    let chunk64 = Bytes::from(vec![0xCDu8; 64 * 1024]);
    for _ in 0..(TAIL1_BYTES / (64 * 1024)) {
        let mut rem = chunk64.clone();
        while !rem.is_empty() {
            let want = rem.len();
            send1.reserve_capacity(want);
            let cap = std::future::poll_fn(|cx| send1.poll_capacity(cx))
                .await
                .unwrap()
                .unwrap();
            let p = rem.split_to(want.min(cap));
            send1.send_data(p, false).unwrap();
        }
    }
    send1.send_data(Bytes::new(), true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), case1_done.notified())
        .await
        .expect("case 1 half-closed tail upload must finish");
    assert_eq!(case1_bytes.load(Ordering::Acquire), TAIL1_BYTES);

    // Case 2: Client receives headers-only END_STREAM FIRST, THEN sends 2 MiB tail!
    let req2 = http::Request::builder()
        .method("POST")
        .uri("http://rev.example.com/half-close-headers-eos")
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (resp_fut2, mut send2) = client.send_request(req2, false).unwrap();
    let resp2 = resp_fut2.await.unwrap();
    assert_eq!(resp2.status().as_u16(), 200);
    let mut body2 = resp2.into_body();
    assert!(body2.data().await.is_none());

    const TAIL2_BYTES: usize = 2 * 1024 * 1024;
    for _ in 0..(TAIL2_BYTES / (64 * 1024)) {
        let mut rem = chunk64.clone();
        while !rem.is_empty() {
            let want = rem.len();
            send2.reserve_capacity(want);
            let cap = std::future::poll_fn(|cx| send2.poll_capacity(cx))
                .await
                .unwrap()
                .unwrap();
            let p = rem.split_to(want.min(cap));
            send2.send_data(p, false).unwrap();
        }
    }
    send2.send_data(Bytes::new(), true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), case2_done.notified())
        .await
        .expect("case 2 headers-eos tail upload must finish");
    assert_eq!(case2_bytes.load(Ordering::Acquire), TAIL2_BYTES);

    // Case 3: Upstream drops request stream (`RST_STREAM(NO_ERROR)`): client gets prompt reset without leak
    let req3 = http::Request::builder()
        .method("POST")
        .uri("http://rev.example.com/drop-req")
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (resp_fut3, mut send3) = client.send_request(req3, false).unwrap();
    let resp3 = resp_fut3.await.unwrap();
    assert_eq!(resp3.status().as_u16(), 200);
    let mut body3 = resp3.into_body();
    while let Some(c) = body3.data().await {
        let c = c.unwrap();
        let _ = body3.flow_control().release_capacity(c.len());
    }
    let reset_reason = tokio::time::timeout(
        Duration::from_secs(2),
        std::future::poll_fn(|cx| send3.poll_reset(cx)),
    )
    .await
    .expect("downstream send stream should observe reset when upstream drops request");
    assert!(reset_reason.is_ok());

    drop(shutdown_tx);
}

#[tokio::test]
async fn test_h2_bidi_ipv6_loopback_upstream() {
    let _ = env_logger::builder().is_test(true).try_init();

    let Ok(upstream_listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
        // Container/environment without IPv6 loopback enabled
        return;
    };
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((socket, _)) = upstream_listener.accept().await {
            let _ = socket.set_nodelay(true);
            tokio::spawn(async move {
                if let Ok(mut conn) = h2::server::Builder::new().handshake(socket).await {
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let authority = req.uri().authority().map(|a| a.to_string()).unwrap_or_default();
                        let path = req.uri().path().to_string();
                        tokio::spawn(async move {
                            let mut recv = req.into_body();
                            let mut echoed = Vec::new();
                            while let Some(Ok(chunk)) = recv.data().await {
                                let len = chunk.len();
                                echoed.extend_from_slice(&chunk);
                                let _ = recv.flow_control().release_capacity(len);
                            }
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("x-upstream-authority", authority)
                                .header("x-upstream-path", path)
                                .body(())
                                .unwrap();
                            let mut send = respond.send_response(resp, false).unwrap();
                            send.send_data(Bytes::from(echoed), false).unwrap();
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            send.send_trailers(trailers).unwrap();
                        });
                    }
                }
            });
        }
    });

    let yaml = format!(
        r#"
listen:
  address: "127.0.0.1"
routes:
  - host: "v6.example.com"
    upstream:
      url: "http://[::1]:{}/v6"
      protocol: grpc
"#,
        upstream_addr.port()
    );
    let config: Arc<raddy::config::Config> = Arc::new(serde_yaml::from_str(&yaml).unwrap());
    let (proxy_addr, shutdown_tx) = spawn_raddy_h2c_proxy(config, false).await;

    let tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let (mut client, conn) = h2::client::Builder::new().handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("POST")
        .uri("http://v6.example.com/Echo")
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (resp_fut, mut send) = client.send_request(req, false).unwrap();
    send.send_data(Bytes::from_static(b"hello-v6"), true).unwrap();

    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        resp.headers()
            .get("x-upstream-authority")
            .and_then(|v| v.to_str().ok()),
        Some(format!("[::1]:{}", upstream_addr.port()).as_str())
    );
    assert_eq!(
        resp.headers()
            .get("x-upstream-path")
            .and_then(|v| v.to_str().ok()),
        Some("/v6/Echo")
    );
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(c) = body.data().await {
        got.extend_from_slice(&c.unwrap());
    }
    assert_eq!(&got, b"hello-v6");
    let tr = body.trailers().await.unwrap().unwrap();
    assert_eq!(tr.get("grpc-status").and_then(|v| v.to_str().ok()), Some("0"));

    drop(shutdown_tx);
}

#[tokio::test]
async fn test_h2_bidi_phase1_response_header_timeout_returns_504() {
    let _ = env_logger::builder().is_test(true).try_init();

    // Upstream H2c server accepts stream and holds it open without sending response headers
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let (hold_tx, mut hold_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        let (sock, _) = upstream_listener.accept().await.unwrap();
        let mut h2_conn = h2::server::handshake(sock).await.unwrap();
        let mut kept = Vec::new();
        loop {
            tokio::select! {
                _ = &mut hold_rx => break,
                res = h2_conn.accept() => {
                    match res {
                        Some(Ok((req, respond))) => kept.push((req, respond)),
                        _ => break,
                    }
                }
            }
        }
    });

    let yaml = format!(
        r#"
listen:
  address: "127.0.0.1"
timeouts:
  upstream_read_secs: 1
routes:
  - host: "slowhdr.example.com"
    upstream:
      url: "http://127.0.0.1:{}"
      protocol: h2c
"#,
        upstream_addr.port()
    );
    let config: Arc<raddy::config::Config> = Arc::new(serde_yaml::from_str(&yaml).unwrap());
    let (proxy_addr, shutdown_tx) = spawn_raddy_h2c_proxy(config, false).await;

    let tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let (mut client, conn) = h2::client::Builder::new()
        .handshake::<_, Bytes>(tcp)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("POST")
        .uri("http://slowhdr.example.com/stall")
        .body(())
        .unwrap();
    let (resp_fut, _send) = client.send_request(req, false).unwrap();

    let resp = tokio::time::timeout(Duration::from_secs(4), resp_fut)
        .await
        .expect("Phase 1 timeout should promptly return 504")
        .unwrap();
    assert_eq!(resp.status().as_u16(), 504);

    let _ = hold_tx.send(());
    drop(shutdown_tx);
}

#[tokio::test]
async fn test_http1_upstream_with_grpc_content_type_does_not_force_h2c() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _ = env_logger::builder().is_test(true).try_init();

    // Plain HTTP/1.1-only backend (would fail if raddy sent an h2c PRI preface)
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                assert!(
                    text.starts_with("POST /rpc HTTP/1.1"),
                    "expected HTTP/1.1 request, got: {text}"
                );
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nh1-grpc";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let yaml = format!(
        r#"
listen:
  address: "127.0.0.1"
routes:
  - host: "grpcweb.example.com"
    upstream:
      url: "http://127.0.0.1:{}"
      protocol: http
"#,
        upstream_addr.port()
    );
    let config: Arc<raddy::config::Config> = Arc::new(serde_yaml::from_str(&yaml).unwrap());
    let (proxy_addr, shutdown_tx) = spawn_raddy_h2c_proxy(config, false).await;

    let tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let (mut client, conn) = h2::client::Builder::new()
        .handshake::<_, Bytes>(tcp)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method("POST")
        .uri("http://grpcweb.example.com/rpc")
        .header("content-type", "application/grpc-web+proto")
        .body(())
        .unwrap();
    let (resp_fut, _send) = client.send_request(req, true).unwrap();

    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(c) = body.data().await {
        got.extend_from_slice(&c.unwrap());
    }
    assert_eq!(&got, b"h1-grpc");

    drop(shutdown_tx);
}
