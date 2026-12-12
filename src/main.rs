use log::{error, info, warn};
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
use mimalloc::MiMalloc;
use pingora::prelude::*;
use pingora::server::configuration::ServerConf;
use std::sync::Arc;

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

use raddy::acme::{
    self, AcmeBackgroundService, CertKeyPair, CertStore, CertificateManager, ChallengeStore,
};
use raddy::config::{self, Config};
use raddy::http3::Http3Service;
use raddy::proxy::ProxyService;
use raddy::tls::build_tls_settings;

const H2_STREAM_WINDOW_SIZE: u32 = 8 * 1024 * 1024;
const H2_CONNECTION_WINDOW_SIZE: u32 = 32 * 1024 * 1024;
const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
const H2_MAX_CONCURRENT_STREAMS: u32 = 512;

fn build_h2_options() -> pingora::protocols::http::v2::server::H2Options {
    let mut h2_options = pingora::protocols::http::v2::server::default_h2_options();
    h2_options.initial_window_size(H2_STREAM_WINDOW_SIZE);
    h2_options.initial_connection_window_size(H2_CONNECTION_WINDOW_SIZE);
    h2_options.max_frame_size(H2_MAX_FRAME_SIZE);
    h2_options.max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
    h2_options
}

fn main() {
    // Initialize logging
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    // Ensure rustls uses ring as the process-level CryptoProvider (avoids aws-lc-sys / boring-sys symbol conflicts)
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Determine configuration path
    let config_path_raw = std::env::var("RADDY_CONFIG").unwrap_or_else(|_| {
        let etc_path = "/etc/raddy/config.yaml";
        if std::path::Path::new(etc_path).exists() {
            etc_path.to_string()
        } else {
            "config.yaml".to_string()
        }
    });

    // Get absolute path before potentially changing working directory
    let startup_cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let config_path = if std::path::Path::new(&config_path_raw).is_absolute() {
        std::path::PathBuf::from(&config_path_raw)
    } else {
        startup_cwd.join(&config_path_raw)
    };

    // Check if configuration is in the starting working directory
    let is_in_startup_cwd = match (config_path.canonicalize(), startup_cwd.canonicalize()) {
        (Ok(abs_config), Ok(abs_cwd)) => abs_config.parent() == Some(&abs_cwd),
        _ => !config_path_raw.contains('/') && !config_path_raw.contains('\\'),
    };

    if !is_in_startup_cwd {
        if let Ok(home) = std::env::var("HOME") {
            let target_dir = std::path::Path::new(&home).join(".raddy");
            if !target_dir.exists() {
                if let Err(e) = std::fs::create_dir_all(&target_dir) {
                    warn!("Failed to create working directory {:?}: {}", target_dir, e);
                }
            }
            if target_dir.exists() {
                if let Err(e) = std::env::set_current_dir(&target_dir) {
                    warn!(
                        "Failed to change working directory to {:?}: {}",
                        target_dir, e
                    );
                } else {
                    info!("Changed working directory to {:?}", target_dir);
                }
            }
        }
    }

    info!("Loading configuration from: {:?}", config_path);

    let config = match Config::load(&config_path) {
        Ok(cfg) => Arc::new(cfg),
        Err(e) => {
            error!("Failed to load configuration: {}", e);
            std::process::exit(1);
        }
    };

    info!("Configuration loaded successfully");
    if let Some(addr) = config.http_addr() {
        info!("HTTP Listen address: {}", addr);
    }
    if let Some(addr) = config.https_addr() {
        info!("HTTPS Listen address: {}", addr);
    }
    info!("Routes configured: {}", config.routes.len());

    for (i, route) in config.routes.iter().enumerate() {
        info!(
            "  Route {}: hosts={:?}, path_prefix={:?} -> {} ({:?})",
            i, route.hosts, route.path_prefix, route.upstream.url, route.upstream.protocol
        );
    }

    // Initialize certificate store and challenge store for ACME
    let cert_store = Arc::new(CertStore::new());
    let challenge_store = Arc::new(ChallengeStore::new());
    let mut acme_managers = Vec::new();

    // Handle TLS configuration
    if let Some(tls_certs) = &config.listen.tls {
        if tls_certs.is_empty() {
            error!("TLS config must have at least one certificate configuration");
            std::process::exit(1);
        }

        info!(
            "Processing {} TLS certificate configuration(s)",
            tls_certs.len()
        );

        // Process each certificate configuration
        for cert_config in tls_certs {
            let domains = cert_config.domains.clone();
            info!("Processing certificate for domains: {:?}", domains);

            match &cert_config.source {
                config::CertSource::Acme(acme_source) => {
                    info!("  Source: ACME (email: {})", acme_source.email);

                    // Create AcmeManagerConfig from source
                    let acme_config =
                        acme::AcmeManagerConfig::from_source(acme_source, domains.clone());
                    let manager = CertificateManager::new(
                        acme_config.clone(),
                        cert_store.clone(),
                        challenge_store.clone(),
                    );

                    match manager.load_existing_cert() {
                        Ok(Some(cert)) => {
                            cert_store.store_for_domains(&domains, cert);
                        }
                        Ok(None) => {
                            provision_temp_cert(&acme_config, &domains, &cert_store);
                        }
                        Err(e) => {
                            warn!(
                                "Failed to load existing certificate for {:?}: {}",
                                domains, e
                            );
                            provision_temp_cert(&acme_config, &domains, &cert_store);
                        }
                    }

                    acme_managers.push(Arc::new(tokio::sync::Mutex::new(manager)));
                }
                config::CertSource::File(file_source) => {
                    info!(
                        "  Source: Static file (cert: {}, key: {})",
                        file_source.cert_path, file_source.key_path
                    );

                    // Load static certificate and store for these domains
                    match CertKeyPair::load_from_files(
                        &file_source.cert_path,
                        &file_source.key_path,
                    ) {
                        Ok(cert_pair) => {
                            cert_store.store_for_domains(&domains, cert_pair);
                            info!("Loaded static certificate for domains: {:?}", domains);
                        }
                        Err(e) => {
                            error!("Failed to load static certificate for {:?}: {}", domains, e);
                        }
                    }
                }
            }
        }
    };

    // Create pingora server (use `-c` if explicitly given; otherwise apply optimized runtime defaults)
    let opt = Opt::parse_args();
    let mut server = if opt.conf.is_some() {
        Server::new(Some(opt)).expect("Failed to create server")
    } else {
        let mut conf = ServerConf::new().unwrap_or_default();
        let default_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        conf.threads = config.server.threads.unwrap_or(default_threads).max(1);
        conf.work_stealing = config.server.work_stealing.unwrap_or(true);
        conf.listener_tasks_per_fd = config
            .server
            .listener_tasks_per_fd
            .unwrap_or(1)
            .max(1);
        if let Some(pool_size) = config.server.upstream_keepalive_pool_size {
            conf.upstream_keepalive_pool_size = pool_size.max(1);
        }
        conf.grace_period_seconds = Some(config.server.grace_period_seconds.unwrap_or(5));
        info!(
            "Runtime defaults: threads={}, work_stealing={}, listener_tasks_per_fd={}, upstream_keepalive_pool_size={}, grace_period_seconds={:?}",
            conf.threads,
            conf.work_stealing,
            conf.listener_tasks_per_fd,
            conf.upstream_keepalive_pool_size,
            conf.grace_period_seconds
        );
        Server::new_with_opt_and_conf(Some(opt), conf)
    };
    server.bootstrap();

    // Setup HTTP listener
    let http_handle = if let Some(addr) = config.http_addr() {
        info!("Initializing HTTP listener on {}", addr);
        let proxy_service = ProxyService::new(config.clone(), false, challenge_store.clone());
        let mut http_proxy = http_proxy_service(&server.configuration, proxy_service);

        let mut options = pingora::apps::HttpServerOptions::default();
        options.h2c = true;
        if let Some(logic) = http_proxy.app_logic_mut() {
            logic.server_options = Some(options);
            logic.h2_options = Some(build_h2_options());
        }

        http_proxy.add_tcp(&addr);
        Some(server.add_service(http_proxy))
    } else {
        None
    };

    // Setup HTTPS listener
    if let Some(addr) = config.https_addr() {
        if config.listen.tls.is_some() {
            info!("Initializing HTTPS listener on {}", addr);
            let proxy_service = ProxyService::new(config.clone(), true, challenge_store.clone());
            let mut https_proxy = http_proxy_service(&server.configuration, proxy_service);
            if let Some(logic) = https_proxy.app_logic_mut() {
                logic.h2_options = Some(build_h2_options());
            }

            // Use synchronous SNI certificate selection callback for single-phase TLS handshake
            let tls_settings =
                build_tls_settings(cert_store.clone()).expect("Failed to build TLS settings");
            https_proxy.add_tls_with_settings(&addr, None, tls_settings);
            server.add_service(https_proxy);
        } else {
            error!("HTTPS port configured but TLS config is missing");
            std::process::exit(1);
        }
    }

    // Setup HTTP/3 listener if enabled
    if config.is_http3_enabled() {
        let mut internal_h2c_handle = None;
        let h2_target = match config.h2_target() {
            Some(target) => Some(target),
            None => match std::net::TcpListener::bind("127.0.0.1:0") {
                Ok(probe) => {
                    let internal_addr = probe.local_addr().map(|a| a.to_string());
                    drop(probe);
                    match internal_addr {
                        Ok(addr) => {
                            info!(
                                "Initializing internal loopback H2c listener for HTTP/3 on {}",
                                addr
                            );
                            let proxy_service = ProxyService::new_internal_h3(
                                config.clone(),
                                challenge_store.clone(),
                            );
                            let mut internal_proxy =
                                http_proxy_service(&server.configuration, proxy_service);
                            let mut options = pingora::apps::HttpServerOptions::default();
                            options.h2c = true;
                            if let Some(logic) = internal_proxy.app_logic_mut() {
                                logic.server_options = Some(options);
                                logic.h2_options = Some(build_h2_options());
                            }
                            internal_proxy.add_tcp(&addr);
                            internal_h2c_handle = Some(server.add_service(internal_proxy));
                            Some((addr, false))
                        }
                        Err(e) => {
                            error!("Failed to inspect internal H2c loopback address: {}", e);
                            None
                        }
                    }
                }
                Err(e) => {
                    error!(
                        "Failed to reserve loopback port for internal H2c listener: {}",
                        e
                    );
                    None
                }
            },
        };

        if let (Some(h3_addr), Some(h2_target)) = (config.http3_addr(), h2_target) {
            info!("Initializing HTTP/3 listener on UDP {}", h3_addr);
            let pool_size = config
                .listen
                .http3_h2_pool_size
                .unwrap_or_else(|| (server.configuration.threads.max(1) * 2).clamp(4, 16))
                .max(1);
            let h3_service =
                Http3Service::new(config.clone(), cert_store.clone(), h3_addr, h2_target)
                    .with_h2_pool_size(pool_size);
            let mut h3_bg = background_service("http3 proxy", h3_service);
            // Follow global server worker threads instead of Pingora's default Some(1)
            h3_bg.threads = None;
            let h3_handle = server.add_service(h3_bg);
            if let Some(ref dep) = internal_h2c_handle {
                h3_handle.add_dependency(dep);
            } else if config.listen.h2_target_addr.is_none() {
                if let Some(ref dep) = http_handle {
                    h3_handle.add_dependency(dep);
                }
            }
        } else {
            warn!("HTTP/3 is enabled but address or local HTTP/2 target could not be determined");
        }
    }

    if !acme_managers.is_empty() {
        server.add_service(background_service(
            "acme renewal",
            AcmeBackgroundService::new(acme_managers),
        ));
    }

    // Run the server
    server.run_forever();
}

/// Generate a temporary self-signed certificate for initial server startup
fn generate_temp_cert(domains: &[String]) -> Result<CertKeyPair, Box<dyn std::error::Error>> {
    use rcgen::{CertificateParams, KeyPair};

    let mut params = CertificateParams::new(domains.to_vec())?;
    params.distinguished_name = rcgen::DistinguishedName::new();

    // Set short expiration for temporary cert (1 day) so it triggers ACME renewal immediately
    // We need to set this in the certificate parameters so the generated PEM has short validity
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(1);

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    // Temporary cert, set expiry to 1 day from now
    // This matches what we put in the certificate parameters
    let expires_at = chrono::Utc::now() + chrono::Duration::days(1);

    Ok(CertKeyPair {
        cert_pem,
        key_pem,
        expires_at,
    })
}

fn provision_temp_cert(
    _acme_config: &acme::AcmeManagerConfig,
    domains: &[String],
    cert_store: &Arc<CertStore>,
) {
    info!(
        "No valid certificate found for {:?}, using in-memory temporary certificate until ACME completes",
        domains
    );

    let temp_cert = generate_temp_cert(domains).expect("Failed to generate temporary certificate");

    cert_store.store_for_domains(domains, temp_cert);
}
