//! Dynamic TLS Certificate Module
//!
//! This module provides dynamic TLS certificate loading for hot-reload support.
//! When certificates are renewed via ACME, new connections automatically use the
//! updated certificates without requiring a server restart.

use async_trait::async_trait;
use log::{debug, error, warn};
use pingora::listeners::tls::TlsSettings;
use pingora::tls::ext;
use pingora::tls::ssl::{NameType, SelectCertError, SslAcceptor, SslAcceptorBuilder, SslMethod, SslRef};
use std::sync::Arc;

use crate::acme::CertStore;

fn configure_acceptor(
    cert_store: Arc<CertStore>,
) -> Result<SslAcceptorBuilder, Box<pingora::Error>> {
    let mut accept_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(|e| {
        pingora::Error::because(
            pingora::ErrorType::Custom("TLSConfigError"),
            "Failed to create TLS acceptor",
            e,
        )
    })?;

    accept_builder.set_select_certificate_callback(move |mut client_hello| {
        let domain = match client_hello.servername(NameType::HOST_NAME) {
            Some(s) if !s.is_empty() => s,
            _ => {
                warn!("TLS handshake rejected: missing SNI");
                return Err(SelectCertError::ERROR);
            }
        };

        debug!("TLS handshake with SNI: {:?}", domain);

        let Some(cert) = cert_store.get_parsed_for_domain(domain) else {
            warn!("TLS handshake rejected: no certificate configured for SNI {domain}");
            return Err(SelectCertError::ERROR);
        };

        let ssl = client_hello.ssl_mut();
        if let Err(e) = ext::ssl_use_certificate(ssl, &cert.leaf_cert) {
            error!("Failed to set certificate: {}", e);
            return Err(SelectCertError::ERROR);
        }
        for chain_cert in &cert.chain_certs {
            if let Err(e) = ext::ssl_add_chain_cert(ssl, chain_cert) {
                error!("Failed to add chain certificate: {}", e);
                return Err(SelectCertError::ERROR);
            }
        }
        if let Err(e) = ext::ssl_use_private_key(ssl, &cert.private_key) {
            error!("Failed to set private key: {}", e);
            return Err(SelectCertError::ERROR);
        }
        Ok(())
    });

    Ok(accept_builder)
}

/// Build Pingora [`TlsSettings`] with a synchronous BoringSSL certificate selection
/// callback backed by [`CertStore`].
///
/// Compared to [`TlsSettings::with_callbacks`], this avoids suspending/resuming
/// the BoringSSL handshake state machine (`SSL_ERROR_WANT_X509_LOOKUP`) and per-handshake
/// `async_trait` future boxing while still supporting SNI hot-reload and strict SNI
/// rejection for missing or unconfigured hostnames.
pub fn build_tls_settings(
    cert_store: Arc<CertStore>,
) -> Result<TlsSettings, Box<pingora::Error>> {
    let accept_builder = configure_acceptor(cert_store)?;
    let mut tls_settings = TlsSettings::from(accept_builder);
    tls_settings.enable_h2();
    Ok(tls_settings)
}

/// Dynamic certificate provider that implements TlsAccept
///
/// This struct reads certificates from a shared CertStore on each TLS handshake,
/// enabling hot-reload of certificates when they are renewed.
pub struct DynamicCert {
    cert_store: Arc<CertStore>,
}

impl DynamicCert {
    /// Create a new DynamicCert with a reference to the shared CertStore
    pub fn new(cert_store: Arc<CertStore>) -> Box<Self> {
        Box::new(Self { cert_store })
    }
}

#[async_trait]
impl pingora::listeners::TlsAccept for DynamicCert {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        // Extract SNI (Server Name Indication) from the SSL context
        let sni = ssl.servername(NameType::HOST_NAME);

        debug!("TLS handshake with SNI: {:?}", sni);

        let Some(domain) = sni.filter(|s| !s.is_empty()) else {
            warn!("TLS handshake rejected: missing SNI");
            return;
        };

        match self.cert_store.get_parsed_for_domain(domain) {
            Some(cert) => {
                debug!(
                    "Certificate callback completed successfully for SNI {:?} (chain certs: {})",
                    sni,
                    cert.chain_certs.len()
                );
                if let Err(e) = ext::ssl_use_certificate(ssl, &cert.leaf_cert) {
                    error!("Failed to set certificate: {}", e);
                    return;
                }
                for chain_cert in &cert.chain_certs {
                    if let Err(e) = ext::ssl_add_chain_cert(ssl, chain_cert) {
                        error!("Failed to add chain certificate: {}", e);
                        return;
                    }
                }
                if let Err(e) = ext::ssl_use_private_key(ssl, &cert.private_key) {
                    error!("Failed to set private key: {}", e);
                    return;
                }
            }
            None => {
                warn!("TLS handshake rejected: no certificate configured for SNI {domain}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::CertKeyPair;
    use chrono::{Duration, Utc};
    use pingora::apps::ServerApp;
    use pingora::protocols::Stream;
    use pingora::server::ShutdownWatch;
    use pingora::services::listening::Service;
    use pingora::services::Service as ServiceTrait;
    use pingora::tls::ssl::{Ssl, SslConnector, SslMethod, SslVerifyMode};
    use pingora::tls::tokio_ssl::SslStream;
    use rcgen::{CertificateParams, KeyPair};
    use std::pin::Pin;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn make_cert(domains: &[&str]) -> CertKeyPair {
        let mut params =
            CertificateParams::new(domains.iter().map(|d| d.to_string()).collect::<Vec<_>>())
                .unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let key_pair = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        CertKeyPair {
            cert_pem: cert.pem(),
            key_pem: key_pair.serialize_pem(),
            expires_at: Utc::now() + Duration::days(1),
        }
    }

    async fn client_tls_connect(
        addr: std::net::SocketAddr,
        sni: Option<&str>,
        alpn_h2: bool,
    ) -> Result<Option<String>, String> {
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
        builder.set_verify(SslVerifyMode::NONE);
        if alpn_h2 {
            builder.set_alpn_protos(b"\x02h2\x08http/1.1").unwrap();
        }
        let connector = builder.build();
        let ctx = connector.context().to_owned();
        let mut ssl = Ssl::new(&ctx).unwrap();
        if let Some(host) = sni {
            ssl.set_hostname(host).unwrap();
        }
        let mut tls_stream = SslStream::new(ssl, stream).unwrap();
        Pin::new(&mut tls_stream)
            .connect()
            .await
            .map_err(|e| e.to_string())?;

        let selected_alpn = tls_stream
            .ssl()
            .selected_alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned());

        let mut buf = [0u8; 4];
        let n = tls_stream
            .read(&mut buf)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(&buf[..n], b"ok");
        Ok(selected_alpn)
    }

    struct DummyTlsApp;

    #[async_trait]
    impl ServerApp for DummyTlsApp {
        async fn process_new(
            self: &Arc<Self>,
            mut session: Stream,
            _shutdown: &ShutdownWatch,
        ) -> Option<Stream> {
            let _ = session.write_all(b"ok").await;
            let _ = session.flush().await;
            None
        }
    }

    #[tokio::test]
    async fn test_sync_tls_sni_matching_rejection_and_hot_reload() {
        let store = Arc::new(CertStore::new());
        store.store_for_domains(&["alpha.example".to_string()], make_cert(&["alpha.example"]));

        // Allocate an ephemeral port and immediately release it for Service binding
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let tls_settings = build_tls_settings(store.clone()).unwrap();
        let mut service = Service::new("tls-test".to_string(), DummyTlsApp);
        service.add_tls_with_settings(&addr.to_string(), None, tls_settings);

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let svc_handle = tokio::spawn(async move {
            service.start_service(None, shutdown_rx, 1).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // 1. Matching SNI + ALPN h2 succeeds
        let alpn = client_tls_connect(addr, Some("alpha.example"), true)
            .await
            .expect("valid SNI must succeed");
        assert_eq!(alpn.as_deref(), Some("h2"));

        // 2. Case-insensitive + trailing dot SNI succeeds
        client_tls_connect(addr, Some("ALPHA.EXAMPLE."), false)
            .await
            .expect("uppercase/trailing-dot SNI must succeed");

        // 3. Missing SNI is strictly rejected
        assert!(
            client_tls_connect(addr, None, false).await.is_err(),
            "missing SNI must be rejected"
        );

        // 4. Unconfigured SNI is strictly rejected
        assert!(
            client_tls_connect(addr, Some("unknown.example"), false)
                .await
                .is_err(),
            "unconfigured SNI must be rejected"
        );

        // 5. Hot-reload: adding beta.example at runtime works on next connection
        store.store_for_domains(&["beta.example".to_string()], make_cert(&["beta.example"]));
        client_tls_connect(addr, Some("beta.example"), false)
            .await
            .expect("hot-reloaded domain must succeed");

        let _ = shutdown_tx.send(true);
        let _ = svc_handle.await;
    }
}
