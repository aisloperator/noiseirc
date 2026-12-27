//! TLS configuration: serving HTTPS, and connecting out to IRC servers.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::der;

/// The ALPN protocol of TLS-ALPN-01 validation connections.
pub const ACME_ALPN: &[u8] = b"acme-tls/1";

/// The *ring* crypto provider, as approved for this project.  rustls 0.23.48+ marks it
/// deprecated only because it lacks post-quantum key exchange; classical TLS 1.2/1.3 is fine.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static P: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())).clone()
}

pub fn server_config(cert: &Path, key: &Path) -> crate::Result<Arc<rustls::ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("reading certificate {}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("reading certificate {}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificates found in {}", cert.display()).into());
    }
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| format!("reading private key {}: {e}", key.display()))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate/key: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Chooses the certificate for each incoming connection, and lets it be replaced while running.
#[derive(Debug, Default)]
pub struct CertResolver {
    certificate: Mutex<Option<Arc<CertifiedKey>>>,
    /// Answers to pending ACME challenges, by TLS server name.
    challenges: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl CertResolver {
    pub fn set_certificate(&self, k: CertifiedKey) {
        *self.certificate.lock().unwrap() = Some(Arc::new(k));
    }

    pub fn set_challenge(&self, server_name: String, k: CertifiedKey) {
        self.challenges.lock().unwrap().insert(server_name, Arc::new(k));
    }

    pub fn clear_challenges(&self) {
        self.challenges.lock().unwrap().clear();
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        if hello.alpn().is_some_and(|mut a| a.any(|p| p == ACME_ALPN)) {
            let name = hello.server_name()?.to_ascii_lowercase();
            return self.challenges.lock().unwrap().get(&name).cloned();
        }
        self.certificate.lock().unwrap().clone()
    }
}

/// Server configuration using certificates from Let's Encrypt.
pub fn acme_server_config(resolver: Arc<CertResolver>) -> crate::Result<Arc<rustls::ServerConfig>> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec(), ACME_ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

fn pem_chain(pem: &str) -> crate::Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("reading certificate: {e}"))?;
    if certs.is_empty() { Err("no certificates found".into()) } else { Ok(certs) }
}

/// The validity period of the first certificate in a PEM chain.
pub fn pem_validity(pem: &str) -> crate::Result<(i64, i64)> {
    der::validity(&pem_chain(pem)?[0]).ok_or_else(|| "cannot read the certificate's validity period".into())
}

/// A PEM certificate chain with its PKCS#8 private key, checked to belong together.
pub fn certified_key(pem: &str, key: &[u8]) -> crate::Result<CertifiedKey> {
    let key = PrivatePkcs8KeyDer::from(key.to_vec()).into();
    CertifiedKey::from_der(pem_chain(pem)?, key, &provider()).map_err(|e| format!("TLS certificate/key: {e}").into())
}

/// Like `certified_key`, for a challenge certificate, whose critical extension rustls would reject.
pub fn challenge_key(cert: Vec<u8>, key: Vec<u8>) -> crate::Result<CertifiedKey> {
    let key = provider().key_provider.load_private_key(PrivatePkcs8KeyDer::from(key).into())?;
    Ok(CertifiedKey::new(vec![cert.into()], key))
}

fn client_config_with_roots(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

/// Client configuration trusting only the CA certificates in a PEM file.
pub fn client_config_with_ca(ca: &Path) -> crate::Result<Arc<rustls::ClientConfig>> {
    let pem = std::fs::read_to_string(ca).map_err(|e| format!("reading {}: {e}", ca.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in pem_chain(&pem)? {
        roots.add(cert)?;
    }
    Ok(client_config_with_roots(roots))
}

/// Client configuration for IRC servers and Let's Encrypt, verifying against the bundled Mozilla CA roots.
pub fn client_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        client_config_with_roots(roots)
    })
    .clone()
}
