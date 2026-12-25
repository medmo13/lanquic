use anyhow::{anyhow, Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rcgen::{date_time_ymd, CertificateParams, KeyPair, PKCS_ED25519};
use ring::signature::{UnparsedPublicKey, ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring as rustls_ring, verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use x509_parser::prelude::{FromDer, X509Certificate};

pub const ALPN: &[u8] = b"lanquic/1";

#[derive(Clone)]
pub struct Identity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub device_id: String,
}

#[derive(Serialize, Deserialize)]
struct StoredIdentity {
    cert_der_hex: String,
    key_der_hex: String,
}

impl Identity {
    pub fn generate() -> Result<Self> {
        let kp = KeyPair::generate_for(&PKCS_ED25519)
            .context("failed to generate Ed25519 key pair")?;
        let mut params = CertificateParams::new(vec!["lanquic".to_string()])
            .context("failed to create cert params")?;
        params.distinguished_name.push(rcgen::DnType::CommonName, "lanquic");
        params.not_before = date_time_ymd(1975, 1, 1);
        params.not_after = date_time_ymd(4096, 1, 1);
        let cert = params
            .self_signed(&kp)
            .context("failed to self-sign Ed25519 cert")?;
        let cert_der = cert.der().to_vec();
        let key_der = kp.serialize_der();
        let device_id = device_id_from_cert(&cert_der);
        Ok(Self {
            cert_der,
            key_der,
            device_id,
        })
    }

    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let path: PathBuf = dir.join("identity.json");
        if path.exists() {
            let text = fs::read_to_string(&path).context("failed to read identity.json")?;
            let stored: StoredIdentity =
                serde_json::from_str(&text).context("failed to parse identity.json")?;
            let cert_der = hex::decode(&stored.cert_der_hex)?;
            let key_der = hex::decode(&stored.key_der_hex)?;
            verify_self_signed_ed25519(&cert_der)
                .map_err(|e| anyhow!("stored identity invalid: {e}"))?;
            let device_id = device_id_from_cert(&cert_der);
            return Ok(Self {
                cert_der,
                key_der,
                device_id,
            });
        }
        fs::create_dir_all(dir).context("failed to create config dir")?;
        let id = Self::generate()?;
        let stored = StoredIdentity {
            cert_der_hex: hex::encode(&id.cert_der),
            key_der_hex: hex::encode(&id.key_der),
        };
        let json = serde_json::to_string_pretty(&stored)?;
        fs::write(&path, json).context("failed to write identity.json")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(id)
    }

    pub fn cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![CertificateDer::from(self.cert_der.clone())]
    }

    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }
}

pub fn device_id_from_cert(cert_der: &[u8]) -> String {
    let hash = blake3::hash(cert_der);
    hex::encode(&hash.as_bytes()[..8])
}

/// Computes a BLAKE3 keyed MAC bound to the pairing token and both peers' mTLS cert DER bytes.
pub fn compute_auth_mac(
    token: &str,
    client_cert_der: &[u8],
    server_cert_der: &[u8],
    context: &str,
) -> [u8; 32] {
    let key = *blake3::hash(token.as_bytes()).as_bytes();
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(b"lanquic-auth-v1\0");
    hasher.update(&(context.len() as u32).to_le_bytes());
    hasher.update(context.as_bytes());
    hasher.update(&(client_cert_der.len() as u32).to_le_bytes());
    hasher.update(client_cert_der);
    hasher.update(&(server_cert_der.len() as u32).to_le_bytes());
    hasher.update(server_cert_der);
    *hasher.finalize().as_bytes()
}

pub fn verify_auth_mac(
    token: &str,
    client_cert_der: &[u8],
    server_cert_der: &[u8],
    context: &str,
    mac: &[u8; 32],
) -> bool {
    let expected = compute_auth_mac(token, client_cert_der, server_cert_der, context);
    blake3::Hash::from(expected) == blake3::Hash::from(*mac)
}

pub fn compute_beacon_tag(token: &str, device_id: &str, alias: &str, port: u16, ts_ms: u64) -> [u8; 16] {
    let key = *blake3::hash(token.as_bytes()).as_bytes();
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(b"lanquic-beacon-v1\0");
    hasher.update(device_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(alias.as_bytes());
    hasher.update(&port.to_le_bytes());
    hasher.update(&ts_ms.to_le_bytes());
    let out = hasher.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&out.as_bytes()[..16]);
    tag
}

pub fn default_config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("lanquic");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".config").join("lanquic");
        }
    }
    PathBuf::from(".lanquic")
}

/// Validates X.509 structure and self-signature strictly (no wall-clock skew rejection!).
fn verify_self_signed_ed25519(cert_der: &[u8]) -> std::result::Result<(), TlsError> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    // Verify the certificate carries an Ed25519 public key (OID 1.3.101.112).
    let alg_oid = cert.public_key().algorithm.algorithm.to_id_string();
    if alg_oid != "1.3.101.112" {
        return Err(TlsError::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }
    // Verify self-signature directly with ring::ED25519 without wall-clock NotBefore/NotAfter checks.
    let pubkey_bytes = cert.public_key().subject_public_key.as_ref();
    let tbs_bytes = cert.tbs_certificate.as_ref();
    let sig_bytes = cert.signature_value.as_ref();
    UnparsedPublicKey::new(&ED25519, pubkey_bytes)
        .verify(tbs_bytes, sig_bytes)
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
    Ok(())
}

#[derive(Debug)]
struct Ed25519PeerVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl Ed25519PeerVerifier {
    #[allow(deprecated)]
    fn new() -> Self {
        Self {
            algs: rustls_ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for Ed25519PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        verify_self_signed_ed25519(end_entity.as_ref())?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for Ed25519PeerVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        verify_self_signed_ed25519(end_entity.as_ref())?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

pub fn build_transport_config() -> Result<Arc<quinn::TransportConfig>> {
    let mut transport = quinn::TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    transport.max_concurrent_bidi_streams(256u32.into());
    transport.max_concurrent_uni_streams(256u32.into());
    transport.stream_receive_window((2 * 1024 * 1024u32).into());
    transport.receive_window((4 * 1024 * 1024u32).into());
    transport.send_window(4 * 1024 * 1024);
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(Duration::from_secs(60).try_into()?));
    Ok(Arc::new(transport))
}

#[allow(deprecated)]
pub fn build_server_config(identity: &Identity) -> Result<quinn::ServerConfig> {
    let provider = Arc::new(rustls_ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(Ed25519PeerVerifier::new()))
        .with_single_cert(identity.cert_chain(), identity.private_key())?;
    tls_cfg.alpn_protocols = vec![ALPN.to_vec()];
    let quic_crypto = QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| anyhow!("invalid QUIC server TLS config: {e}"))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(build_transport_config()?);
    Ok(server_cfg)
}

#[allow(deprecated)]
pub fn build_client_config(identity: &Identity) -> Result<quinn::ClientConfig> {
    let provider = Arc::new(rustls_ring::default_provider());
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Ed25519PeerVerifier::new()))
        .with_client_auth_cert(identity.cert_chain(), identity.private_key())?;
    tls_cfg.alpn_protocols = vec![ALPN.to_vec()];
    let quic_crypto = QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| anyhow!("invalid QUIC client TLS config: {e}"))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(build_transport_config()?);
    Ok(client_cfg)
}

pub fn peer_cert_der(conn: &quinn::Connection) -> Result<Vec<u8>> {
    let any = conn
        .peer_identity()
        .ok_or_else(|| anyhow!("peer did not provide an mTLS certificate"))?;
    let certs = any
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow!("unexpected peer identity type"))?;
    certs
        .first()
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| anyhow!("empty peer certificate chain"))
}
