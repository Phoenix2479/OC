use std::sync::Arc;
use std::time::{Duration, SystemTime};

use oc_proto::{DeviceId, Sha256Hex};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use subtle::ConstantTimeEq;

#[allow(deprecated)]
pub fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Generates a fresh 365-day ECDSA P-256 client authentication certificate + private key PEM pair.
pub fn generate_client_tls_cert(device_id: DeviceId) -> anyhow::Result<(String, String)> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    let now = SystemTime::now();
    params.not_before = now
        .checked_sub(Duration::from_secs(300))
        .unwrap_or(SystemTime::UNIX_EPOCH)
        .into();
    params.not_after = (now + Duration::from_secs(365 * 24 * 60 * 60)).into();

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, device_id.to_string());
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params.self_signed(&key_pair)?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

/// Builds a TLS 1.3-only `rustls::ClientConfig`:
/// - `Some(pin)`: strictly pinned to `pin` (zero CA trust) and presents optional mTLS client cert.
/// - `None`: public WebPKI mode (`pin=webpki`) verified against the OS CA bundle (TLS 1.3 only).
pub fn build_client_tls_config(
    expected_server_pin: Option<Sha256Hex>,
    client_auth: Option<(&str, &str)>,
) -> anyhow::Result<ClientConfig> {
    let provider = ring_provider();
    let wants_auth = match (&expected_server_pin, client_auth) {
        (Some(_), Some(pair)) => Some(pair),
        _ => None,
    };

    let builder = match expected_server_pin {
        Some(pin) => {
            let verifier = Arc::new(PinnedServerVerifier {
                expected_pin: pin,
                provider: Arc::clone(&provider),
            });
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
        }
        None => {
            let roots = load_system_root_certs()?;
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
        }
    };

    if let Some((cert_pem, key_pem)) = wants_auth {
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| anyhow::anyhow!("invalid client cert PEM: {e}"))?;
        let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|e| anyhow::anyhow!("invalid client key PEM: {e}"))?;
        Ok(builder.with_client_auth_cert(vec![cert_der], key_der)?)
    } else {
        Ok(builder.with_no_client_auth())
    }
}

fn load_system_root_certs() -> anyhow::Result<RootCertStore> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(env_path) = std::env::var("SSL_CERT_FILE")
        && !env_path.trim().is_empty()
    {
        candidates.push(std::path::PathBuf::from(env_path));
    }
    candidates.extend([
        std::path::PathBuf::from("/etc/ssl/certs/ca-certificates.crt"),
        std::path::PathBuf::from("/etc/ssl/cert.pem"),
        std::path::PathBuf::from("/etc/pki/tls/certs/ca-bundle.crt"),
        std::path::PathBuf::from("/etc/ssl/ca-bundle.pem"),
    ]);

    let mut roots = RootCertStore::empty();
    for path in candidates {
        if !path.is_file() {
            continue;
        }
        let Ok(iter) = CertificateDer::pem_file_iter(&path) else {
            continue;
        };
        let mut loaded = 0usize;
        for cert in iter.flatten() {
            if roots.add(cert).is_ok() {
                loaded += 1;
            }
        }
        if loaded > 0 {
            return Ok(roots);
        }
    }

    anyhow::bail!(
        "failed to load system CA certificates for pin=webpki (checked SSL_CERT_FILE and standard CA bundle paths)"
    )
}

#[derive(Debug)]
struct PinnedServerVerifier {
    expected_pin: Sha256Hex,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = oc_crypto::sha256_digest_hex(end_entity.as_ref());
        if bool::from(
            actual
                .as_str()
                .as_bytes()
                .ct_eq(self.expected_pin.as_str().as_bytes()),
        ) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
