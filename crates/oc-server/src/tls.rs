use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use oc_proto::{DeviceId, Sha256Hex};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName as RustlsDn, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use subtle::ConstantTimeEq;

use crate::error::ServerError;

/// Generated PEM certificate + private key pair along with its SHA-256 DER fingerprint.
#[derive(Debug, Clone)]
pub struct GeneratedCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: Sha256Hex,
}

/// Extracts the SHA-256 hex fingerprint of the first X.509 certificate in a PEM string.
pub fn cert_pem_fingerprint(pem: &str) -> Result<Sha256Hex, ServerError> {
    let der = CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|e| ServerError::BadRequest(format!("invalid TLS certificate PEM: {e}")))?;
    Ok(oc_crypto::sha256_digest_hex(der.as_ref()))
}

fn configure_validity_365d(params: &mut CertificateParams) {
    let now = SystemTime::now();
    let not_before = now
        .checked_sub(Duration::from_secs(300))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let not_after = now + Duration::from_secs(365 * 24 * 60 * 60);
    params.not_before = not_before.into();
    params.not_after = not_after.into();
}

/// Generates a self-signed ECDSA P-256 TLS 1.3 server certificate (365-day validity) covering
/// the supplied DNS names and/or IP addresses.
pub fn generate_server_cert(
    common_name: &str,
    dns_names: &[String],
    ips: &[IpAddr],
) -> anyhow::Result<GeneratedCert> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    configure_validity_365d(&mut params);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    for dns in dns_names {
        params
            .subject_alt_names
            .push(SanType::DnsName(dns.clone().try_into()?));
    }
    for &ip in ips {
        if !ip.is_unspecified() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        }
    }

    let cert = params.self_signed(&key_pair)?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    let fingerprint = oc_crypto::sha256_digest_hex(cert.der().as_ref());
    Ok(GeneratedCert {
        cert_pem,
        key_pem,
        fingerprint,
    })
}

/// Generates a self-signed ECDSA P-256 client authentication certificate (365-day validity)
/// for `device_id`.
pub fn generate_client_cert(device_id: DeviceId) -> anyhow::Result<GeneratedCert> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    configure_validity_365d(&mut params);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, device_id.to_string());
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

    let cert = params.self_signed(&key_pair)?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    let fingerprint = oc_crypto::sha256_digest_hex(cert.der().as_ref());
    Ok(GeneratedCert {
        cert_pem,
        key_pem,
        fingerprint,
    })
}

/// Loads existing `server-cert.pem` / `server-key.pem` from `state_dir`, or generates and
/// persists a fresh EC P-256 server certificate creating `server-key.pem` atomically with mode `0600`.
pub fn load_or_create_server_cert(
    state_dir: &Path,
    common_name: &str,
    dns_names: &[String],
    ips: &[IpAddr],
) -> anyhow::Result<GeneratedCert> {
    let cert_path = state_dir.join("server-cert.pem");
    let key_path = state_dir.join("server-key.pem");

    if cert_path.is_file() && key_path.is_file() {
        let cert_pem = std::fs::read_to_string(&cert_path)?;
        let key_pem = std::fs::read_to_string(&key_path)?;
        let fingerprint = cert_pem_fingerprint(&cert_pem)?;
        return Ok(GeneratedCert {
            cert_pem,
            key_pem,
            fingerprint,
        });
    }

    std::fs::create_dir_all(state_dir)?;
    std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))?;
    let generated = generate_server_cert(common_name, dns_names, ips)?;

    let mut key_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_path)?;
    key_file.write_all(generated.key_pem.as_bytes())?;
    key_file.sync_all()?;
    drop(key_file);

    std::fs::write(&cert_path, &generated.cert_pem)?;
    Ok(generated)
}

/// Returns the `ring` rustls `CryptoProvider` (inner `oc-crypto` envelopes already provide
/// Hybrid Post-Quantum ML-KEM-768 + X25519 end-to-end encryption).
#[allow(deprecated)]
pub fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds a TLS 1.3-only `rustls::ServerConfig` that:
/// - Requests an optional client certificate during the TLS 1.3 handshake,
/// - Cryptographically verifies TLS 1.3 CertificateVerify proof-of-possession via `ring`,
/// - Rejects TLS 1.2 outright,
/// - Leaves per-route device-enrollment enforcement to HTTP middleware.
pub fn build_server_tls_config(cert_pem: &str, key_pem: &str) -> anyhow::Result<Arc<ServerConfig>> {
    let provider = ring_provider();
    let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("invalid server cert PEM: {e}"))?;
    let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("invalid server key PEM: {e}"))?;

    let verifier = Arc::new(OptionalProofOfPossessionVerifier {
        provider: Arc::clone(&provider),
    });

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert_der], key_der)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct OptionalProofOfPossessionVerifier {
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for OptionalProofOfPossessionVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[RustlsDn] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        // Enrollment check against the live SQLite device table runs in HTTP auth middleware;
        // cryptographic key ownership is strictly enforced in `verify_tls13_signature`.
        Ok(ClientCertVerified::assertion())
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

/// Reusable TLS 1.3-only client verifier that strictly pins a server certificate's SHA-256
/// fingerprint (rejecting TLS 1.2 downgrades).
#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    expected_pin: Sha256Hex,
    provider: Arc<CryptoProvider>,
}

impl PinnedServerCertVerifier {
    pub fn new(expected_pin: Sha256Hex) -> Self {
        Self {
            expected_pin,
            provider: ring_provider(),
        }
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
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
