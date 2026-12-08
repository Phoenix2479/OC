//! Cryptographic engine for `OC` (`suite_id = 1`).
//!
//! Implements:
//! - Device identity (`Ed25519` + `X25519`), signed prekeys (`X25519` + `ML-KEM-768`),
//!   and signed one-time prekeys (`OPK_dh` + `OPK_pq`).
//! - Cryptographically signed `DeviceRoster` and `GroupRoster` verification (zero server trust).
//! - OC v1 Hybrid PQXDH offline post-quantum handshake profile (`X25519` + `ML-KEM-768` + `HKDF-SHA256`).
//! - OC v1 Double Ratchet profile (`X25519` + `ChaCha20-Poly1305`) with transactional decryption.
//! - Two-layer authenticated envelope (`BodyAAD` + `WrapperAAD` + constant-time `body_hash` binding).

pub mod backup;
pub mod encoding;
pub mod envelope;
pub mod error;
pub mod identity;
pub mod pqxdh;
pub mod ratchet;
pub mod roster;
pub mod x509;

pub use backup::{
    BACKUP_HEADER_LEN, BACKUP_MAGIC, BACKUP_VERSION, DEFAULT_BACKUP_KDF_ITERATIONS,
    MIN_BACKUP_KDF_ITERATIONS, MIN_BACKUP_PASSPHRASE_LEN, open_backup_blob, pbkdf2_hmac_sha256,
    seal_backup_blob, seal_backup_blob_with_iterations,
};
pub use envelope::{
    EncryptedBody, EncryptedMediaBlob, WrapContext, decrypt_inbox_envelope, decrypt_media_blob,
    decrypt_shared_body, encrypt_media_blob, encrypt_shared_body, sha256_digest_hex,
    unwrap_content_key, wrap_content_key,
};
pub use error::CryptoError;
pub use identity::{
    DeviceRequestSigner, DeviceSecrets, OneTimePrekeySecret, SignedPrekeySecret,
    VerifiedOneTimePrekey, VerifiedPrekeyBundle, format_safety_blocks, safety_fingerprint,
    verify_prekey_bundle,
};
pub use oc_proto::SuiteId;
pub use pqxdh::{
    accept_session, accept_session_and_decrypt, accept_session_and_decrypt_staged,
    derive_pqxdh_root_key, initiate_session, pqxdh_info_bytes,
};
pub use ratchet::{MAX_SKIP, MAX_SKIP_AGE_SECS, RatchetSession};
pub use roster::{
    sign_device_roster, sign_group_roster, validate_roster_entry_keys,
    verify_device_roster_update, verify_group_roster_update,
};
pub use x509::{cert_days_remaining, x509_der_not_after_unix, x509_pem_not_after_unix};

/// Returns the default cipher suite targeted by Milestone 1.
pub fn default_suite() -> SuiteId {
    SuiteId::HybridPqxdhDoubleRatchetV1
}
