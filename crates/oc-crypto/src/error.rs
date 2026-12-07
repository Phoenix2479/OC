use oc_proto::ProtoError;
use thiserror::Error;

/// Cryptographic and authentication errors in `oc-crypto`.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("random number generation failed: {0}")]
    Rng(String),

    #[error("invalid key encoding: {0}")]
    InvalidKey(String),

    #[error("invalid ciphertext encoding: {0}")]
    InvalidCiphertext(String),

    #[error("signature verification failed: {0}")]
    InvalidSignature(String),

    #[error("non-contributory Diffie-Hellman output rejected")]
    NonContributoryDh,

    #[error("AEAD encryption failed")]
    EncryptFailed,

    #[error("AEAD decryption or authentication failed")]
    DecryptFailed,

    #[error("body hash mismatch between wrapped key and encrypted body")]
    BodyHashMismatch,

    #[error("untrusted device or roster update: {0}")]
    UntrustedRoster(String),

    #[error("unknown signed prekey id {0}")]
    UnknownSignedPrekey(u32),

    #[error("unknown or already-consumed one-time prekey id {0}")]
    UnknownOneTimePrekey(u32),

    #[error("ratchet skipped-message window exceeded (max {0})")]
    TooManySkippedMessages(usize),

    #[error("ratchet session has no active sending chain")]
    MissingSendingChain,

    #[error("protocol validation error: {0}")]
    Proto(#[from] ProtoError),
}
