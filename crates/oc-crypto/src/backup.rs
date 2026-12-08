//! Passphrase-encrypted, authenticated backup archive format (`OCBK` v1).
//!
//! Format:
//! - Bytes `0..4`:   magic `b"OCBK"`
//! - Byte  `4`:      version `1u8`
//! - Bytes `5..9`:   PBKDF2-HMAC-SHA256 iteration count (`u32` big-endian, default 600,000)
//! - Bytes `9..41`:  32-byte CSPRNG salt
//! - Bytes `41..53`: 12-byte CSPRNG ChaCha20-Poly1305 nonce
//! - Bytes `53..`:   ChaCha20-Poly1305 ciphertext + 16-byte Poly1305 tag
//!                   (with bytes `0..53` authenticated as AAD).

use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::encoding::random_bytes;

pub const BACKUP_MAGIC: &[u8; 4] = b"OCBK";
pub const BACKUP_VERSION: u8 = 1;
pub const BACKUP_HEADER_LEN: usize = 4 + 1 + 4 + 32 + 12; // 53 bytes
/// OWASP-recommended default iteration count for PBKDF2-HMAC-SHA256.
pub const DEFAULT_BACKUP_KDF_ITERATIONS: u32 = 600_000;
/// Minimum accepted iteration count when sealing or opening a backup.
pub const MIN_BACKUP_KDF_ITERATIONS: u32 = 10_000;
/// Hard ceiling on iteration count to prevent CPU DoS from a malicious backup header.
pub const MAX_BACKUP_KDF_ITERATIONS: u32 = 5_000_000;
/// Minimum passphrase length enforced on export.
pub const MIN_BACKUP_PASSPHRASE_LEN: usize = 8;

type HmacSha256 = Hmac<Sha256>;

/// Standard RFC 2898 PBKDF2-HMAC-SHA256 key derivation (`dk_len` bytes).
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if iterations == 0 {
        return Err(CryptoError::InvalidKey(
            "PBKDF2 iteration count must be >= 1".into(),
        ));
    }
    let mut block_index: u32 = 1;
    let mut offset = 0usize;
    while offset < out.len() {
        let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(password)
            .map_err(|_| CryptoError::EncryptFailed)?;
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u: [u8; 32] = mac.finalize().into_bytes().into();
        let mut t = u;

        for _ in 1..iterations {
            let mut next = <HmacSha256 as HmacKeyInit>::new_from_slice(password)
                .map_err(|_| CryptoError::EncryptFailed)?;
            next.update(&u);
            u = next.finalize().into_bytes().into();
            for (dst, src) in t.iter_mut().zip(u.iter()) {
                *dst ^= *src;
            }
        }

        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_index = block_index
            .checked_add(1)
            .ok_or(CryptoError::EncryptFailed)?;
    }
    Ok(())
}

/// Encrypts `plaintext` with `passphrase` using `DEFAULT_BACKUP_KDF_ITERATIONS` (600,000).
pub fn seal_backup_blob(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, CryptoError> {
    seal_backup_blob_with_iterations(plaintext, passphrase, DEFAULT_BACKUP_KDF_ITERATIONS)
}

/// Encrypts `plaintext` with `passphrase` and an explicit PBKDF2 iteration count.
pub fn seal_backup_blob_with_iterations(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
) -> Result<Vec<u8>, CryptoError> {
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN {
        return Err(CryptoError::InvalidKey(format!(
            "backup passphrase must be at least {MIN_BACKUP_PASSPHRASE_LEN} characters"
        )));
    }
    if !(MIN_BACKUP_KDF_ITERATIONS..=MAX_BACKUP_KDF_ITERATIONS).contains(&iterations) {
        return Err(CryptoError::InvalidKey(format!(
            "KDF iterations must be between {MIN_BACKUP_KDF_ITERATIONS} and {MAX_BACKUP_KDF_ITERATIONS}"
        )));
    }

    let salt = random_bytes::<32>()?;
    let nonce_bytes = random_bytes::<12>()?;

    let mut key_bytes = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iterations, key_bytes.as_mut())?;

    let mut header = [0u8; BACKUP_HEADER_LEN];
    header[0..4].copy_from_slice(BACKUP_MAGIC);
    header[4] = BACKUP_VERSION;
    header[5..9].copy_from_slice(&iterations.to_be_bytes());
    header[9..41].copy_from_slice(&salt);
    header[41..53].copy_from_slice(&nonce_bytes);

    let cipher = ChaCha20Poly1305::new(&Key::from(*key_bytes));
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    let mut out = Vec::with_capacity(BACKUP_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Verifies header + Poly1305 authentication tag and decrypts an `OCBK` v1 backup blob.
pub fn open_backup_blob(blob: &[u8], passphrase: &str) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < BACKUP_HEADER_LEN + 16 {
        return Err(CryptoError::DecryptFailed);
    }
    if &blob[0..4] != BACKUP_MAGIC {
        return Err(CryptoError::InvalidKey(
            "not an OC backup file (invalid magic)".into(),
        ));
    }
    if blob[4] != BACKUP_VERSION {
        return Err(CryptoError::InvalidKey(format!(
            "unsupported OC backup version {}",
            blob[4]
        )));
    }
    let iterations = u32::from_be_bytes([blob[5], blob[6], blob[7], blob[8]]);
    if !(MIN_BACKUP_KDF_ITERATIONS..=MAX_BACKUP_KDF_ITERATIONS).contains(&iterations) {
        return Err(CryptoError::InvalidKey(
            "backup KDF iteration count out of safe bounds".into(),
        ));
    }
    let header = &blob[0..BACKUP_HEADER_LEN];
    let salt = &blob[9..41];
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&blob[41..53]);
    let ciphertext = &blob[BACKUP_HEADER_LEN..];

    let mut key_bytes = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, iterations, key_bytes.as_mut())?;

    let cipher = ChaCha20Poly1305::new(&Key::from(*key_bytes));
    let nonce = Nonce::from(nonce_bytes);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)
}
