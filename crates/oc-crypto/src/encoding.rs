use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oc_proto::Sha256Hex;
use sha2::{Digest, Sha256};

use crate::error::CryptoError;

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| CryptoError::Rng(e.to_string()))?;
    Ok(buf)
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))
}

pub fn b64url_decode_fixed<const N: usize>(input: &str) -> Result<[u8; N], CryptoError> {
    let bytes = b64url_decode(input)?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        CryptoError::InvalidKey(format!("expected {N} bytes, got {}", v.len()))
    })
}

pub fn b64std_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64std_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    STANDARD
        .decode(input)
        .map_err(|e| CryptoError::InvalidCiphertext(e.to_string()))
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> Sha256Hex {
    Sha256Hex::from_bytes(&sha256_bytes(data))
}

/// Compact base64url serde adapter for 64-byte FIPS 203 ML-KEM seeds.
pub mod serde_seed64 {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::{b64url_decode_fixed, b64url_encode};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&b64url_encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        let s = String::deserialize(deserializer)?;
        b64url_decode_fixed::<64>(&s).map_err(serde::de::Error::custom)
    }
}
