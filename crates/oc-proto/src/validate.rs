use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ProtoError;

/// Maximum UTF-8 byte length of a single text chat message.
pub const MAX_TEXT_BYTES: usize = 16_000;

/// Maximum number of target devices accepted in a single message upload
/// (accommodates 50-member groups with multi-device fan-out).
pub const MAX_WRAPPED_KEYS: usize = 256;

/// Maximum number of members in a Milestone 1 small group conversation.
pub const MAX_GROUP_MEMBERS: usize = 50;

/// Versioned end-to-end encryption cipher suite identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum SuiteId {
    /// Signal PQXDH (X25519 + ML-KEM-768 + Ed25519 + HKDF-SHA256)
    /// + Signal Double Ratchet (X25519 + ChaCha20-Poly1305).
    HybridPqxdhDoubleRatchetV1 = 1,
}

impl SuiteId {
    pub fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn from_u16(value: u16) -> Result<Self, ProtoError> {
        match value {
            1 => Ok(Self::HybridPqxdhDoubleRatchetV1),
            other => Err(ProtoError::UnsupportedSuiteId(other)),
        }
    }
}

impl Serialize for SuiteId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(self.as_u16())
    }
}

impl<'de> Deserialize<'de> for SuiteId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u16::deserialize(deserializer)?;
        Self::from_u16(raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    Text,
    File,
    Voice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationKind {
    Dm,
    Group,
}

/// Exact sender-visible delivery states defined in `docs/PROTOCOL.md` Section 5.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Queued,
    Sent,
    Delivered,
    Rejected,
    Cancelled,
    Expired,
}

/// Validates decrypted chat text strictly against size and control-character rules.
///
/// Mirrors the security boundary from `omarchy-mailbox-alpha`: rejects empty text,
/// payloads > 16 KiB, and any C0/C1 control characters other than `\n`, `\t`, and `\r`.
pub fn validate_chat_text(text: &str) -> Result<(), ProtoError> {
    if text.is_empty() || text.len() > MAX_TEXT_BYTES {
        return Err(ProtoError::InvalidChatText(format!(
            "text must contain 1 to {MAX_TEXT_BYTES} UTF-8 bytes"
        )));
    }
    if text.chars().any(|c| {
        let cp = c as u32;
        (cp < 32 && !matches!(c, '\n' | '\t' | '\r')) || (127..=159).contains(&cp)
    }) {
        return Err(ProtoError::InvalidChatText(
            "binary or disallowed control characters are not valid chat text".into(),
        ));
    }
    Ok(())
}
