use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ProtoError;

/// Maximum UTF-8 byte length of a single text chat message.
pub const MAX_TEXT_BYTES: usize = 16_000;

/// Maximum number of target devices accepted in a single message upload
/// (accommodates 50-member groups with multi-device fan-out).
pub const MAX_WRAPPED_KEYS: usize = 256;

/// Maximum number of members in a Milestone 1 small group conversation.
pub const MAX_GROUP_MEMBERS: usize = 50;

/// Maximum encrypted media blob size accepted by `oc-server` by default (25 MiB).
/// Preserves original-quality photos and Opus voice notes without forced downscaling.
pub const MAX_MEDIA_BLOB_BYTES: usize = 25 * 1024 * 1024;

/// Maximum UTF-8 byte length of a sanitized media attachment filename.
pub const MAX_MEDIA_FILENAME_BYTES: usize = 128;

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

/// Strictly validates a media attachment filename against path traversal (`..`, `/`, `\`),
/// hidden dotfiles (leading `.`), control characters, and oversize names.
pub fn validate_media_filename(name: &str) -> Result<(), ProtoError> {
    if name.is_empty() || name.len() > MAX_MEDIA_FILENAME_BYTES {
        return Err(ProtoError::InvalidEnvelope(format!(
            "media filename must be 1..={MAX_MEDIA_FILENAME_BYTES} bytes"
        )));
    }
    if name.starts_with('.') || name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err(ProtoError::InvalidEnvelope(
            "media filename contains forbidden path or dotfile sequence".into(),
        ));
    }
    if name.chars().any(|c| {
        let cp = c as u32;
        cp < 32 || (127..=159).contains(&cp)
    }) {
        return Err(ProtoError::InvalidEnvelope(
            "media filename contains disallowed control characters".into(),
        ));
    }
    Ok(())
}

/// Sanitizes an arbitrary filename/path into a safe leaf filename guaranteed to pass
/// [`validate_media_filename`] (never containing `/`, `\`, `..`, leading `.`, or control chars).
pub fn sanitize_media_filename(raw: &str) -> String {
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = leaf
        .chars()
        .filter(|&c| {
            let cp = c as u32;
            cp >= 32 && !(127..=159).contains(&cp) && c != '/' && c != '\\'
        })
        .collect();
    let collapsed = cleaned.replace("..", "_");
    let trimmed = collapsed.trim_start_matches('.').trim();
    let mut out = String::new();
    for ch in trimmed.chars() {
        if out.len() + ch.len_utf8() > MAX_MEDIA_FILENAME_BYTES {
            break;
        }
        out.push(ch);
    }
    if out.is_empty()
        || out.chars().all(|c| c == '_' || c == '.')
        || validate_media_filename(&out).is_err()
    {
        "attachment.bin".to_owned()
    } else {
        out
    }
}

/// Strictly validates that `bytes` begin with a well-formed RFC 7845 Ogg Opus stream
/// (`OggS` v0 BOS page containing an `OpusHead` identification header with major version 0
/// and >= 1 audio channel). Blocks disguised non-Opus payloads under voice-only permits.
pub fn validate_ogg_opus_bytes(bytes: &[u8]) -> Result<(), ProtoError> {
    if bytes.len() < 47 {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment is too short to be a valid Ogg Opus stream".into(),
        ));
    }
    if &bytes[0..4] != b"OggS" || bytes[4] != 0 || (bytes[5] & 0x02) == 0 {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment is not a valid Ogg Opus container (missing OggS BOS header)".into(),
        ));
    }
    let num_segments = bytes[26] as usize;
    if num_segments == 0 {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment Ogg page has zero segments".into(),
        ));
    }
    let header_end = 27 + num_segments;
    if bytes.len() < header_end + 19 {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment is truncated before OpusHead identification header".into(),
        ));
    }
    let mut first_packet_len = 0usize;
    for &lace in &bytes[27..header_end] {
        first_packet_len += lace as usize;
        if lace < 255 {
            break;
        }
    }
    if first_packet_len < 19 || bytes.len() < header_end + first_packet_len {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment Ogg OpusHead packet length is invalid".into(),
        ));
    }
    let opus_head = &bytes[header_end..header_end + 19];
    if &opus_head[0..8] != b"OpusHead" {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment does not contain an OpusHead audio header".into(),
        ));
    }
    // RFC 7845 §5.1: upper 4 bits of version MUST be 0 (major version 0; standard version is 1).
    if (opus_head[8] & 0xF0) != 0 || opus_head[9] == 0 {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment has invalid OpusHead version or channel count".into(),
        ));
    }
    Ok(())
}
