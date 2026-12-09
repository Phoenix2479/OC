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
/// Computes the RFC 3533 Ogg page CRC-32 (`0x04C11DB7`, direct/MSB-first, init 0, no final XOR),
/// treating the 4-byte checksum field at offsets `22..26` as zero.
pub fn ogg_page_crc32(page: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    for (idx, &raw_byte) in page.iter().enumerate() {
        let byte = if (22..26).contains(&idx) { 0 } else { raw_byte };
        crc ^= (byte as u32) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Strictly validates an ENTIRE byte slice from byte 0 to exact EOF as a single-stream RFC 3533 /
/// RFC 7845 Ogg Opus audio stream:
/// - Every Ogg page has valid `OggS` v0 header, flags (`<= 0x07`), exact lacing lengths, and a
///   valid RFC 3533 CRC-32 checksum.
/// - Single logical bitstream (`serial_number` constant) with monotonic `page_seq = 0, 1, 2, ...`.
/// - First page has `BOS` (`0x02`) and its first packet is a valid `OpusHead` (`version & 0xF0 == 0`,
///   `channels >= 1`, valid channel mapping family `0 | 1 | 255`).
/// - Second logical packet begins with `OpusTags` (RFC 7845 §5.2).
/// - Final page has `EOS` (`0x04`) and ends at exact EOF (zero trailing junk/polyglot bytes).
pub fn validate_ogg_opus_bytes(bytes: &[u8]) -> Result<(), ProtoError> {
    if bytes.len() < 47 {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment is too short to be a valid Ogg Opus stream".into(),
        ));
    }

    let mut offset = 0usize;
    let mut expected_serial: Option<u32> = None;
    let mut expected_page_seq: u32 = 0;
    let mut saw_eos = false;

    // Track logical packet boundaries across Ogg page segments so we validate both
    // packet 0 (`OpusHead`) and packet 1 (`OpusTags`), even if `OpusTags` spans multiple segments.
    let mut packet_index: usize = 0;
    let mut packet_buf: Vec<u8> = Vec::new();
    let mut in_continued_packet = false;
    let mut validated_opus_head = false;
    let mut validated_opus_tags = false;

    while offset < bytes.len() {
        if saw_eos {
            return Err(ProtoError::InvalidEnvelope(
                "voice attachment contains trailing bytes after Ogg EOS page".into(),
            ));
        }
        if bytes.len() - offset < 27 {
            return Err(ProtoError::InvalidEnvelope(
                "voice attachment has truncated Ogg page header".into(),
            ));
        }
        let hdr = &bytes[offset..offset + 27];
        if &hdr[0..4] != b"OggS" || hdr[4] != 0 {
            return Err(ProtoError::InvalidEnvelope(
                "voice attachment contains non-Ogg data or unsupported Ogg version".into(),
            ));
        }
        let flags = hdr[5];
        if (flags & !0x07) != 0 {
            return Err(ProtoError::InvalidEnvelope(
                "voice attachment Ogg page has reserved header flags set".into(),
            ));
        }
        let is_cont = (flags & 0x01) != 0;
        let is_bos = (flags & 0x02) != 0;
        let is_eos = (flags & 0x04) != 0;

        let serial = u32::from_le_bytes([hdr[14], hdr[15], hdr[16], hdr[17]]);
        let page_seq = u32::from_le_bytes([hdr[18], hdr[19], hdr[20], hdr[21]]);
        let stored_crc = u32::from_le_bytes([hdr[22], hdr[23], hdr[24], hdr[25]]);
        let num_segments = hdr[26] as usize;

        if expected_page_seq == 0 {
            if !is_bos || is_cont {
                return Err(ProtoError::InvalidEnvelope(
                    "voice attachment first Ogg page must set BOS and not continuation".into(),
                ));
            }
            expected_serial = Some(serial);
        } else {
            if is_bos {
                return Err(ProtoError::InvalidEnvelope(
                    "voice attachment contains unexpected extra BOS page (chained/multiplexed stream rejected)".into(),
                ));
            }
            if expected_serial != Some(serial) {
                return Err(ProtoError::InvalidEnvelope(
                    "voice attachment contains multiple Ogg bitstreams".into(),
                ));
            }
            if is_cont != in_continued_packet {
                return Err(ProtoError::InvalidEnvelope(
                    "voice attachment Ogg packet continuation flag mismatch".into(),
                ));
            }
        }
        if page_seq != expected_page_seq {
            return Err(ProtoError::InvalidEnvelope(
                "voice attachment Ogg page sequence number is non-contiguous".into(),
            ));
        }

        let seg_table_start = offset + 27;
        let seg_table_end = seg_table_start + num_segments;
        if seg_table_end > bytes.len() {
            return Err(ProtoError::InvalidEnvelope(
                "voice attachment Ogg segment table truncated".into(),
            ));
        }
        let seg_table = &bytes[seg_table_start..seg_table_end];
        let payload_len: usize = seg_table.iter().map(|&b| b as usize).sum();
        let page_end = seg_table_end + payload_len;
        if page_end > bytes.len() {
            return Err(ProtoError::InvalidEnvelope(
                "voice attachment Ogg page payload truncated".into(),
            ));
        }

        let computed_crc = ogg_page_crc32(&bytes[offset..page_end]);
        if computed_crc != stored_crc {
            return Err(ProtoError::InvalidEnvelope(
                "voice attachment failed Ogg page CRC-32 verification".into(),
            ));
        }

        // Walk segments in this page to inspect packet 0 (OpusHead) and packet 1 (OpusTags).
        let mut seg_cursor = seg_table_end;
        for &lace in seg_table {
            let seg = &bytes[seg_cursor..seg_cursor + lace as usize];
            seg_cursor += lace as usize;
            if packet_index < 2 {
                // Cap header packet accumulation to 64 KiB so giant OpusTags comments can't OOM.
                if packet_buf.len() < 65_536 {
                    let take = (65_536 - packet_buf.len()).min(seg.len());
                    packet_buf.extend_from_slice(&seg[..take]);
                }
            }
            if lace < 255 {
                // Packet completes here!
                if packet_index == 0 {
                    validate_opus_head_packet(&packet_buf)?;
                    validated_opus_head = true;
                } else if packet_index == 1 {
                    if packet_buf.len() < 16 || &packet_buf[0..8] != b"OpusTags" {
                        return Err(ProtoError::InvalidEnvelope(
                            "voice attachment missing mandatory OpusTags header packet".into(),
                        ));
                    }
                    validated_opus_tags = true;
                }
                packet_buf.clear();
                packet_index += 1;
                in_continued_packet = false;
            } else {
                in_continued_packet = true;
            }
        }

        if is_eos {
            saw_eos = true;
        }
        expected_page_seq = expected_page_seq.checked_add(1).ok_or_else(|| {
            ProtoError::InvalidEnvelope("voice attachment Ogg page sequence overflow".into())
        })?;
        offset = page_end;
    }

    if !validated_opus_head || !validated_opus_tags {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment incomplete (missing OpusHead or OpusTags header)".into(),
        ));
    }
    if !saw_eos || in_continued_packet {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment missing Ogg EOS terminator or ends mid-packet".into(),
        ));
    }
    Ok(())
}

fn validate_opus_head_packet(pkt: &[u8]) -> Result<(), ProtoError> {
    if pkt.len() < 19 || &pkt[0..8] != b"OpusHead" {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment does not contain a valid OpusHead audio header".into(),
        ));
    }
    // RFC 7845 §5.1: upper 4 bits of version MUST be 0 (major version 0; standard version is 1).
    let version = pkt[8];
    let channels = pkt[9];
    let mapping_family = pkt[18];
    if (version & 0xF0) != 0 || channels == 0 {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment has invalid OpusHead version or channel count".into(),
        ));
    }
    match mapping_family {
        0 => {
            if pkt.len() != 19 || channels > 2 {
                return Err(ProtoError::InvalidEnvelope(
                    "voice attachment OpusHead mapping family 0 must be 19 bytes with 1–2 channels"
                        .into(),
                ));
            }
        }
        1 | 255 => {
            if pkt.len() < 21 + channels as usize {
                return Err(ProtoError::InvalidEnvelope(
                    "voice attachment OpusHead channel mapping table truncated".into(),
                ));
            }
        }
        _ => {
            return Err(ProtoError::InvalidEnvelope(
                "voice attachment has unsupported OpusHead channel mapping family".into(),
            ));
        }
    }
    Ok(())
}
