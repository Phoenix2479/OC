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
/// Validates a complete Ogg Opus voice note byte stream (RFC 3533 + RFC 7845 + RFC 6716 §3.2):
/// - Every Ogg page has valid `OggS` magic, version 0, contiguous page sequence, single bitstream
///   serial number, valid continuation flags, and an exact Ogg CRC-32 checksum.
/// - First page sets `BOS` (`0x02`) and its packet is a valid `OpusHead` (RFC 7845 §5.1).
/// - Second logical packet is a well-formed `OpusTags` (RFC 7845 §5.2, capped at 8 KiB, exact
///   vendor/comment lengths with no hidden trailing payload).
/// - At least one audio packet follows `OpusTags`, and every audio packet strictly satisfies
///   RFC 6716 §3.2 Opus TOC/frame-packing rules (valid code 0/1/2/3, <= 1275 B/frame, <= 120 ms,
///   zero-byte padding) with valid Ogg `granule_position` progression exceeding `pre_skip`.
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

    // Track logical packet boundaries across Ogg page segments so we validate packet 0
    // (`OpusHead`), packet 1 (`OpusTags`), and every audio packet (`packet_index >= 2`).
    let mut packet_index: usize = 0;
    let mut packet_buf: Vec<u8> = Vec::new();
    let mut in_continued_packet = false;
    let mut pre_skip: u64 = 0;
    let mut validated_opus_head = false;
    let mut validated_opus_tags = false;
    let mut audio_packet_count: usize = 0;
    let mut max_granule: u64 = 0;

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

        let granule = u64::from_le_bytes([
            hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13],
        ]);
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

        let mut page_completed_audio = false;
        let mut seg_cursor = seg_table_end;
        for &lace in seg_table {
            let seg = &bytes[seg_cursor..seg_cursor + lace as usize];
            seg_cursor += lace as usize;
            // Cap individual packet size: 8 KiB for OpusTags header, 64 KiB for audio packets
            // (RFC 6716 max single-stream packet is ~61 KiB for 48 * 1275B frames).
            let max_pkt_bytes = if packet_index == 1 { 8_192 } else { 65_536 };
            if packet_buf.len() + seg.len() > max_pkt_bytes {
                return Err(ProtoError::InvalidEnvelope(
                    "voice attachment contains an oversized Ogg Opus packet".into(),
                ));
            }
            packet_buf.extend_from_slice(seg);

            if lace < 255 {
                if packet_index == 0 {
                    pre_skip = validate_opus_head_packet(&packet_buf)? as u64;
                    if granule != 0 {
                        return Err(ProtoError::InvalidEnvelope(
                            "voice attachment OpusHead page must have granule_position 0".into(),
                        ));
                    }
                    validated_opus_head = true;
                } else if packet_index == 1 {
                    validate_opus_tags_packet(&packet_buf)?;
                    if granule != 0 {
                        return Err(ProtoError::InvalidEnvelope(
                            "voice attachment OpusTags page must have granule_position 0".into(),
                        ));
                    }
                    validated_opus_tags = true;
                } else {
                    validate_opus_audio_packet(&packet_buf)?;
                    audio_packet_count += 1;
                    page_completed_audio = true;
                }
                packet_buf.clear();
                packet_index += 1;
                in_continued_packet = false;
            } else {
                in_continued_packet = true;
            }
        }

        if page_completed_audio && granule != u64::MAX {
            if granule < max_granule {
                return Err(ProtoError::InvalidEnvelope(
                    "voice attachment Ogg granule_position moved backwards".into(),
                ));
            }
            max_granule = granule;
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
    if audio_packet_count == 0 {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment contains no Opus audio packets".into(),
        ));
    }
    if max_granule <= pre_skip {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment has zero playable Opus audio duration".into(),
        ));
    }
    if !saw_eos || in_continued_packet {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment missing Ogg EOS terminator or ends mid-packet".into(),
        ));
    }
    Ok(())
}

fn validate_opus_head_packet(pkt: &[u8]) -> Result<u16, ProtoError> {
    if pkt.len() < 19 || &pkt[0..8] != b"OpusHead" {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment does not contain a valid OpusHead audio header".into(),
        ));
    }
    // RFC 7845 §5.1: upper 4 bits of version MUST be 0 (major version 0; standard version is 1).
    let version = pkt[8];
    let channels = pkt[9];
    let pre_skip = u16::from_le_bytes([pkt[10], pkt[11]]);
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
    Ok(pre_skip)
}

/// Validates RFC 7845 §5.2 `OpusTags` structure strictly so arbitrary binary files cannot be
/// smuggled inside oversized or trailing comment fields.
fn validate_opus_tags_packet(pkt: &[u8]) -> Result<(), ProtoError> {
    if pkt.len() < 16 || &pkt[0..8] != b"OpusTags" {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment missing mandatory OpusTags header packet".into(),
        ));
    }
    let vendor_len = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]) as usize;
    let vendor_end = 12usize
        .checked_add(vendor_len)
        .ok_or_else(|| ProtoError::InvalidEnvelope("OpusTags vendor length overflow".into()))?;
    if vendor_end + 4 > pkt.len() {
        return Err(ProtoError::InvalidEnvelope(
            "OpusTags vendor string truncated".into(),
        ));
    }
    if std::str::from_utf8(&pkt[12..vendor_end]).is_err() {
        return Err(ProtoError::InvalidEnvelope(
            "OpusTags vendor string is not valid UTF-8".into(),
        ));
    }
    let comment_count = u32::from_le_bytes([
        pkt[vendor_end],
        pkt[vendor_end + 1],
        pkt[vendor_end + 2],
        pkt[vendor_end + 3],
    ]) as usize;
    if comment_count > 64 {
        return Err(ProtoError::InvalidEnvelope(
            "OpusTags contains too many comments".into(),
        ));
    }
    let mut cursor = vendor_end + 4;
    for _ in 0..comment_count {
        if cursor + 4 > pkt.len() {
            return Err(ProtoError::InvalidEnvelope(
                "OpusTags comment header truncated".into(),
            ));
        }
        let clen = u32::from_le_bytes([
            pkt[cursor],
            pkt[cursor + 1],
            pkt[cursor + 2],
            pkt[cursor + 3],
        ]) as usize;
        cursor += 4;
        let cend = cursor
            .checked_add(clen)
            .ok_or_else(|| ProtoError::InvalidEnvelope("OpusTags comment length overflow".into()))?;
        if cend > pkt.len() {
            return Err(ProtoError::InvalidEnvelope(
                "OpusTags comment payload truncated".into(),
            ));
        }
        if std::str::from_utf8(&pkt[cursor..cend]).is_err() {
            return Err(ProtoError::InvalidEnvelope(
                "OpusTags comment is not valid UTF-8".into(),
            ));
        }
        cursor = cend;
    }
    if cursor != pkt.len() {
        return Err(ProtoError::InvalidEnvelope(
            "OpusTags contains unexpected trailing bytes".into(),
        ));
    }
    Ok(())
}

/// Validates a single Opus audio packet's TOC byte and frame packing against RFC 6716 §3.2.
fn validate_opus_audio_packet(pkt: &[u8]) -> Result<(), ProtoError> {
    if pkt.is_empty() {
        return Err(ProtoError::InvalidEnvelope(
            "voice attachment contains empty Opus packet".into(),
        ));
    }
    let toc = pkt[0];
    let config = toc >> 3;
    let code = toc & 0x03;

    // Frame duration in 0.1 ms units (RFC 6716 Table 2): max total packet duration is 120 ms (1200).
    let frame_tenths_ms: u32 = match config {
        0 | 4 | 8 | 12 | 14 => 100,       // 10 ms
        1 | 5 | 9 | 13 | 15 => 200,       // 20 ms
        2 | 6 | 10 => 400,                // 40 ms
        3 | 7 | 11 => 600,                // 60 ms
        16 | 20 | 24 | 28 => 25,          // 2.5 ms
        17 | 21 | 25 | 29 => 50,          // 5 ms
        18 | 22 | 26 | 30 => 100,         // 10 ms
        19 | 23 | 27 | 31 => 200,         // 20 ms
        _ => unreachable!(),
    };

    const MAX_OPUS_FRAME_BYTES: usize = 1275;
    let body = &pkt[1..];

    let read_frame_len = |slice: &[u8], pos: &mut usize| -> Result<usize, ProtoError> {
        if *pos >= slice.len() {
            return Err(ProtoError::InvalidEnvelope(
                "truncated Opus VBR frame length".into(),
            ));
        }
        let b0 = slice[*pos] as usize;
        *pos += 1;
        if b0 < 252 {
            Ok(b0)
        } else {
            if *pos >= slice.len() {
                return Err(ProtoError::InvalidEnvelope(
                    "truncated 2-byte Opus frame length".into(),
                ));
            }
            let b1 = slice[*pos] as usize;
            *pos += 1;
            Ok(b0 + 4 * b1)
        }
    };

    match code {
        0 => {
            if body.len() > MAX_OPUS_FRAME_BYTES {
                return Err(ProtoError::InvalidEnvelope(
                    "Opus code-0 frame exceeds 1275-byte RFC 6716 limit".into(),
                ));
            }
        }
        1 => {
            if body.len() % 2 != 0 || (body.len() / 2) > MAX_OPUS_FRAME_BYTES {
                return Err(ProtoError::InvalidEnvelope(
                    "invalid Opus code-1 CBR packet length".into(),
                ));
            }
        }
        2 => {
            let mut pos = 0usize;
            let len1 = read_frame_len(body, &mut pos)?;
            if pos + len1 > body.len() {
                return Err(ProtoError::InvalidEnvelope(
                    "Opus code-2 first frame exceeds packet bounds".into(),
                ));
            }
            let len2 = body.len() - pos - len1;
            if len1 > MAX_OPUS_FRAME_BYTES || len2 > MAX_OPUS_FRAME_BYTES {
                return Err(ProtoError::InvalidEnvelope(
                    "Opus code-2 frame exceeds 1275-byte RFC 6716 limit".into(),
                ));
            }
        }
        3 => {
            if body.is_empty() {
                return Err(ProtoError::InvalidEnvelope(
                    "Opus code-3 packet missing frame count byte".into(),
                ));
            }
            let fcb = body[0];
            let vbr = (fcb & 0x80) != 0;
            let has_pad = (fcb & 0x40) != 0;
            let count = (fcb & 0x3F) as usize;
            if count == 0 || count > 48 || (count as u32) * frame_tenths_ms > 1200 {
                return Err(ProtoError::InvalidEnvelope(
                    "Opus code-3 frame count or total duration exceeds RFC 6716 limits".into(),
                ));
            }
            let mut pos = 1usize;
            let mut pad_bytes = 0usize;
            if has_pad {
                loop {
                    if pos >= body.len() {
                        return Err(ProtoError::InvalidEnvelope(
                            "truncated Opus code-3 padding header".into(),
                        ));
                    }
                    let p = body[pos] as usize;
                    pos += 1;
                    if p == 255 {
                        pad_bytes += 254;
                    } else {
                        pad_bytes += p;
                        break;
                    }
                }
            }
            if pos + pad_bytes > body.len() {
                return Err(ProtoError::InvalidEnvelope(
                    "Opus code-3 padding exceeds packet length".into(),
                ));
            }
            // RFC 6716 §3.2.5: all padding bytes at end of packet MUST be 0x00.
            let pad_slice = &body[body.len() - pad_bytes..];
            if pad_slice.iter().any(|&b| b != 0) {
                return Err(ProtoError::InvalidEnvelope(
                    "Opus code-3 packet contains non-zero padding bytes".into(),
                ));
            }
            let payload_end = body.len() - pad_bytes;
            if vbr {
                let mut sum_frames = 0usize;
                for _ in 0..(count - 1) {
                    let fl = read_frame_len(&body[..payload_end], &mut pos)?;
                    if fl > MAX_OPUS_FRAME_BYTES {
                        return Err(ProtoError::InvalidEnvelope(
                            "Opus code-3 VBR frame exceeds 1275-byte limit".into(),
                        ));
                    }
                    sum_frames += fl;
                }
                if pos + sum_frames > payload_end {
                    return Err(ProtoError::InvalidEnvelope(
                        "Opus code-3 VBR frames exceed packet bounds".into(),
                    ));
                }
                let last_len = payload_end - pos - sum_frames;
                if last_len > MAX_OPUS_FRAME_BYTES {
                    return Err(ProtoError::InvalidEnvelope(
                        "Opus code-3 final VBR frame exceeds 1275-byte limit".into(),
                    ));
                }
            } else {
                let rem = payload_end - pos;
                if rem % count != 0 || (rem / count) > MAX_OPUS_FRAME_BYTES {
                    return Err(ProtoError::InvalidEnvelope(
                        "Opus code-3 CBR frames do not divide packet evenly".into(),
                    ));
                }
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}
