//! Minimal, zero-dependency, zero-`unsafe` X.509 DER/PEM `Validity.notAfter` parser
//! used by `oc-server` and `ocd` for automated 30-day certificate expiry warnings and
//! smooth zero-downtime certificate rotation (Phase 2D).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// Parses the `notAfter` Unix timestamp (seconds since 1970-01-01 UTC) from a PEM-encoded X.509
/// certificate. Returns `None` if the PEM or ASN.1 DER structure is malformed.
pub fn x509_pem_not_after_unix(pem: &str) -> Option<i64> {
    let start_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let start = pem.find(start_marker)? + start_marker.len();
    let rest = &pem[start..];
    let end = rest.find(end_marker)?;
    let b64: String = rest[..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let der = STANDARD.decode(b64).ok()?;
    x509_der_not_after_unix(&der)
}

/// Returns how many whole days remain until a PEM certificate expires (`< 0` if already expired).
pub fn cert_days_remaining(pem: &str, now_unix: i64) -> Option<i64> {
    let exp = x509_pem_not_after_unix(pem)?;
    Some((exp - now_unix).div_euclid(86_400))
}

/// Parses `TBSCertificate.validity.notAfter` from a DER-encoded X.509 certificate.
pub fn x509_der_not_after_unix(der: &[u8]) -> Option<i64> {
    let (tag, cert_body, _) = read_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional explicit [0] version
    if tbs.first().copied() == Some(0xA0) {
        let (_, _, rem) = read_tlv(tbs)?;
        tbs = rem;
    }
    // serialNumber (INTEGER)
    let (t, _, rem) = read_tlv(tbs)?;
    if t != 0x02 {
        return None;
    }
    // signature (AlgorithmIdentifier SEQUENCE)
    let (t, _, rem) = read_tlv(rem)?;
    if t != 0x30 {
        return None;
    }
    // issuer (Name SEQUENCE)
    let (t, _, rem) = read_tlv(rem)?;
    if t != 0x30 {
        return None;
    }
    // validity (SEQUENCE { notBefore, notAfter })
    let (t, validity, _) = read_tlv(rem)?;
    if t != 0x30 {
        return None;
    }
    let (_nb_tag, _nb_val, rem_val) = read_tlv(validity)?;
    let (na_tag, na_val, _) = read_tlv(rem_val)?;
    parse_asn1_time(na_tag, na_val)
}

fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let len_byte = *input.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let octets = input.get(2..2 + num_octets)?;
        let mut len = 0usize;
        for &b in octets {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    let val = input.get(header_len..end)?;
    let rem = input.get(end..)?;
    Some((tag, val, rem))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let s = s.strip_suffix('Z')?;
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280: 00..=49 => 2000..=2049, 50..=99 => 1950..=1999)
        0x17 if s.len() == 12 => {
            let yy: i64 = s.get(0..2)?.parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, s.get(2..)?)
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if s.len() == 14 => {
            let year: i64 = s.get(0..4)?.parse().ok()?;
            (year, s.get(4..)?)
        }
        _ => return None,
    };
    let month: u32 = rest.get(0..2)?.parse().ok()?;
    let day: u32 = rest.get(2..4)?.parse().ok()?;
    let hour: i64 = rest.get(4..6)?.parse().ok()?;
    let min: i64 = rest.get(6..8)?.parse().ok()?;
    let sec: i64 = rest.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + min * 60 + sec)
}

/// Howard Hinnant's exact civil-date-to-Unix-epoch-days algorithm.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}
