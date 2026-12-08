use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;
use uuid::Uuid;

use crate::error::ProtoError;

fn is_valid_slug(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

fn is_valid_host(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Validated human handle: `[a-z][a-z0-9_-]{0,31}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ProfileName(String);

impl ProfileName {
    pub fn parse(input: impl Into<String>) -> Result<Self, ProtoError> {
        let s = input.into();
        if is_valid_slug(&s) {
            Ok(Self(s))
        } else {
            Err(ProtoError::InvalidProfileName(s))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ProfileName {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for ProfileName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Future-proof user address: local handle (`bob`) today, or `bob@mailbox.example`
/// for Milestone 4 federation without changing wire framing or AAD rules.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address {
    local: ProfileName,
    host: Option<String>,
}

impl Address {
    pub fn local(profile: ProfileName) -> Self {
        Self {
            local: profile,
            host: None,
        }
    }

    pub fn parse(input: &str) -> Result<Self, ProtoError> {
        match input.split_once('@') {
            None => {
                let local = ProfileName::parse(input)
                    .map_err(|_| ProtoError::InvalidAddress(input.to_owned()))?;
                Ok(Self { local, host: None })
            }
            Some((local_part, host_part)) => {
                if host_part.contains('@') || !is_valid_host(host_part) {
                    return Err(ProtoError::InvalidAddress(input.to_owned()));
                }
                let local = ProfileName::parse(local_part)
                    .map_err(|_| ProtoError::InvalidAddress(input.to_owned()))?;
                Ok(Self {
                    local,
                    host: Some(host_part.to_owned()),
                })
            }
        }
    }

    pub fn local_part(&self) -> &ProfileName {
        &self.local
    }

    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Some(host) => write!(f, "{}@{}", self.local, host),
            None => f.write_str(self.local.as_str()),
        }
    }
}

impl FromStr for Address {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Normalized, validated email address used for contact invitations and local contact metadata.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct EmailAddress(String);

impl EmailAddress {
    pub fn parse(input: &str) -> Result<Self, ProtoError> {
        if input.is_empty() || input.len() > 254 {
            return Err(ProtoError::InvalidEmail(input.to_owned()));
        }
        let Some((local, domain)) = input.split_once('@') else {
            return Err(ProtoError::InvalidEmail(input.to_owned()));
        };
        if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.contains('@') {
            return Err(ProtoError::InvalidEmail(input.to_owned()));
        }
        let local_ok = local.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'%' | b'-')
        });
        let domain_lower = domain.to_ascii_lowercase();
        let Some((_, tld)) = domain_lower.rsplit_once('.') else {
            return Err(ProtoError::InvalidEmail(input.to_owned()));
        };
        let tld_ok = (2..=63).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic());
        if !local_ok || !is_valid_host(&domain_lower) || !tld_ok {
            return Err(ProtoError::InvalidEmail(input.to_owned()));
        }
        Ok(Self(format!(
            "{}@{}",
            local.to_ascii_lowercase(),
            domain_lower
        )))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for EmailAddress {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for EmailAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Local namespace identifier for a configured mailbox account inside `ocd`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct MailboxId(String);

impl MailboxId {
    pub const PRIMARY: &'static str = "primary";

    pub fn primary() -> Self {
        Self(Self::PRIMARY.to_owned())
    }

    pub fn parse(input: impl Into<String>) -> Result<Self, ProtoError> {
        let s = input.into();
        if is_valid_slug(&s) {
            Ok(Self(s))
        } else {
            Err(ProtoError::InvalidMailboxId(s))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for MailboxId {
    fn default() -> Self {
        Self::primary()
    }
}

impl fmt::Display for MailboxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for MailboxId {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for MailboxId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

macro_rules! uuid_newtype {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn new_v4() -> Self {
                Self(Uuid::new_v4())
            }

            pub fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }
    };
}

uuid_newtype!(DeviceId, "Unique UUIDv4 identifier for an enrolled device.");
uuid_newtype!(
    ConversationId,
    "Unique UUIDv4 identifier for a DM or group conversation."
);
uuid_newtype!(
    MessageId,
    "Client-generated UUIDv4 for idempotent message delivery."
);
uuid_newtype!(
    EpochId,
    "Relationship or group membership epoch UUIDv4."
);
uuid_newtype!(
    PermitId,
    "Directional, revocable media permission UUIDv4 (Milestone 2)."
);
uuid_newtype!(
    BlobId,
    "Encrypted out-of-band media blob UUIDv4 (Phase 2C)."
);
uuid_newtype!(
    ClaimId,
    "Client-generated UUIDv4 for idempotent first-time enrollment claim retries."
);

/// Strictly validated 64-character lowercase SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    pub fn parse(input: &str) -> Result<Self, ProtoError> {
        if input.len() != 64
            || !input
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProtoError::InvalidSha256Hex);
        }
        Ok(Self(input.to_owned()))
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        Self(out)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Sha256Hex {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for Sha256Hex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Self-contained out-of-band pairing URI emitted by `ochat server invite-device`:
/// - Direct pinned TLS 1.3 mTLS: `oc-enroll://v1?url=https%3A%2F%2F...&pin=sha256:<64-hex>&code=<base64url-256bit>`
/// - Public HTTPS reverse proxy (`nginx` + Let's Encrypt): `oc-enroll://v1?url=https%3A%2F%2F...&pin=webpki&code=<base64url-256bit>`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollUri {
    pub url: Url,
    /// `Some(fp)` for strict leaf-cert SHA-256 pinning; `None` for standard WebPKI (`pin=webpki`).
    pub server_cert_pin: Option<Sha256Hex>,
    pub code: String,
}

impl EnrollUri {
    pub fn new(url: Url, server_cert_pin: Sha256Hex, code: String) -> Result<Self, ProtoError> {
        validate_mailbox_origin(&url)?;
        validate_enroll_code(&code)?;
        Ok(Self {
            url,
            server_cert_pin: Some(server_cert_pin),
            code,
        })
    }

    pub fn new_webpki(url: Url, code: String) -> Result<Self, ProtoError> {
        validate_mailbox_origin(&url)?;
        validate_enroll_code(&code)?;
        Ok(Self {
            url,
            server_cert_pin: None,
            code,
        })
    }

    pub fn is_webpki(&self) -> bool {
        self.server_cert_pin.is_none()
    }

    pub fn parse(input: &str) -> Result<Self, ProtoError> {
        let parsed = Url::parse(input)
            .map_err(|e| ProtoError::InvalidEnrollUri(format!("malformed URI: {e}")))?;
        if parsed.scheme() != "oc-enroll"
            || parsed.host_str() != Some("v1")
            || parsed.port().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || !parsed.path().is_empty()
            || parsed.fragment().is_some()
        {
            return Err(ProtoError::InvalidEnrollUri(
                "expected exact base 'oc-enroll://v1?...'".into(),
            ));
        }

        let mut raw_url: Option<String> = None;
        let mut raw_pin: Option<String> = None;
        let mut raw_code: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "url" => {
                    if raw_url.is_some() {
                        return Err(ProtoError::InvalidEnrollUri(
                            "duplicate 'url' parameter".into(),
                        ));
                    }
                    raw_url = Some(v.into_owned());
                }
                "pin" => {
                    if raw_pin.is_some() {
                        return Err(ProtoError::InvalidEnrollUri(
                            "duplicate 'pin' parameter".into(),
                        ));
                    }
                    raw_pin = Some(v.into_owned());
                }
                "code" => {
                    if raw_code.is_some() {
                        return Err(ProtoError::InvalidEnrollUri(
                            "duplicate 'code' parameter".into(),
                        ));
                    }
                    raw_code = Some(v.into_owned());
                }
                other => {
                    return Err(ProtoError::InvalidEnrollUri(format!(
                        "unexpected query parameter '{other}'"
                    )));
                }
            }
        }

        let url_str = raw_url
            .ok_or_else(|| ProtoError::InvalidEnrollUri("missing 'url' parameter".into()))?;
        let url = Url::parse(&url_str)
            .map_err(|e| ProtoError::InvalidEnrollUri(format!("invalid mailbox url: {e}")))?;
        validate_mailbox_origin(&url)?;

        let pin_str = raw_pin
            .ok_or_else(|| ProtoError::InvalidEnrollUri("missing 'pin' parameter".into()))?;
        let server_cert_pin = if pin_str == "webpki" {
            None
        } else {
            let hex = pin_str.strip_prefix("sha256:").ok_or_else(|| {
                ProtoError::InvalidEnrollUri(
                    "pin must be 'webpki' or start with 'sha256:'".into(),
                )
            })?;
            let fp = Sha256Hex::parse(hex).map_err(|_| {
                ProtoError::InvalidEnrollUri("pin must be 64 lowercase hex chars".into())
            })?;
            Some(fp)
        };

        let code = raw_code
            .ok_or_else(|| ProtoError::InvalidEnrollUri("missing 'code' parameter".into()))?;
        validate_enroll_code(&code)?;

        Ok(Self {
            url,
            server_cert_pin,
            code,
        })
    }

    pub fn to_uri_string(&self) -> String {
        let mut uri = Url::parse("oc-enroll://v1").expect("static URI is valid");
        let pin_val = match &self.server_cert_pin {
            Some(fp) => format!("sha256:{fp}"),
            None => "webpki".to_owned(),
        };
        uri.query_pairs_mut()
            .append_pair("url", self.url.as_str().trim_end_matches('/'))
            .append_pair("pin", &pin_val)
            .append_pair("code", &self.code);
        uri.into()
    }
}

impl fmt::Display for EnrollUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri_string())
    }
}

impl FromStr for EnrollUri {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Validates that a mailbox base URL is a clean HTTPS origin (works with Tailscale, LAN, IP, or public VPS).
pub fn validate_mailbox_origin(url: &Url) -> Result<(), ProtoError> {
    if url.scheme() != "https" {
        return Err(ProtoError::InvalidEnrollUri(
            "mailbox url must use https://".into(),
        ));
    }
    if url.host().is_none() {
        return Err(ProtoError::InvalidEnrollUri(
            "mailbox url must include a host".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ProtoError::InvalidEnrollUri(
            "mailbox url must not contain userinfo".into(),
        ));
    }
    if (url.path() != "" && url.path() != "/") || url.query().is_some() || url.fragment().is_some()
    {
        return Err(ProtoError::InvalidEnrollUri(
            "mailbox url must be a bare origin (no path, query, or fragment)".into(),
        ));
    }
    Ok(())
}

fn validate_enroll_code(code: &str) -> Result<(), ProtoError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(code)
        .map_err(|_| ProtoError::InvalidEnrollUri("code must be unpadded base64url".into()))?;
    if decoded.len() != 32 {
        return Err(ProtoError::InvalidEnrollUri(
            "code must decode to 32 bytes (256 bits)".into(),
        ));
    }
    Ok(())
}
