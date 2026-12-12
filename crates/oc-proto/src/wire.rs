use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::error::ProtoError;
use crate::id::{
    Address, BlobId, ClaimId, ConversationId, DeviceId, EmailAddress, EpochId, MessageId, PermitId,
    ProfileName, Sha256Hex,
};
use crate::roster::{DeviceRoster, GroupRoster, PrekeyBundle};
use crate::validate::{
    ConversationKind, DeliveryStatus, MAX_WRAPPED_KEYS, MessageKind, SuiteId, validate_chat_text,
    validate_media_filename,
};

/// Inner plaintext frame serialized inside Layer A (`encrypted_body`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaintextFrame {
    pub v: u8,
    pub kind: MessageKind,
    pub sent_at_ms: i64,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<MessageId>,
}

/// Maximum number of message IDs accepted in a single `POST /v1/receipts` batch.
pub const MAX_RECEIPT_BATCH: usize = 200;

/// Exact byte length of an ML-KEM-768 ciphertext (FIPS 203).
pub const ML_KEM_768_CT_BYTES: usize = 1088;

/// Exact byte length of a `suite_id = 1` wrapped key ciphertext:
/// `content_key (32B) || body_hash (32B) || Poly1305 tag (16B) = 80B`.
pub const WRAPPED_KEY_CT_BYTES: usize = 80;

/// E2EE metadata serialized inside `PlaintextFrame.body` for `MessageKind::File` and `Voice`.
///
/// The mailbox server never sees `blob_key`, `filename`, `mime_type`, or `caption`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaAttachmentMeta {
    pub blob_id: BlobId,
    /// Base64url-encoded 32-byte single-use ChaCha20-Poly1305 key decrypting the blob.
    pub blob_key: String,
    /// SHA-256 hex digest of the encrypted blob ciphertext stored on `oc-server`.
    pub blob_sha256: Sha256Hex,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
}

impl MediaAttachmentMeta {
    pub fn validate(&self) -> Result<(), ProtoError> {
        validate_media_filename(&self.filename)?;
        check_b64url_len(&self.blob_key, 32, "media.blob_key")?;
        if self.mime_type.is_empty()
            || self.mime_type.len() > 128
            || !self.mime_type.contains('/')
            || !self
                .mime_type
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b';')
        {
            return Err(ProtoError::InvalidEnvelope("invalid media mime_type".into()));
        }
        if self.size_bytes == 0 {
            return Err(ProtoError::InvalidEnvelope(
                "media size_bytes must be > 0".into(),
            ));
        }
        if let Some(ref cap) = self.caption {
            validate_chat_text(cap)?;
        }
        Ok(())
    }
}

impl PlaintextFrame {
    pub fn text(sent_at_ms: i64, body: String, reply_to: Option<MessageId>) -> Result<Self, ProtoError> {
        validate_chat_text(&body)?;
        Ok(Self {
            v: 1,
            kind: MessageKind::Text,
            sent_at_ms,
            body,
            reply_to,
        })
    }

    pub fn media(
        kind: MessageKind,
        sent_at_ms: i64,
        meta: &MediaAttachmentMeta,
        reply_to: Option<MessageId>,
    ) -> Result<Self, ProtoError> {
        if kind == MessageKind::Text {
            return Err(ProtoError::InvalidEnvelope(
                "media frame must have kind File or Voice".into(),
            ));
        }
        meta.validate()?;
        let body = serde_json::to_string(meta)
            .map_err(|e| ProtoError::InvalidEnvelope(format!("media meta serialize: {e}")))?;
        validate_chat_text(&body)?;
        Ok(Self {
            v: 1,
            kind,
            sent_at_ms,
            body,
            reply_to,
        })
    }

    pub fn parse_media(&self) -> Result<Option<MediaAttachmentMeta>, ProtoError> {
        if self.kind == MessageKind::Text {
            return Ok(None);
        }
        let meta: MediaAttachmentMeta = serde_json::from_str(&self.body)
            .map_err(|e| ProtoError::InvalidEnvelope(format!("invalid media metadata JSON: {e}")))?;
        meta.validate()?;
        Ok(Some(meta))
    }

    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.v != 1 {
            return Err(ProtoError::InvalidEnvelope(format!(
                "unsupported plaintext frame version {}",
                self.v
            )));
        }
        validate_chat_text(&self.body)?;
        if self.kind != MessageKind::Text {
            let _ = self.parse_media()?;
        }
        Ok(())
    }
}

/// Layer A associated data for the shared `encrypted_body` (binds conversation & sender context,
/// intentionally omitting `target_device` because one body is shared across all target devices).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BodyAadContext<'a> {
    pub domain: &'static str,
    pub suite_id: SuiteId,
    pub conversation_id: ConversationId,
    pub sender_address: &'a Address,
    pub sender_device: DeviceId,
    pub message_id: MessageId,
    pub epoch: EpochId,
    pub kind: MessageKind,
    pub permit: Option<PermitId>,
}

impl<'a> BodyAadContext<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        suite_id: SuiteId,
        conversation_id: ConversationId,
        sender_address: &'a Address,
        sender_device: DeviceId,
        message_id: MessageId,
        epoch: EpochId,
        kind: MessageKind,
        permit: Option<PermitId>,
    ) -> Self {
        Self {
            domain: "OC-v1-BODY",
            suite_id,
            conversation_id,
            sender_address,
            sender_device,
            message_id,
            epoch,
            kind,
            permit,
        }
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("BodyAadContext serialization is infallible")
    }
}

/// Layer B associated data for a per-device `wrapped_key` ciphertext.
/// Binds this exact wrapper to one `target_device` and its `ratchet_header`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WrapperAadContext<'a> {
    pub domain: &'static str,
    pub suite_id: SuiteId,
    pub conversation_id: ConversationId,
    pub sender_address: &'a Address,
    pub sender_device: DeviceId,
    pub target_device: DeviceId,
    pub message_id: MessageId,
    pub epoch: EpochId,
    pub kind: MessageKind,
    pub permit: Option<PermitId>,
    pub ratchet_header: &'a RatchetHeader,
}

impl<'a> WrapperAadContext<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        suite_id: SuiteId,
        conversation_id: ConversationId,
        sender_address: &'a Address,
        sender_device: DeviceId,
        target_device: DeviceId,
        message_id: MessageId,
        epoch: EpochId,
        kind: MessageKind,
        permit: Option<PermitId>,
        ratchet_header: &'a RatchetHeader,
    ) -> Self {
        Self {
            domain: "OC-v1-WRAP",
            suite_id,
            conversation_id,
            sender_address,
            sender_device,
            target_device,
            message_id,
            epoch,
            kind,
            permit,
            ratchet_header,
        }
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("WrapperAadContext serialization is infallible")
    }
}

/// Signal Double Ratchet header transmitted alongside each per-device wrapped key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetHeader {
    pub dh_pub: String,
    pub prev_chain_len: u32,
    pub msg_num: u32,
}

/// Optional PQXDH initial handshake header attached only to messages establishing a new
/// pairwise session with an offline target device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqxdhInitHeader {
    pub sender_ik_sign_pub: String,
    pub sender_ik_dh_pub: String,
    pub sender_ek_dh_pub: String,
    pub spk_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opk_id: Option<u32>,
    pub pq_ciphertext: String,
}

/// One per-device wrapped key entry (encrypts `content_key (32B) || body_hash (32B)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKeyEntry {
    pub target_device: DeviceId,
    pub self_sync: bool,
    pub ratchet_header: RatchetHeader,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqxdh_init: Option<PqxdhInitHeader>,
    /// Base64-encoded ChaCha20-Poly1305 ciphertext of `content_key || body_hash`.
    pub ciphertext: String,
}

/// `POST /v1/messages` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageRequest {
    pub id: MessageId,
    pub suite_id: SuiteId,
    pub conversation_id: ConversationId,
    pub epoch: EpochId,
    pub kind: MessageKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit: Option<PermitId>,
    /// Optional out-of-band encrypted media blob UUID (required for `File`/`Voice`, forbidden for `Text`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_id: Option<BlobId>,
    /// Base64-encoded shared Layer A ciphertext.
    pub encrypted_body: String,
    /// SHA-256 hex digest of the decoded `encrypted_body` bytes.
    pub body_hash: Sha256Hex,
    pub wrapped_keys: Vec<WrappedKeyEntry>,
}

impl SendMessageRequest {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.kind == MessageKind::Text && (self.permit.is_some() || self.blob_id.is_some()) {
            return Err(ProtoError::InvalidEnvelope(
                "text messages must not carry a media permit or blob_id".into(),
            ));
        }
        if self.kind != MessageKind::Text && (self.permit.is_none() || self.blob_id.is_none()) {
            return Err(ProtoError::InvalidEnvelope(
                "file and voice messages require both a media permit and a blob_id".into(),
            ));
        }
        let body_bytes = STANDARD
            .decode(&self.encrypted_body)
            .map_err(|e| ProtoError::InvalidBase64(e.to_string()))?;
        if body_bytes.is_empty() {
            return Err(ProtoError::InvalidEnvelope(
                "encrypted_body must not be empty".into(),
            ));
        }
        if self.wrapped_keys.is_empty() || self.wrapped_keys.len() > MAX_WRAPPED_KEYS {
            return Err(ProtoError::InvalidEnvelope(format!(
                "wrapped_keys must contain 1..={MAX_WRAPPED_KEYS} target entries"
            )));
        }
        let mut seen = BTreeSet::new();
        for entry in &self.wrapped_keys {
            if !seen.insert(entry.target_device) {
                return Err(ProtoError::InvalidEnvelope(format!(
                    "duplicate target device {}",
                    entry.target_device
                )));
            }
            check_b64url_len(&entry.ratchet_header.dh_pub, 32, "ratchet_header.dh_pub")?;
            if let Some(ref init) = entry.pqxdh_init {
                check_b64url_len(&init.sender_ik_sign_pub, 32, "pqxdh_init.sender_ik_sign_pub")?;
                check_b64url_len(&init.sender_ik_dh_pub, 32, "pqxdh_init.sender_ik_dh_pub")?;
                check_b64url_len(&init.sender_ek_dh_pub, 32, "pqxdh_init.sender_ek_dh_pub")?;
                check_b64url_len(
                    &init.pq_ciphertext,
                    ML_KEM_768_CT_BYTES,
                    "pqxdh_init.pq_ciphertext",
                )?;
            }
            let ct = STANDARD
                .decode(&entry.ciphertext)
                .map_err(|e| ProtoError::InvalidBase64(e.to_string()))?;
            if ct.len() != WRAPPED_KEY_CT_BYTES {
                return Err(ProtoError::InvalidEnvelope(format!(
                    "wrapped key ciphertext must decode to {WRAPPED_KEY_CT_BYTES} bytes, got {}",
                    ct.len()
                )));
            }
        }
        Ok(())
    }
}

fn check_b64url_len(val: &str, expected: usize, field: &str) -> Result<(), ProtoError> {
    let raw = URL_SAFE_NO_PAD
        .decode(val)
        .map_err(|e| ProtoError::InvalidBase64(format!("{field}: {e}")))?;
    if raw.len() != expected {
        return Err(ProtoError::InvalidEnvelope(format!(
            "{field} must decode to {expected} bytes, got {}",
            raw.len()
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SendMessageResponse {
    Accepted { accepted: MessageId },
    Cancelled { cancelled: bool },
}

/// HTTP `409 Conflict` payload returned atomically when any target device in `wrapped_keys`
/// is no longer active on `oc-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleDevicesError {
    pub error: String,
    pub revoked: Vec<DeviceId>,
    pub active_devices: Vec<DeviceId>,
}

/// Single pending envelope delivered to one target device via `GET /v1/inbox` or `/v1/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxEnvelope {
    pub seq: i64,
    pub sender_device: DeviceId,
    pub sender_address: Address,
    pub message_id: MessageId,
    pub suite_id: SuiteId,
    pub conversation_id: ConversationId,
    pub epoch: EpochId,
    pub kind: MessageKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit: Option<PermitId>,
    pub encrypted_body: String,
    pub body_hash: Sha256Hex,
    pub wrapped_key: WrappedKeyEntry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxResponse {
    pub messages: Vec<InboxEnvelope>,
}

/// `POST /v1/enroll/claim` bootstrap request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollClaimRequest {
    pub code: String,
    pub claim_id: ClaimId,
    pub device_id: DeviceId,
    pub tls_cert_pem: String,
    pub prekey_bundle: PrekeyBundle,
}

/// `POST /v1/enroll/claim` response returning the fresh device token and server certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollClaimResponse {
    pub profile: ProfileName,
    pub device_id: DeviceId,
    pub token: String,
    pub server_cert_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceBundlesResponse {
    pub profile: ProfileName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster: Option<DeviceRoster>,
    pub bundles: Vec<PrekeyBundle>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactsResponse {
    /// Active mutual relationships: `peer -> epoch`.
    pub active: BTreeMap<ProfileName, EpochId>,
    /// Profiles this user has approved that have not yet reciprocated.
    #[serde(default)]
    pub pending_outgoing: Vec<ProfileName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRequest {
    pub email: EmailAddress,
}

/// `POST /v1/invites/code` response: recipient-agnostic 24h single-use contact invite token
/// for copy-paste sharing over any channel (zero SMTP required, zero email enumeration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueInviteCodeResponse {
    pub token: String,
    pub expires_at: i64,
}

pub const HTTP_AUTH_DEVICE_HEADER: &str = "x-oc-device-id";
pub const HTTP_AUTH_TIMESTAMP_HEADER: &str = "x-oc-timestamp";
pub const HTTP_AUTH_SIGNATURE_HEADER: &str = "x-oc-signature";
pub const HTTP_AUTH_MAX_SKEW_SECS: i64 = 60;
pub const HTTP_MEDIA_PERMIT_HEADER: &str = "x-oc-permit";

/// `POST /v1/permits/{sender}/grant` request body (Phase 2C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantPermitRequest {
    /// Optional client-generated `PermitId` so the granting device can sign the exact permit tuple
    /// with `IK_sign` before uploading (enables zero-server-trust multi-device verification).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_id: Option<PermitId>,
    pub allow_file: bool,
    pub allow_voice: bool,
    /// When `true`, `sender` may only deliver media while the recipient is actively online.
    #[serde(default)]
    pub online_only: bool,
    /// Optional recipient-configured maximum encrypted blob size (bytes). `None` = server default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Optional Ed25519 signature by the granting device's `IK_sign` over
    /// `canonical_media_permit_bytes(...)` so sibling devices of the same profile can verify the
    /// permit without trusting `oc-server`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Active directional media permit metadata returned by `oc-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPermitWire {
    pub permit_id: PermitId,
    pub grantor: ProfileName,
    pub sender: ProfileName,
    pub epoch: EpochId,
    pub allow_file: bool,
    pub allow_voice: bool,
    pub online_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grantor_device: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Canonical bytes signed by a grantor device's `IK_sign` to authorize a directional media permit
/// across all trusted devices of the grantor's profile (zero-server-trust multi-device consent).
#[allow(clippy::too_many_arguments)]
pub fn canonical_media_permit_bytes(
    permit_id: PermitId,
    grantor: &ProfileName,
    sender: &ProfileName,
    epoch: EpochId,
    allow_file: bool,
    allow_voice: bool,
    online_only: bool,
    max_bytes: Option<u64>,
) -> Vec<u8> {
    let cap = max_bytes
        .map(|n| n.to_string())
        .unwrap_or_else(|| "none".to_owned());
    format!(
        "OC-v1-MEDIA-PERMIT\n{permit_id}\n{grantor}\n{sender}\n{epoch}\n{allow_file}\n{allow_voice}\n{online_only}\n{cap}"
    )
    .into_bytes()
}

/// Signed revocation record proving a grantor device explicitly revoked `permit_id`
/// (prevents a stale or compromised mailbox from replaying an older signed permit within the same epoch).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPermitRevocationWire {
    pub permit_id: PermitId,
    pub grantor: ProfileName,
    pub sender: ProfileName,
    pub epoch: EpochId,
    pub revoked_at: i64,
    pub revoker_device: DeviceId,
    pub signature: String,
}

/// Optional signed payload for `POST /v1/permits/{sender}/revoke`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokePermitRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_id: Option<PermitId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<EpochId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Canonical bytes signed by a grantor device's `IK_sign` to durably revoke a directional media permit
/// across all trusted devices of the grantor's profile.
pub fn canonical_media_permit_revocation_bytes(
    permit_id: PermitId,
    grantor: &ProfileName,
    sender: &ProfileName,
    epoch: EpochId,
    revoked_at: i64,
) -> Vec<u8> {
    format!("OC-v1-MEDIA-REVOKE\n{permit_id}\n{grantor}\n{sender}\n{epoch}\n{revoked_at}")
        .into_bytes()
}

/// `GET /v1/permits` response listing directional permits granted by and to the caller, plus
/// signed revocation records issued by the caller's profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermitsResponse {
    pub granted_by_me: Vec<MediaPermitWire>,
    pub granted_to_me: Vec<MediaPermitWire>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocations: Vec<MediaPermitRevocationWire>,
}

/// `PUT /v1/blobs/{blob_id}` upload acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadBlobResponse {
    pub blob_id: BlobId,
    pub size_bytes: u64,
    pub sha256: Sha256Hex,
}

/// Threshold (days) below which `ocd` and `oc-server` warn about upcoming certificate expiry.
pub const CERT_EXPIRY_WARN_DAYS: i64 = 30;

/// `POST /v1/devices/rotate-cert` request for zero-downtime client TLS certificate rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateCertRequest {
    pub new_tls_cert_pem: String,
    /// Ed25519 signature by the device's `IK_sign` over `canonical_rotate_cert_bytes(...)`.
    pub signature: String,
}

/// `POST /v1/devices/rotate-cert` response confirming rotation and old-cert grace expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateCertResponse {
    pub device_id: DeviceId,
    pub new_tls_cert_fp: Sha256Hex,
    pub grace_until: i64,
}

/// Canonical bytes signed by a device's `IK_sign` to authorize rotating its mTLS certificate.
pub fn canonical_rotate_cert_bytes(device_id: DeviceId, new_tls_cert_fp: &Sha256Hex) -> Vec<u8> {
    format!("OC-v1-ROTATE-CERT\n{device_id}\n{new_tls_cert_fp}").into_bytes()
}

/// Canonical bytes signed by a device's `IK_sign` (Ed25519) for authenticated HTTP/WS requests
/// (enforced in `--proxy-mode` behind nginx where TLS terminates at the reverse proxy).
pub fn canonical_http_auth_bytes(
    device_id: DeviceId,
    method: &str,
    path_and_query: &str,
    timestamp_unix: i64,
    body_sha256_hex: &str,
) -> Vec<u8> {
    format!(
        "OC-v1-HTTP\n{device_id}\n{}\n{path_and_query}\n{timestamp_unix}\n{body_sha256_hex}",
        method.to_ascii_uppercase()
    )
    .into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptInviteRequest {
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptInviteResponse {
    pub peer: ProfileName,
    pub epoch: EpochId,
    pub active: BTreeMap<ProfileName, EpochId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptsRequest {
    pub ids: Vec<MessageId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptItem {
    pub id: MessageId,
    pub status: DeliveryStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptsResponse {
    pub receipts: Vec<ReceiptItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationSummaryWire {
    pub conversation_id: ConversationId,
    pub kind: ConversationKind,
    pub epoch: EpochId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<ProfileName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_roster: Option<GroupRoster>,
}

/// Real-time events pushed by `oc-server` over `GET /v1/stream` (WebSocket).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ServerStreamEvent {
    Envelope {
        envelope: Box<InboxEnvelope>,
    },
    Receipt {
        id: MessageId,
        status: DeliveryStatus,
    },
    ContactUpdated {
        peer: ProfileName,
        epoch: Option<EpochId>,
    },
    RosterUpdated {
        profile: ProfileName,
        roster_seq: u64,
    },
    PermitUpdated {
        grantor: ProfileName,
        sender: ProfileName,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        permit_id: Option<PermitId>,
    },
}
