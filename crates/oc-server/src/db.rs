use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oc_crypto::encoding::random_bytes;
use oc_crypto::identity::{decode_verifying_key, verify_ed25519};
use oc_crypto::{sha256_digest_hex, validate_roster_entry_keys, verify_prekey_bundle};
use oc_proto::{
    AcceptInviteResponse, Address, BlobId, ContactsResponse, ConversationId, ConversationKind,
    ConversationSummaryWire, DeliveryStatus, DeviceBundlesResponse, DeviceId, DeviceRoster,
    EmailAddress, EnrollClaimRequest, EnrollClaimResponse, EpochId, GrantPermitRequest,
    GroupRoster, InboxEnvelope, IssueInviteCodeResponse, MAX_MEDIA_BLOB_BYTES, MAX_RECEIPT_BATCH,
    MediaPermitRevocationWire, MediaPermitWire, MessageId, MessageKind, OneTimePrekey, PermitId,
    PermitsResponse, PrekeyBundle, ProfileName, ReceiptItem, RevokePermitRequest,
    RotateCertRequest, RotateCertResponse, SendMessageRequest, SendMessageResponse, Sha256Hex,
    StaleDevicesError, SuiteId, UploadBlobResponse, WrappedKeyEntry, canonical_media_permit_bytes,
    canonical_media_permit_revocation_bytes, canonical_rotate_cert_bytes,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use subtle::ConstantTimeEq;

use crate::error::ServerError;
use crate::tls::cert_pem_fingerprint;

/// 15-minute enrollment code validity.
pub const ENROLL_CODE_TTL_SECS: i64 = 15 * 60;
/// 5-minute idempotent retry window for drop-after-redemption recovery.
pub const ENROLL_RETRY_WINDOW_SECS: i64 = 5 * 60;
/// 24-hour single-use email invitation validity.
pub const INVITE_TTL_SECS: i64 = 24 * 60 * 60;
/// 60-second per-pair email invitation rate limit.
pub const INVITE_COOLDOWN_SECS: i64 = 60;
/// 30-day undelivered envelope retention TTL.
pub const MESSAGE_TTL_SECS: i64 = 30 * 24 * 60 * 60;
/// 7-day tombstone retention after purge/expiry so senders can still read terminal receipts.
pub const TOMBSTONE_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;
/// Default maximum pending unpurged payload bytes per profile (50 MiB).
pub const DEFAULT_PROFILE_QUOTA_BYTES: i64 = 50 * 1024 * 1024;
/// Maximum OPKs uploaded in one request and maximum unconsumed OPKs stored per device.
pub const MAX_OPKS_PER_UPLOAD: usize = 100;
pub const MAX_UNCONSUMED_OPKS_PER_DEVICE: i64 = 200;

#[derive(Debug, Clone)]
pub struct AuthenticatedDevice {
    pub device_id: DeviceId,
    pub profile: ProfileName,
}

#[derive(Debug, Clone)]
pub struct MailJob {
    pub id: i64,
    pub recipient_email: String,
    pub sender_profile: String,
    pub subject: String,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct AcceptedMessageEffect {
    pub response: SendMessageResponse,
    pub envelopes_to_push: Vec<(DeviceId, InboxEnvelope)>,
}

#[derive(Debug, Clone)]
pub struct DeliveryUpdateEffect {
    pub cancelled: bool,
    pub sender_device: Option<DeviceId>,
    pub new_receipt_status: Option<DeliveryStatus>,
}

/// Devices notified on both sides of a contact approval/removal/invite-acceptance,
/// kept separate so each side receives the OTHER party's `peer` handle.
#[derive(Debug, Clone)]
pub struct ContactNotifyTargets {
    pub own_devices: Vec<DeviceId>,
    pub peer_devices: Vec<DeviceId>,
}

/// SQLite WAL-backed mailbox store.
///
/// Opens short-lived connections per operation (backed by SQLite WAL + `synchronous=NORMAL` +
/// 5s busy timeout), strictly using `BEGIN DEFERRED` for multi-statement reads and
/// `BEGIN IMMEDIATE` for short writes (never holding DB locks across external I/O).
pub struct MailboxStore {
    db_path: PathBuf,
    profile_quota_bytes: i64,
}

impl MailboxStore {
    pub fn open(db_path: impl Into<PathBuf>) -> Result<Self, ServerError> {
        let store = Self {
            db_path: db_path.into(),
            profile_quota_bytes: DEFAULT_PROFILE_QUOTA_BYTES,
        };
        store.initialize()?;
        Ok(store)
    }

    pub fn with_quota_bytes(mut self, quota_bytes: i64) -> Self {
        self.profile_quota_bytes = quota_bytes;
        self
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn connect(&self) -> Result<Connection, ServerError> {
        let conn = Connection::open(&self.db_path)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Ok(conn)
    }

    fn initialize(&self) -> Result<(), ServerError> {
        if let Some(parent) = self.db_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = self.connect()?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                profile TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                tls_cert_fp TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_devices_profile_active
                ON devices(profile, active);

            CREATE TABLE IF NOT EXISTS device_cert_grace (
                device_id TEXT PRIMARY KEY REFERENCES devices(id),
                prev_tls_cert_fp TEXT NOT NULL,
                grace_until INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS enroll_codes (
                code_hash TEXT PRIMARY KEY,
                profile TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                claimed_by_claim_id TEXT,
                claimed_by_device TEXT,
                claimed_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS prekey_bundles (
                device_id TEXT PRIMARY KEY REFERENCES devices(id),
                profile TEXT NOT NULL,
                bundle_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS one_time_prekeys (
                device_id TEXT NOT NULL REFERENCES devices(id),
                opk_id INTEGER NOT NULL,
                opk_json TEXT NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(device_id, opk_id)
            );

            CREATE TABLE IF NOT EXISTS device_rosters (
                profile TEXT PRIMARY KEY,
                roster_seq INTEGER NOT NULL,
                roster_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS approvals (
                owner TEXT NOT NULL,
                peer TEXT NOT NULL,
                epoch TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                PRIMARY KEY(owner, peer)
            );

            CREATE TABLE IF NOT EXISTS conversations (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                epoch TEXT NOT NULL,
                group_roster_json TEXT,
                active INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS conversation_members (
                conversation_id TEXT NOT NULL REFERENCES conversations(id),
                profile TEXT NOT NULL,
                PRIMARY KEY(conversation_id, profile)
            );

            CREATE TABLE IF NOT EXISTS messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT NOT NULL REFERENCES devices(id),
                id TEXT NOT NULL,
                sender_profile TEXT NOT NULL,
                suite_id INTEGER NOT NULL,
                conversation_id TEXT NOT NULL,
                epoch TEXT NOT NULL,
                kind TEXT NOT NULL,
                permit TEXT,
                encrypted_body TEXT,
                body_hash TEXT NOT NULL,
                payload_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                purged INTEGER NOT NULL DEFAULT 0,
                purged_at INTEGER,
                UNIQUE(sender, id)
            );
            CREATE INDEX IF NOT EXISTS idx_messages_expires
                ON messages(purged, expires_at);

            CREATE TABLE IF NOT EXISTS deliveries (
                device TEXT NOT NULL REFERENCES devices(id),
                sender TEXT NOT NULL,
                id TEXT NOT NULL,
                self_sync INTEGER NOT NULL DEFAULT 0,
                wrapped_key_json TEXT,
                received INTEGER NOT NULL DEFAULT 0,
                rejected INTEGER NOT NULL DEFAULT 0,
                revoked INTEGER NOT NULL DEFAULT 0,
                expired INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(device, sender, id),
                FOREIGN KEY(sender, id) REFERENCES messages(sender, id)
            );
            CREATE INDEX IF NOT EXISTS idx_deliveries_pending
                ON deliveries(device, received, rejected, revoked, expired);

            CREATE TABLE IF NOT EXISTS invite_addresses (
                profile TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL
            );

            CREATE TABLE IF NOT EXISTS invitations (
                token_hash TEXT PRIMARY KEY,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                UNIQUE(sender, recipient)
            );

            CREATE TABLE IF NOT EXISTS invite_codes (
                token_hash TEXT PRIMARY KEY,
                sender TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_invite_codes_sender
                ON invite_codes(sender, expires_at);

            CREATE TABLE IF NOT EXISTS mail_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient_email TEXT NOT NULL,
                sender_profile TEXT NOT NULL,
                recipient_profile TEXT NOT NULL DEFAULT '',
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS media_permits (
                permit_id TEXT PRIMARY KEY,
                grantor TEXT NOT NULL,
                sender TEXT NOT NULL,
                epoch TEXT NOT NULL,
                allow_file INTEGER NOT NULL,
                allow_voice INTEGER NOT NULL,
                online_only INTEGER NOT NULL DEFAULT 0,
                max_bytes INTEGER,
                created_at INTEGER NOT NULL,
                grantor_device TEXT,
                signature TEXT,
                UNIQUE(grantor, sender)
            );

            CREATE TABLE IF NOT EXISTS media_permit_revocations (
                permit_id TEXT PRIMARY KEY,
                grantor TEXT NOT NULL,
                sender TEXT NOT NULL,
                epoch TEXT NOT NULL,
                revoked_at INTEGER NOT NULL,
                revoker_device TEXT NOT NULL,
                signature TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_media_revocations_grantor ON media_permit_revocations(grantor);

            CREATE TABLE IF NOT EXISTS media_blobs (
                blob_id TEXT PRIMARY KEY,
                uploader_profile TEXT NOT NULL,
                uploader_device TEXT NOT NULL REFERENCES devices(id),
                permit_id TEXT NOT NULL,
                message_sender TEXT,
                message_id TEXT,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                ciphertext BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_media_blobs_permit ON media_blobs(permit_id);
            CREATE INDEX IF NOT EXISTS idx_media_blobs_expires ON media_blobs(expires_at);
            ",
        )?;
        // Lossless migration for existing Phase 2C databases lacking signed-permit columns.
        let _ = conn.execute("ALTER TABLE media_permits ADD COLUMN grantor_device TEXT", []);
        let _ = conn.execute("ALTER TABLE media_permits ADD COLUMN signature TEXT", []);
        Ok(())
    }

    /// Generates a 256-bit single-use enrollment code valid for 15 minutes for `profile`.
    pub fn create_enroll_code(&self, profile: &ProfileName) -> Result<String, ServerError> {
        let secret = random_bytes::<32>()?;
        let code = URL_SAFE_NO_PAD.encode(secret);
        let code_hash = sha256_digest_hex(code.as_bytes());
        let now = now_unix();
        let expires_at = now + ENROLL_CODE_TTL_SECS;

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO enroll_codes(code_hash, profile, expires_at) VALUES(?1, ?2, ?3)",
            params![code_hash.as_str(), profile.as_str(), expires_at],
        )?;
        tx.commit()?;
        Ok(code)
    }

    /// Redeems a first-time enrollment code via `POST /v1/enroll/claim` with 5-minute
    /// idempotent retry support keyed by `(code_hash, claim_id, device_id)`.
    ///
    /// Cheaply checks `req.code` format & DB existence BEFORE running expensive Ed25519 /
    /// ML-KEM prekey validation (prevents unauthenticated CPU DoS).
    pub fn claim_enroll_code(
        &self,
        req: &EnrollClaimRequest,
        server_cert_pem: &str,
    ) -> Result<EnrollClaimResponse, ServerError> {
        if req.code.len() != 43
            || !req
                .code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ServerError::Forbidden("invalid enrollment code".into()));
        }
        if req.prekey_bundle.device_id != req.device_id {
            return Err(ServerError::BadRequest(
                "prekey_bundle.device_id must match request device_id".into(),
            ));
        }
        if req.prekey_bundle.one_time_prekeys.len() > MAX_OPKS_PER_UPLOAD {
            return Err(ServerError::BadRequest(format!(
                "at most {MAX_OPKS_PER_UPLOAD} one-time prekeys per upload"
            )));
        }

        let code_hash = sha256_digest_hex(req.code.as_bytes());
        let now = now_unix();

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, i64, Option<String>, Option<String>, Option<i64>)> = tx
            .query_row(
                "SELECT profile, expires_at, claimed_by_claim_id, claimed_by_device, claimed_at
                 FROM enroll_codes WHERE code_hash = ?1",
                params![code_hash.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        let Some((profile_str, expires_at, claimed_claim, claimed_device, claimed_at)) = row else {
            return Err(ServerError::Forbidden("invalid enrollment code".into()));
        };
        let profile = ProfileName::parse(profile_str)?;
        if req.prekey_bundle.profile != profile {
            return Err(ServerError::BadRequest(
                "prekey_bundle.profile does not match enrollment code profile".into(),
            ));
        }

        // Only verify signatures & PEM AFTER confirming a valid enrollment code row exists!
        let tls_cert_fp = cert_pem_fingerprint(&req.tls_cert_pem)?;
        let new_token = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
        let new_token_hash = sha256_digest_hex(new_token.as_bytes());

        match (claimed_claim, claimed_device, claimed_at) {
            (None, None, None) => {
                if expires_at <= now {
                    return Err(ServerError::Forbidden("enrollment code expired".into()));
                }
                verify_prekey_bundle(&req.prekey_bundle, None)?;

                let exists: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM devices WHERE id = ?1",
                        params![req.device_id.to_string()],
                        |r| r.get(0),
                    )
                    .optional()?;
                if exists.is_some() {
                    return Err(ServerError::Conflict("device_id already enrolled".into()));
                }

                tx.execute(
                    "INSERT INTO devices(id, profile, token_hash, tls_cert_fp, active, created_at)
                     VALUES(?1, ?2, ?3, ?4, 1, ?5)",
                    params![
                        req.device_id.to_string(),
                        profile.as_str(),
                        new_token_hash.as_str(),
                        tls_cert_fp.as_str(),
                        now
                    ],
                )?;
                store_bundle_in_tx(&tx, &req.prekey_bundle, now)?;
                tx.execute(
                    "UPDATE enroll_codes
                     SET claimed_by_claim_id = ?1, claimed_by_device = ?2, claimed_at = ?3
                     WHERE code_hash = ?4",
                    params![
                        req.claim_id.to_string(),
                        req.device_id.to_string(),
                        now,
                        code_hash.as_str()
                    ],
                )?;
            }
            (Some(prev_claim), Some(prev_device), Some(prev_at)) => {
                // Drop-after-redemption recovery: same (code, claim_id, device_id, tls_cert_fp)
                // within 5 min rotates ONLY token_hash; never substitutes tls_cert_fp or keys.
                if prev_claim != req.claim_id.to_string()
                    || prev_device != req.device_id.to_string()
                    || now > prev_at + ENROLL_RETRY_WINDOW_SECS
                {
                    return Err(ServerError::Forbidden(
                        "enrollment code already redeemed".into(),
                    ));
                }
                let existing_fp: Option<String> = tx
                    .query_row(
                        "SELECT tls_cert_fp FROM devices WHERE id = ?1 AND active = 1",
                        params![req.device_id.to_string()],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(existing_fp) = existing_fp else {
                    return Err(ServerError::Forbidden("enrolled device is inactive".into()));
                };
                if !bool::from(
                    existing_fp
                        .as_bytes()
                        .ct_eq(tls_cert_fp.as_str().as_bytes()),
                ) {
                    return Err(ServerError::Forbidden(
                        "enrollment retry certificate does not match original claim".into(),
                    ));
                }
                tx.execute(
                    "UPDATE devices SET token_hash = ?1 WHERE id = ?2 AND active = 1",
                    params![new_token_hash.as_str(), req.device_id.to_string()],
                )?;
            }
            _ => {
                return Err(ServerError::Forbidden("invalid enrollment state".into()));
            }
        }

        tx.commit()?;
        Ok(EnrollClaimResponse {
            profile,
            device_id: req.device_id,
            token: new_token,
            server_cert_pem: server_cert_pem.to_owned(),
        })
    }

    /// Direct host-side enrollment from a `PrekeyBundle` (for CLI `enroll` and scripted setups).
    pub fn enroll_device_direct(&self, bundle: &PrekeyBundle) -> Result<String, ServerError> {
        if bundle.one_time_prekeys.len() > MAX_OPKS_PER_UPLOAD {
            return Err(ServerError::BadRequest(format!(
                "at most {MAX_OPKS_PER_UPLOAD} one-time prekeys per upload"
            )));
        }
        verify_prekey_bundle(bundle, None)?;
        let tls_pem = bundle.tls_cert_pem.as_deref().ok_or_else(|| {
            ServerError::BadRequest("prekey bundle must include tls_cert_pem for enrollment".into())
        })?;
        let tls_cert_fp = cert_pem_fingerprint(tls_pem)?;
        let token = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
        let token_hash = sha256_digest_hex(token.as_bytes());
        let now = now_unix();

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO devices(id, profile, token_hash, tls_cert_fp, active, created_at)
             VALUES(?1, ?2, ?3, ?4, 1, ?5)",
            params![
                bundle.device_id.to_string(),
                bundle.profile.as_str(),
                token_hash.as_str(),
                tls_cert_fp.as_str(),
                now
            ],
        )?;
        store_bundle_in_tx(&tx, bundle, now)?;
        tx.commit()?;
        Ok(token)
    }

    /// Authenticates a device using BOTH its Bearer token hash and verified client TLS cert
    /// fingerprint, returning a uniform 403 error string to avoid a token validity oracle.
    pub fn authenticate_device(
        &self,
        bearer_token: &str,
        presented_cert_fp: &Sha256Hex,
    ) -> Result<AuthenticatedDevice, ServerError> {
        let token_hash = sha256_digest_hex(bearer_token.as_bytes());
        let conn = self.connect()?;
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT id, profile, tls_cert_fp FROM devices WHERE token_hash = ?1 AND active = 1",
                params![token_hash.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((id_str, profile_str, expected_fp)) = row else {
            return Err(ServerError::Forbidden(
                "invalid or revoked device credentials".into(),
            ));
        };

        let primary_matches = bool::from(
            expected_fp
                .as_bytes()
                .ct_eq(presented_cert_fp.as_str().as_bytes()),
        );
        let grace_matches = if primary_matches {
            false
        } else {
            let now = now_unix();
            let grace_fp: Option<String> = conn
                .query_row(
                    "SELECT prev_tls_cert_fp FROM device_cert_grace
                     WHERE device_id = ?1 AND grace_until > ?2",
                    params![id_str, now],
                    |r| r.get(0),
                )
                .optional()?;
            grace_fp
                .map(|fp| {
                    bool::from(
                        fp.as_bytes()
                            .ct_eq(presented_cert_fp.as_str().as_bytes()),
                    )
                })
                .unwrap_or(false)
        };
        if !primary_matches && !grace_matches {
            return Err(ServerError::Forbidden(
                "invalid or revoked device credentials".into(),
            ));
        }

        let device_id = id_str
            .parse::<DeviceId>()
            .map_err(|_| ServerError::Storage("corrupt device UUID in db".into()))?;
        let profile = ProfileName::parse(profile_str)?;
        Ok(AuthenticatedDevice { device_id, profile })
    }

    /// Authenticates an active device in `--proxy-mode` (behind nginx HTTPS termination):
    /// requires BOTH a valid Bearer token AND a fresh Ed25519 signature under that device's
    /// registered `ik_sign_pub` over the canonical HTTP/WS request proof bytes.
    pub fn authenticate_device_proxy(
        &self,
        token: &str,
        claimed_device_id: DeviceId,
        signed_bytes: &[u8],
        signature_b64: &str,
    ) -> Result<AuthenticatedDevice, ServerError> {
        let token_hash = sha256_digest_hex(token.as_bytes());
        let conn = self.connect()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT id, profile FROM devices WHERE token_hash = ?1 AND active = 1",
                params![token_hash.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let Some((id_str, profile_str)) = row else {
            return Err(ServerError::Forbidden(
                "invalid or revoked device credentials".into(),
            ));
        };
        let device_id = id_str
            .parse::<DeviceId>()
            .map_err(|_| ServerError::Storage("corrupt device UUID in db".into()))?;
        if device_id != claimed_device_id {
            return Err(ServerError::Forbidden(
                "invalid or revoked device credentials".into(),
            ));
        }

        let ik_sign_b64 = registered_ik_sign_pub(&conn, device_id)?.ok_or_else(|| {
            ServerError::Forbidden("invalid or revoked device credentials".into())
        })?;
        let vk = decode_verifying_key(&ik_sign_b64)
            .map_err(|_| ServerError::Forbidden("invalid or revoked device credentials".into()))?;
        verify_ed25519(&vk, signed_bytes, signature_b64)
            .map_err(|_| ServerError::Forbidden("invalid or revoked device credentials".into()))?;

        let profile = ProfileName::parse(profile_str)?;
        Ok(AuthenticatedDevice { device_id, profile })
    }

    /// Lightweight read-only liveness check used by active WebSocket ping ticks to disconnect
    /// devices that were revoked out-of-process (`oc-server revoke`).
    pub fn is_device_active(&self, device_id: DeviceId) -> Result<bool, ServerError> {
        let conn = self.connect()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM devices WHERE id = ?1 AND active = 1",
                params![device_id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Revokes one of the caller's own other devices (called after the caller publishes a
    /// signed `DeviceRoster` removing it), marking pending deliveries `revoked=1` and purging
    /// completed message payloads.
    pub fn revoke_own_device(
        &self,
        auth: &AuthenticatedDevice,
        target_device: DeviceId,
    ) -> Result<(), ServerError> {
        if target_device == auth.device_id {
            return Err(ServerError::BadRequest(
                "cannot revoke the currently active device via this endpoint".into(),
            ));
        }
        let now = now_unix();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owner_profile: Option<String> = tx
            .query_row(
                "SELECT profile FROM devices WHERE id = ?1 AND active = 1",
                params![target_device.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(owner_profile) = owner_profile else {
            return Err(ServerError::NotFound(
                "unknown or already-revoked device".into(),
            ));
        };
        if owner_profile != auth.profile.as_str() {
            return Err(ServerError::Forbidden(
                "cannot revoke a device belonging to another profile".into(),
            ));
        }
        revoke_device_in_tx(&tx, target_device, now)?;
        tx.commit()?;
        Ok(())
    }

    /// Zero-downtime client mTLS certificate rotation (`POST /v1/devices/rotate-cert`):
    /// verifies an Ed25519 signature by the device's registered `IK_sign` over the new certificate
    /// fingerprint, updates `devices.tls_cert_fp`, and keeps the previous fingerprint accepted in
    /// `device_cert_grace` for 10 minutes so in-flight TLS sessions complete seamlessly.
    pub fn rotate_device_cert(
        &self,
        auth: &AuthenticatedDevice,
        req: &RotateCertRequest,
    ) -> Result<RotateCertResponse, ServerError> {
        let new_fp = cert_pem_fingerprint(&req.new_tls_cert_pem)?;
        let now = now_unix();
        let grace_until = now + 600;

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let Some(ik_sign_pub) = registered_ik_sign_pub(&tx, auth.device_id)? else {
            return Err(ServerError::Forbidden(
                "device has no registered identity key".into(),
            ));
        };
        let vk = decode_verifying_key(&ik_sign_pub)
            .map_err(|_| ServerError::Storage("corrupt device ik_sign_pub".into()))?;
        let signed_bytes = canonical_rotate_cert_bytes(auth.device_id, &new_fp);
        verify_ed25519(&vk, &signed_bytes, &req.signature).map_err(|_| {
            ServerError::Forbidden("invalid Ed25519 signature on certificate rotation".into())
        })?;

        let old_fp: String = tx.query_row(
            "SELECT tls_cert_fp FROM devices WHERE id = ?1 AND active = 1",
            params![auth.device_id.to_string()],
            |r| r.get(0),
        )?;

        if old_fp != new_fp.as_str() {
            tx.execute(
                "INSERT INTO device_cert_grace(device_id, prev_tls_cert_fp, grace_until)
                 VALUES(?1, ?2, ?3)
                 ON CONFLICT(device_id) DO UPDATE SET
                   prev_tls_cert_fp = excluded.prev_tls_cert_fp,
                   grace_until = excluded.grace_until",
                params![auth.device_id.to_string(), old_fp, grace_until],
            )?;
            tx.execute(
                "UPDATE devices SET tls_cert_fp = ?1 WHERE id = ?2",
                params![new_fp.as_str(), auth.device_id.to_string()],
            )?;
        }

        tx.commit()?;
        Ok(RotateCertResponse {
            device_id: auth.device_id,
            new_tls_cert_fp: new_fp,
            grace_until,
        })
    }

    /// Revokes a device (mailbox host owner action), marks its pending deliveries as `revoked=1`,
    /// and purges any completed message payloads.
    pub fn revoke_device(&self, device_id: DeviceId) -> Result<(), ServerError> {
        let now = now_unix();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        revoke_device_in_tx(&tx, device_id, now)?;
        tx.commit()?;
        Ok(())
    }

    /// Updates a device's signed `PrekeyBundle` and appends any newly uploaded OPKs (capped at
    /// `MAX_OPKS_PER_UPLOAD` per request and `MAX_UNCONSUMED_OPKS_PER_DEVICE` total), returning
    /// the remaining unconsumed OPK count so `ocd` knows when to replenish.
    pub fn put_prekey_bundle(
        &self,
        auth: &AuthenticatedDevice,
        bundle: &PrekeyBundle,
    ) -> Result<i64, ServerError> {
        if bundle.device_id != auth.device_id || bundle.profile != auth.profile {
            return Err(ServerError::Forbidden(
                "cannot upload prekey bundle for another device or profile".into(),
            ));
        }
        if bundle.one_time_prekeys.len() > MAX_OPKS_PER_UPLOAD {
            return Err(ServerError::BadRequest(format!(
                "at most {MAX_OPKS_PER_UPLOAD} one-time prekeys per upload"
            )));
        }
        verify_prekey_bundle(bundle, None)?;
        let now = now_unix();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Enforce identity continuity: device cannot silently swap its long-term ik_sign_pub.
        if let Some(prev_ik) = registered_ik_sign_pub(&tx, auth.device_id)?
            && prev_ik != bundle.ik_sign_pub
        {
            return Err(ServerError::Forbidden(
                "cannot change device long-term identity key on bundle update".into(),
            ));
        }
        store_bundle_in_tx(&tx, bundle, now)?;
        let remaining: i64 = tx.query_row(
            "SELECT COUNT(*) FROM one_time_prekeys WHERE device_id = ?1 AND consumed = 0",
            params![auth.device_id.to_string()],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(remaining)
    }

    /// Publishes a cryptographically signed `DeviceRoster` (`roster_seq` strictly increasing,
    /// `signed_by == auth.device_id`, valid Ed25519 signature under registered `ik_sign_pub`,
    /// and signer present in previous `active_devices` when updating an existing roster).
    pub fn put_device_roster(
        &self,
        auth: &AuthenticatedDevice,
        roster: &DeviceRoster,
    ) -> Result<Vec<DeviceId>, ServerError> {
        roster.validate_structure()?;
        if roster.profile != auth.profile {
            return Err(ServerError::Forbidden(
                "cannot publish device roster for another profile".into(),
            ));
        }
        if roster.signed_by != auth.device_id {
            return Err(ServerError::Forbidden(
                "device roster must be signed by the submitting device".into(),
            ));
        }
        if roster.roster_seq > i64::MAX as u64 {
            return Err(ServerError::BadRequest("roster_seq out of range".into()));
        }
        for entry in &roster.active_devices {
            validate_roster_entry_keys(entry)?;
        }

        let now = now_unix();
        let roster_json = serde_json::to_string(roster)
            .map_err(|e| ServerError::BadRequest(e.to_string()))?;

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Verify signature against this device's registered Ed25519 identity key.
        let signer_ik_b64 = registered_ik_sign_pub(&tx, auth.device_id)?.ok_or_else(|| {
            ServerError::Forbidden("submitting device has no registered prekey bundle".into())
        })?;
        let verifying_key = decode_verifying_key(&signer_ik_b64)?;
        verify_ed25519(
            &verifying_key,
            &roster.canonical_signable_bytes(),
            &roster.signature,
        )?;

        let prev_row: Option<(i64, String)> = tx
            .query_row(
                "SELECT roster_seq, roster_json FROM device_rosters WHERE profile = ?1",
                params![auth.profile.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        if let Some((prev_seq, prev_json)) = prev_row {
            if (roster.roster_seq as i64) <= prev_seq {
                return Err(ServerError::Conflict(format!(
                    "roster_seq {} must be greater than current {}",
                    roster.roster_seq, prev_seq
                )));
            }
            let prev: DeviceRoster = serde_json::from_str(&prev_json)
                .map_err(|e| ServerError::Storage(e.to_string()))?;
            if !prev
                .active_devices
                .iter()
                .any(|d| d.device_id == auth.device_id)
            {
                return Err(ServerError::Forbidden(
                    "submitting device is not authorized in the current DeviceRoster".into(),
                ));
            }
        }

        tx.execute(
            "INSERT INTO device_rosters(profile, roster_seq, roster_json, updated_at)
             VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(profile) DO UPDATE SET
               roster_seq = excluded.roster_seq,
               roster_json = excluded.roster_json,
               updated_at = excluded.updated_at",
            params![
                auth.profile.as_str(),
                roster.roster_seq as i64,
                roster_json,
                now
            ],
        )?;

        let mut notify_profiles = BTreeSet::new();
        notify_profiles.insert(auth.profile.as_str().to_owned());
        for peer in active_relationships_in_conn(&tx, &auth.profile)?.keys() {
            notify_profiles.insert(peer.as_str().to_owned());
        }
        let notify_devices = active_devices_for_profiles(&tx, &notify_profiles)?;

        tx.commit()?;
        Ok(notify_devices)
    }

    /// Returns the latest signed `DeviceRoster` and active `PrekeyBundle`s for `target_profile`.
    /// When `pop_opk == true`, atomically marks at most 1 unconsumed OPK per device as
    /// `consumed = 1` (never `DELETE`d, so re-uploads can never resurrect a dispensed OPK!).
    /// When `pop_opk == false` (roster-only refresh), uses a read-only transaction and preserves OPKs.
    pub fn fetch_profile_devices(
        &self,
        auth: &AuthenticatedDevice,
        target_profile: &ProfileName,
        pop_opk: bool,
    ) -> Result<DeviceBundlesResponse, ServerError> {
        let mut conn = self.connect()?;
        let behavior = if pop_opk {
            TransactionBehavior::Immediate
        } else {
            TransactionBehavior::Deferred
        };
        let tx = conn.transaction_with_behavior(behavior)?;

        let allowed = &auth.profile == target_profile
            || active_relationships_in_conn(&tx, &auth.profile)?.contains_key(target_profile)
            || share_active_group(&tx, &auth.profile, target_profile)?;

        if !allowed {
            return Err(ServerError::Forbidden(
                "active relationship or shared group required to fetch device bundles".into(),
            ));
        }

        let roster: Option<DeviceRoster> = tx
            .query_row(
                "SELECT roster_json FROM device_rosters WHERE profile = ?1",
                params![target_profile.as_str()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(|e| ServerError::Storage(e.to_string()))?;

        let raw_bundles: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT pb.device_id, pb.bundle_json
                 FROM prekey_bundles pb
                 JOIN devices d ON d.id = pb.device_id
                 WHERE pb.profile = ?1 AND d.active = 1
                 ORDER BY pb.device_id",
            )?;
            let rows = stmt.query_map(params![target_profile.as_str()], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut bundles = Vec::with_capacity(raw_bundles.len());
        for (dev_id, bundle_json) in raw_bundles {
            let mut bundle: PrekeyBundle = serde_json::from_str(&bundle_json)
                .map_err(|e| ServerError::Storage(e.to_string()))?;
            bundle.one_time_prekeys.clear();

            if pop_opk {
                let opk_row: Option<(i64, String)> = tx
                    .query_row(
                        "SELECT opk_id, opk_json FROM one_time_prekeys
                         WHERE device_id = ?1 AND consumed = 0
                         ORDER BY opk_id ASC LIMIT 1",
                        params![dev_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;

                if let Some((opk_id, opk_json)) = opk_row {
                    tx.execute(
                        "UPDATE one_time_prekeys SET consumed = 1, opk_json = ''
                         WHERE device_id = ?1 AND opk_id = ?2",
                        params![dev_id, opk_id],
                    )?;
                    let opk: OneTimePrekey = serde_json::from_str(&opk_json)
                        .map_err(|e| ServerError::Storage(e.to_string()))?;
                    bundle.one_time_prekeys.push(opk);
                }
            }
            bundles.push(bundle);
        }

        tx.commit()?;
        Ok(DeviceBundlesResponse {
            profile: target_profile.clone(),
            roster,
            bundles,
        })
    }

    /// Snapshot-consistent read-only contact list query (`BEGIN DEFERRED`).
    pub fn list_contacts(&self, profile: &ProfileName) -> Result<ContactsResponse, ServerError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let active = active_relationships_in_conn(&tx, profile)?;
        let all_outgoing: Vec<ProfileName> = {
            let mut stmt =
                tx.prepare("SELECT peer FROM approvals WHERE owner = ?1 ORDER BY peer")?;
            let rows = stmt
                .query_map(params![profile.as_str()], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter()
                .map(ProfileName::parse)
                .collect::<Result<Vec<_>, _>>()?
        };
        tx.commit()?;

        let pending_outgoing = all_outgoing
            .into_iter()
            .filter(|p| !active.contains_key(p))
            .collect();

        Ok(ContactsResponse {
            active,
            pending_outgoing,
        })
    }

    pub fn approve_contact(
        &self,
        profile: &ProfileName,
        peer: &ProfileName,
    ) -> Result<(ContactsResponse, Option<EpochId>, ContactNotifyTargets), ServerError> {
        if profile == peer {
            return Err(ServerError::BadRequest("cannot approve self".into()));
        }
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mutual_epoch = approve_one_direction(&tx, profile, peer)?;
        let targets = ContactNotifyTargets {
            own_devices: active_devices_for_profile(&tx, profile)?,
            peer_devices: active_devices_for_profile(&tx, peer)?,
        };
        tx.commit()?;

        let contacts = self.list_contacts(profile)?;
        Ok((contacts, mutual_epoch, targets))
    }

    pub fn remove_contact(
        &self,
        profile: &ProfileName,
        peer: &ProfileName,
    ) -> Result<(ContactsResponse, ContactNotifyTargets), ServerError> {
        if profile == peer {
            return Err(ServerError::BadRequest("cannot remove self".into()));
        }
        let now = now_unix();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let conv_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT conversation_id FROM approvals
                 WHERE (owner = ?1 AND peer = ?2) OR (owner = ?2 AND peer = ?1)",
            )?;
            let rows = stmt.query_map(params![profile.as_str(), peer.as_str()], |r| r.get(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for cid in &conv_ids {
            tx.execute(
                "UPDATE conversations SET active = 0 WHERE id = ?1 AND kind = 'dm'",
                params![cid],
            )?;
            purge_conversation_messages(&tx, cid, None, now)?;
        }

        tx.execute(
            "DELETE FROM invitations WHERE (sender = ?1 AND recipient = ?2) OR (sender = ?2 AND recipient = ?1)",
            params![profile.as_str(), peer.as_str()],
        )?;
        // Cancel any pending unsent invite mail jobs between this pair and scrub bodies.
        tx.execute(
            "UPDATE mail_jobs SET status = 'cancelled', body = ''
             WHERE status = 'pending'
               AND ((sender_profile = ?1 AND recipient_profile = ?2)
                 OR (sender_profile = ?2 AND recipient_profile = ?1))",
            params![profile.as_str(), peer.as_str()],
        )?;
        tx.execute(
            "DELETE FROM approvals WHERE (owner = ?1 AND peer = ?2) OR (owner = ?2 AND peer = ?1)",
            params![profile.as_str(), peer.as_str()],
        )?;
        // Also revoke any directional media permits & delete their encrypted blobs between this pair.
        tx.execute(
            "DELETE FROM media_blobs
             WHERE permit_id IN (
                 SELECT permit_id FROM media_permits
                 WHERE (grantor = ?1 AND sender = ?2) OR (grantor = ?2 AND sender = ?1)
             )",
            params![profile.as_str(), peer.as_str()],
        )?;
        tx.execute(
            "DELETE FROM media_permits
             WHERE (grantor = ?1 AND sender = ?2) OR (grantor = ?2 AND sender = ?1)",
            params![profile.as_str(), peer.as_str()],
        )?;

        let targets = ContactNotifyTargets {
            own_devices: active_devices_for_profile(&tx, profile)?,
            peer_devices: active_devices_for_profile(&tx, peer)?,
        };
        tx.commit()?;

        let contacts = self.list_contacts(profile)?;
        Ok((contacts, targets))
    }

    pub fn bind_invite_email(
        &self,
        profile: &ProfileName,
        email: &EmailAddress,
    ) -> Result<(), ServerError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM devices WHERE profile = ?1 AND active = 1 LIMIT 1",
                params![profile.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if active.is_none() {
            return Err(ServerError::BadRequest(
                "enroll an active device for this profile before binding an invite email".into(),
            ));
        }
        tx.execute(
            "DELETE FROM invitations WHERE recipient = ?1",
            params![profile.as_str()],
        )?;
        tx.execute(
            "INSERT INTO invite_addresses(profile, email) VALUES(?1, ?2)
             ON CONFLICT(profile) DO UPDATE SET email = excluded.email",
            params![profile.as_str(), email.as_str()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Commits a 24h single-use invitation + durable `mail_jobs` entry in one fast SQLite write
    /// transaction (no external I/O inside DB locks). Returns `true` if a mail job was queued.
    pub fn issue_invite(
        &self,
        sender: &ProfileName,
        email: &EmailAddress,
    ) -> Result<bool, ServerError> {
        let now = now_unix();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let target: Option<String> = tx
            .query_row(
                "SELECT profile FROM invite_addresses WHERE email = ?1",
                params![email.as_str()],
                |r| r.get(0),
            )
            .optional()?;

        let Some(peer_str) = target else {
            return Ok(false);
        };
        if peer_str == sender.as_str() {
            return Ok(false);
        }

        let recent: Option<i64> = tx
            .query_row(
                "SELECT created_at FROM invitations WHERE sender = ?1 AND recipient = ?2",
                params![sender.as_str(), peer_str],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(ts) = recent
            && ts > now - INVITE_COOLDOWN_SECS
        {
            return Ok(false);
        }

        let token = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
        let token_hash = sha256_digest_hex(token.as_bytes());
        let expires_at = now + INVITE_TTL_SECS;

        tx.execute(
            "INSERT INTO invitations(token_hash, sender, recipient, created_at, expires_at)
             VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(sender, recipient) DO UPDATE SET
               token_hash = excluded.token_hash,
               created_at = excluded.created_at,
               expires_at = excluded.expires_at",
            params![
                token_hash.as_str(),
                sender.as_str(),
                peer_str,
                now,
                expires_at
            ],
        )?;

        let subject = "OC contact invitation";
        let body = format!(
            "{sender} invites you to exchange end-to-end encrypted messages on your paired OC mailbox.\n\
             To accept within 24 hours, enter the following in your OC client:\n\n\
             /accept {token}\n\n\
             Ignore this email to decline."
        );
        tx.execute(
            "INSERT INTO mail_jobs(recipient_email, sender_profile, recipient_profile, subject, body, status, next_attempt_at, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, 'pending', 0, ?6)",
            params![email.as_str(), sender.as_str(), peer_str, subject, body, now],
        )?;

        tx.commit()?;
        Ok(true)
    }

    /// Generates a 24-hour single-use, recipient-agnostic contact invite code (`POST /v1/invites/code`)
    /// so users can copy-paste `/accept <token>` over any email client or channel with zero server
    /// SMTP and zero email enumeration.
    pub fn issue_invite_code(
        &self,
        sender: &ProfileName,
    ) -> Result<IssueInviteCodeResponse, ServerError> {
        let now = now_unix();
        let expires_at = now + INVITE_TTL_SECS;
        let token = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
        let token_hash = sha256_digest_hex(token.as_bytes());

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM invite_codes WHERE sender = ?1 AND expires_at <= ?2",
            params![sender.as_str(), now],
        )?;
        let active_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM invite_codes WHERE sender = ?1 AND expires_at > ?2",
            params![sender.as_str(), now],
            |r| r.get(0),
        )?;
        if active_count >= 20 {
            return Err(ServerError::RateLimited(
                "too many active unredeemed invite codes (max 20)".into(),
            ));
        }
        tx.execute(
            "INSERT INTO invite_codes(token_hash, sender, created_at, expires_at)
             VALUES(?1, ?2, ?3, ?4)",
            params![token_hash.as_str(), sender.as_str(), now, expires_at],
        )?;
        tx.commit()?;

        Ok(IssueInviteCodeResponse { token, expires_at })
    }

    pub fn redeem_invite(
        &self,
        recipient: &ProfileName,
        token: &str,
    ) -> Result<(AcceptInviteResponse, ContactNotifyTargets), ServerError> {
        if token.len() != 43
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ServerError::BadRequest("invalid invitation token".into()));
        }
        let token_hash = sha256_digest_hex(token.as_bytes());
        let now = now_unix();

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. Check targeted email invitations first, then fall back to recipient-agnostic copy-paste codes.
        let mut sender_str: Option<String> = tx
            .query_row(
                "DELETE FROM invitations
                 WHERE token_hash = ?1 AND recipient = ?2 AND expires_at > ?3
                 RETURNING sender",
                params![token_hash.as_str(), recipient.as_str(), now],
                |r| r.get(0),
            )
            .optional()?;

        if sender_str.is_none() {
            sender_str = tx
                .query_row(
                    "DELETE FROM invite_codes
                     WHERE token_hash = ?1 AND sender != ?2 AND expires_at > ?3
                     RETURNING sender",
                    params![token_hash.as_str(), recipient.as_str(), now],
                    |r| r.get(0),
                )
                .optional()?;
        }

        let Some(sender_str) = sender_str else {
            return Err(ServerError::Forbidden(
                "invalid or expired invitation for this profile".into(),
            ));
        };
        let peer = ProfileName::parse(sender_str)?;

        let _ = approve_one_direction(&tx, &peer, recipient)?;
        let epoch = approve_one_direction(&tx, recipient, &peer)?
            .ok_or_else(|| ServerError::Storage("failed to activate mutual epoch".into()))?;

        let active = active_relationships_in_conn(&tx, recipient)?;
        let targets = ContactNotifyTargets {
            own_devices: active_devices_for_profile(&tx, recipient)?,
            peer_devices: active_devices_for_profile(&tx, &peer)?,
        };

        tx.commit()?;
        Ok((
            AcceptInviteResponse {
                peer,
                epoch,
                active,
            },
            targets,
        ))
    }

    pub fn list_pending_mail_jobs(&self, now: i64, limit: i64) -> Result<Vec<MailJob>, ServerError> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT id, recipient_email, sender_profile, subject, body
             FROM mail_jobs
             WHERE status = 'pending' AND attempts < 5 AND next_attempt_at <= ?1
             ORDER BY id ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now, limit], |r| {
            Ok(MailJob {
                id: r.get(0)?,
                recipient_email: r.get(1)?,
                sender_profile: r.get(2)?,
                subject: r.get(3)?,
                body: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Marks a mail job sent AND immediately scrubs plaintext `/accept <token>` from `body`.
    pub fn mark_mail_job_sent(&self, job_id: i64) -> Result<(), ServerError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE mail_jobs SET status = 'sent', body = '', attempts = attempts + 1, last_error = NULL
             WHERE id = ?1",
            params![job_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Records a failed mail attempt with exponential backoff; marks terminal `failed` and
    /// scrubs `body` once `attempts >= 5`.
    pub fn mark_mail_job_failed(&self, job_id: i64, err: &str) -> Result<(), ServerError> {
        let now = now_unix();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let attempts: i64 = tx
            .query_row(
                "SELECT attempts FROM mail_jobs WHERE id = ?1",
                params![job_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(5);
        let next_attempts = attempts + 1;
        if next_attempts >= 5 {
            tx.execute(
                "UPDATE mail_jobs SET status = 'failed', body = '', attempts = ?2, last_error = ?3
                 WHERE id = ?1",
                params![job_id, next_attempts, err],
            )?;
        } else {
            let backoff = 60i64.saturating_mul(1i64 << next_attempts.min(6));
            tx.execute(
                "UPDATE mail_jobs SET attempts = ?2, next_attempt_at = ?3, last_error = ?4
                 WHERE id = ?1",
                params![job_id, next_attempts, now + backoff, err],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Snapshot-consistent read-only conversation list (`BEGIN DEFERRED`).
    pub fn list_conversations(
        &self,
        profile: &ProfileName,
    ) -> Result<Vec<ConversationSummaryWire>, ServerError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let mut out = Vec::new();

        {
            let mut dm_stmt = tx.prepare(
                "SELECT a.conversation_id, a.epoch, a.peer
                 FROM approvals a
                 JOIN approvals b
                   ON b.owner = a.peer AND b.peer = a.owner AND b.epoch = a.epoch
                 WHERE a.owner = ?1
                 ORDER BY a.peer",
            )?;
            let dms = dm_stmt.query_map(params![profile.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in dms {
                let (cid, epoch, peer) = row?;
                out.push(ConversationSummaryWire {
                    conversation_id: cid
                        .parse()
                        .map_err(|_| ServerError::Storage("corrupt conversation_id".into()))?,
                    kind: ConversationKind::Dm,
                    epoch: epoch
                        .parse()
                        .map_err(|_| ServerError::Storage("corrupt epoch".into()))?,
                    peer: Some(ProfileName::parse(peer)?),
                    group_roster: None,
                });
            }
        }

        {
            let mut grp_stmt = tx.prepare(
                "SELECT c.id, c.epoch, c.group_roster_json
                 FROM conversations c
                 JOIN conversation_members m ON m.conversation_id = c.id
                 WHERE c.kind = 'group' AND c.active = 1 AND m.profile = ?1
                 ORDER BY c.id",
            )?;
            let grps = grp_stmt.query_map(params![profile.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?;
            for row in grps {
                let (cid, epoch, roster_json) = row?;
                let group_roster = roster_json
                    .map(|s| serde_json::from_str::<GroupRoster>(&s))
                    .transpose()
                    .map_err(|e| ServerError::Storage(e.to_string()))?;
                out.push(ConversationSummaryWire {
                    conversation_id: cid
                        .parse()
                        .map_err(|_| ServerError::Storage("corrupt group id".into()))?,
                    kind: ConversationKind::Group,
                    epoch: epoch
                        .parse()
                        .map_err(|_| ServerError::Storage("corrupt group epoch".into()))?,
                    peer: None,
                    group_roster,
                });
            }
        }

        tx.commit()?;
        Ok(out)
    }

    /// Creates a brand-new group conversation (`POST /v1/conversations`).
    /// Rejects colliding IDs (preventing DM hijacking!), verifies Ed25519 signature against
    /// `auth.device_id`, and requires every non-self member to have an active mutual contact
    /// with `auth.profile` (preventing unauthorized OPK draining).
    pub fn create_group_conversation(
        &self,
        auth: &AuthenticatedDevice,
        roster: &GroupRoster,
    ) -> Result<(ConversationSummaryWire, Vec<DeviceId>), ServerError> {
        self.apply_group_roster(auth, roster, true)
    }

    /// Updates an existing group conversation (`PUT /v1/conversations/{id}/roster`).
    /// Strictly requires an existing `kind = 'group'` row, monotonic `group_epoch`, valid
    /// admin Ed25519 signature, mutual contacts for newly added members, and immediately purges
    /// cancelled payloads from the previous epoch.
    pub fn update_group_roster(
        &self,
        auth: &AuthenticatedDevice,
        roster: &GroupRoster,
    ) -> Result<(ConversationSummaryWire, Vec<DeviceId>), ServerError> {
        self.apply_group_roster(auth, roster, false)
    }

    fn apply_group_roster(
        &self,
        auth: &AuthenticatedDevice,
        roster: &GroupRoster,
        is_create: bool,
    ) -> Result<(ConversationSummaryWire, Vec<DeviceId>), ServerError> {
        roster.validate_structure()?;
        if roster.signed_by_profile != auth.profile || roster.signed_by_device != auth.device_id {
            return Err(ServerError::Forbidden(
                "group roster must be signed by the submitting device".into(),
            ));
        }

        let roster_json = serde_json::to_string(roster)
            .map_err(|e| ServerError::BadRequest(e.to_string()))?;
        let new_epoch = EpochId::new_v4();
        let now = now_unix();

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Verify Ed25519 signature against the submitting device's registered identity key.
        let signer_ik_b64 = registered_ik_sign_pub(&tx, auth.device_id)?.ok_or_else(|| {
            ServerError::Forbidden("submitting device has no registered prekey bundle".into())
        })?;
        let verifying_key = decode_verifying_key(&signer_ik_b64)?;
        verify_ed25519(
            &verifying_key,
            &roster.canonical_signable_bytes(),
            &roster.signature,
        )?;

        let existing: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT kind, group_roster_json FROM conversations WHERE id = ?1",
                params![roster.group_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let mut prev_members = BTreeSet::new();
        let mut notify_profiles = BTreeSet::new();

        if is_create {
            if existing.is_some() {
                return Err(ServerError::Conflict(
                    "conversation ID already exists".into(),
                ));
            }
            if !roster.admins.contains(&auth.profile) {
                return Err(ServerError::Forbidden(
                    "group creator must be listed as an admin".into(),
                ));
            }
        } else {
            let Some((kind, prev_json)) = existing else {
                return Err(ServerError::NotFound("unknown group conversation".into()));
            };
            if kind != "group" {
                return Err(ServerError::Forbidden(
                    "cannot modify a DM conversation via group roster endpoint".into(),
                ));
            }
            let prev_str = prev_json
                .ok_or_else(|| ServerError::Storage("group missing stored roster".into()))?;
            let prev: GroupRoster = serde_json::from_str(&prev_str)
                .map_err(|e| ServerError::Storage(e.to_string()))?;
            if roster.group_epoch <= prev.group_epoch {
                return Err(ServerError::Conflict(
                    "group_epoch must strictly increase".into(),
                ));
            }
            if !prev.admins.contains(&auth.profile) {
                return Err(ServerError::Forbidden(
                    "only a current group admin can update group roster".into(),
                ));
            }
            for m in &prev.members {
                prev_members.insert(m.clone());
                notify_profiles.insert(m.as_str().to_owned());
            }
        }

        // Require active mutual contact with caller for every newly added non-self member.
        let caller_contacts = active_relationships_in_conn(&tx, &auth.profile)?;
        for member in &roster.members {
            if member != &auth.profile
                && !prev_members.contains(member)
                && !caller_contacts.contains_key(member)
            {
                return Err(ServerError::Forbidden(format!(
                    "member '{member}' must be an approved contact before adding to a group"
                )));
            }
            notify_profiles.insert(member.as_str().to_owned());
        }

        if is_create {
            tx.execute(
                "INSERT INTO conversations(id, kind, epoch, group_roster_json, active)
                 VALUES(?1, 'group', ?2, ?3, 1)",
                params![roster.group_id.to_string(), new_epoch.to_string(), roster_json],
            )?;
        } else {
            tx.execute(
                "UPDATE conversations SET epoch = ?2, group_roster_json = ?3, active = 1
                 WHERE id = ?1 AND kind = 'group'",
                params![roster.group_id.to_string(), new_epoch.to_string(), roster_json],
            )?;
            // Immediately purge undelivered payloads bound to the superseded group epoch.
            purge_conversation_messages(
                &tx,
                &roster.group_id.to_string(),
                Some(&new_epoch.to_string()),
                now,
            )?;
        }

        tx.execute(
            "DELETE FROM conversation_members WHERE conversation_id = ?1",
            params![roster.group_id.to_string()],
        )?;
        for member in &roster.members {
            tx.execute(
                "INSERT INTO conversation_members(conversation_id, profile) VALUES(?1, ?2)",
                params![roster.group_id.to_string(), member.as_str()],
            )?;
        }

        let notify_devices = active_devices_for_profiles(&tx, &notify_profiles)?;
        tx.commit()?;

        Ok((
            ConversationSummaryWire {
                conversation_id: roster.group_id,
                kind: ConversationKind::Group,
                epoch: new_epoch,
                peer: None,
                group_roster: Some(roster.clone()),
            },
            notify_devices,
        ))
    }

    /// Grants (or replaces with a fresh `PermitId`) a directional media permit allowing `sender`
    /// to send `File` and/or `Voice` messages to `grantor` under their active mutual DM epoch.
    pub fn grant_media_permit(
        &self,
        grantor: &ProfileName,
        sender: &ProfileName,
        req: &GrantPermitRequest,
    ) -> Result<(MediaPermitWire, ContactNotifyTargets), ServerError> {
        self.grant_media_permit_inner(grantor, None, sender, req)
    }

    pub fn grant_media_permit_by_device(
        &self,
        auth: &AuthenticatedDevice,
        sender: &ProfileName,
        req: &GrantPermitRequest,
    ) -> Result<(MediaPermitWire, ContactNotifyTargets), ServerError> {
        self.grant_media_permit_inner(&auth.profile, Some(auth.device_id), sender, req)
    }

    fn grant_media_permit_inner(
        &self,
        grantor: &ProfileName,
        grantor_device: Option<DeviceId>,
        sender: &ProfileName,
        req: &GrantPermitRequest,
    ) -> Result<(MediaPermitWire, ContactNotifyTargets), ServerError> {
        if grantor == sender {
            return Err(ServerError::BadRequest(
                "cannot grant a media permit to yourself".into(),
            ));
        }
        if !req.allow_file && !req.allow_voice {
            return Err(ServerError::BadRequest(
                "permit must allow file and/or voice (use revoke to disable)".into(),
            ));
        }
        if let Some(cap) = req.max_bytes
            && (cap == 0 || cap as usize > MAX_MEDIA_BLOB_BYTES)
        {
            return Err(ServerError::BadRequest(format!(
                "max_bytes must be between 1 and {MAX_MEDIA_BLOB_BYTES}"
            )));
        }

        let now = now_unix();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let active = active_relationships_in_conn(&tx, grantor)?;
        let Some(&epoch) = active.get(sender) else {
            return Err(ServerError::Forbidden(
                "mutual approved contact relationship required before granting a media permit"
                    .into(),
            ));
        };

        let permit_id = req.permit_id.unwrap_or_else(PermitId::new_v4);
        if let (Some(dev_id), Some(sig)) = (grantor_device, req.signature.as_deref()) {
            let Some(ik_sign_pub) = registered_ik_sign_pub(&tx, dev_id)? else {
                return Err(ServerError::Forbidden(
                    "grantor device has no registered identity key".into(),
                ));
            };
            let vk = decode_verifying_key(&ik_sign_pub)
                .map_err(|_| ServerError::Storage("corrupt device ik_sign_pub".into()))?;
            let signable = canonical_media_permit_bytes(
                permit_id,
                grantor,
                sender,
                epoch,
                req.allow_file,
                req.allow_voice,
                req.online_only,
                req.max_bytes,
            );
            verify_ed25519(&vk, &signable, sig).map_err(|_| {
                ServerError::Forbidden("invalid Ed25519 signature on media permit".into())
            })?;
        }

        // Never allow replaying a previously revoked permit_id!
        let already_revoked: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM media_permit_revocations WHERE permit_id = ?1",
                params![permit_id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        if already_revoked.is_some() {
            return Err(ServerError::Forbidden(
                "cannot re-issue a previously revoked media permit_id".into(),
            ));
        }

        if let Some(old_permit) = tx
            .query_row(
                "SELECT permit_id FROM media_permits WHERE grantor = ?1 AND sender = ?2",
                params![grantor.as_str(), sender.as_str()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            purge_permit_messages(&tx, &old_permit, now)?;
            tx.execute(
                "DELETE FROM media_blobs WHERE permit_id = ?1",
                params![old_permit],
            )?;
            tx.execute(
                "DELETE FROM media_permits WHERE permit_id = ?1",
                params![old_permit],
            )?;
        }

        tx.execute(
            "INSERT INTO media_permits(
                permit_id, grantor, sender, epoch, allow_file, allow_voice, online_only, max_bytes, created_at, grantor_device, signature
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                permit_id.to_string(),
                grantor.as_str(),
                sender.as_str(),
                epoch.to_string(),
                i64::from(req.allow_file),
                i64::from(req.allow_voice),
                i64::from(req.online_only),
                req.max_bytes.map(|v| v as i64),
                now,
                grantor_device.map(|d| d.to_string()),
                req.signature.as_deref(),
            ],
        )?;

        let targets = ContactNotifyTargets {
            own_devices: active_devices_for_profile(&tx, grantor)?,
            peer_devices: active_devices_for_profile(&tx, sender)?,
        };
        tx.commit()?;

        Ok((
            MediaPermitWire {
                permit_id,
                grantor: grantor.clone(),
                sender: sender.clone(),
                epoch,
                allow_file: req.allow_file,
                allow_voice: req.allow_voice,
                online_only: req.online_only,
                max_bytes: req.max_bytes,
                created_at: now,
                grantor_device,
                signature: req.signature.clone(),
            },
            targets,
        ))
    }

    /// Revokes `sender`'s directional media permit from `grantor`, immediately cancelling any
    /// undelivered media envelopes and deleting their encrypted blobs.
    pub fn revoke_media_permit(
        &self,
        grantor: &ProfileName,
        sender: &ProfileName,
    ) -> Result<ContactNotifyTargets, ServerError> {
        self.revoke_media_permit_inner(grantor, None, sender, None)
    }

    /// Device-authenticated revocation that also verifies and durably stores a signed
    /// `MediaPermitRevocationWire` so offline sibling devices reconcile the revocation on wakeup.
    pub fn revoke_media_permit_by_device(
        &self,
        auth: &AuthenticatedDevice,
        sender: &ProfileName,
        req: Option<&RevokePermitRequest>,
    ) -> Result<ContactNotifyTargets, ServerError> {
        self.revoke_media_permit_inner(&auth.profile, Some(auth), sender, req)
    }

    fn revoke_media_permit_inner(
        &self,
        grantor: &ProfileName,
        auth: Option<&AuthenticatedDevice>,
        sender: &ProfileName,
        req: Option<&RevokePermitRequest>,
    ) -> Result<ContactNotifyTargets, ServerError> {
        let now = now_unix();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let (Some(auth_dev), Some(rev)) = (auth, req)
            && let (Some(pid), Some(epoch), Some(revoked_at), Some(sig)) = (
                rev.permit_id,
                rev.epoch,
                rev.revoked_at,
                rev.signature.as_deref(),
            )
        {
            let Some(ik_sign_pub) = registered_ik_sign_pub(&tx, auth_dev.device_id)? else {
                return Err(ServerError::Forbidden(
                    "revoker device has no registered identity key".into(),
                ));
            };
            let vk = decode_verifying_key(&ik_sign_pub)
                .map_err(|_| ServerError::Storage("corrupt device ik_sign_pub".into()))?;
            let signable =
                canonical_media_permit_revocation_bytes(pid, grantor, sender, epoch, revoked_at);
            verify_ed25519(&vk, &signable, sig).map_err(|_| {
                ServerError::Forbidden("invalid Ed25519 signature on media permit revocation".into())
            })?;
            tx.execute(
                "INSERT OR IGNORE INTO media_permit_revocations(
                    permit_id, grantor, sender, epoch, revoked_at, revoker_device, signature
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    pid.to_string(),
                    grantor.as_str(),
                    sender.as_str(),
                    epoch.to_string(),
                    revoked_at,
                    auth_dev.device_id.to_string(),
                    sig,
                ],
            )?;
        }

        if let Some(old_permit) = tx
            .query_row(
                "SELECT permit_id FROM media_permits WHERE grantor = ?1 AND sender = ?2",
                params![grantor.as_str(), sender.as_str()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            purge_permit_messages(&tx, &old_permit, now)?;
            tx.execute(
                "DELETE FROM media_blobs WHERE permit_id = ?1",
                params![old_permit],
            )?;
            tx.execute(
                "DELETE FROM media_permits WHERE permit_id = ?1",
                params![old_permit],
            )?;
        }

        let targets = ContactNotifyTargets {
            own_devices: active_devices_for_profile(&tx, grantor)?,
            peer_devices: active_devices_for_profile(&tx, sender)?,
        };
        tx.commit()?;
        Ok(targets)
    }

    /// Lists all active directional media permits granted by or to `profile`.
    pub fn list_media_permits(
        &self,
        profile: &ProfileName,
    ) -> Result<PermitsResponse, ServerError> {
        let conn = self.connect()?;
        let load = |col: &str| -> Result<Vec<MediaPermitWire>, ServerError> {
            let sql = format!(
                "SELECT permit_id, grantor, sender, epoch, allow_file, allow_voice, online_only, max_bytes, created_at, grantor_device, signature
                 FROM media_permits WHERE {col} = ?1 ORDER BY created_at DESC"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![profile.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (pid, g, s, ep, af, av, oo, mb, ca, gd, sig) = row?;
                let grantor_device = gd
                    .map(|raw| {
                        raw.parse::<DeviceId>()
                            .map_err(|_| ServerError::Storage("corrupt grantor_device".into()))
                    })
                    .transpose()?;
                out.push(MediaPermitWire {
                    permit_id: pid
                        .parse()
                        .map_err(|_| ServerError::Storage("corrupt permit_id".into()))?,
                    grantor: ProfileName::parse(g)?,
                    sender: ProfileName::parse(s)?,
                    epoch: ep
                        .parse()
                        .map_err(|_| ServerError::Storage("corrupt epoch".into()))?,
                    allow_file: af != 0,
                    allow_voice: av != 0,
                    online_only: oo != 0,
                    max_bytes: mb.map(|v| v.max(0) as u64),
                    created_at: ca,
                    grantor_device,
                    signature: sig,
                });
            }
            Ok(out)
        };
        let mut revocations = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT permit_id, grantor, sender, epoch, revoked_at, revoker_device, signature
                 FROM media_permit_revocations WHERE grantor = ?1 ORDER BY revoked_at DESC",
            )?;
            let rows = stmt.query_map(params![profile.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })?;
            for row in rows {
                let (pid, g, s, ep, ra, rd, sig) = row?;
                revocations.push(MediaPermitRevocationWire {
                    permit_id: pid
                        .parse()
                        .map_err(|_| ServerError::Storage("corrupt revoked permit_id".into()))?,
                    grantor: ProfileName::parse(g)?,
                    sender: ProfileName::parse(s)?,
                    epoch: ep
                        .parse()
                        .map_err(|_| ServerError::Storage("corrupt revoked epoch".into()))?,
                    revoked_at: ra,
                    revoker_device: rd
                        .parse()
                        .map_err(|_| ServerError::Storage("corrupt revoker_device".into()))?,
                    signature: sig,
                });
            }
        }
        Ok(PermitsResponse {
            granted_by_me: load("grantor")?,
            granted_to_me: load("sender")?,
            revocations,
        })
    }

    /// Stores an encrypted out-of-band media blob (`PUT /v1/blobs/{blob_id}`) authorized by an
    /// active directional permit and counted against the uploader's pending storage quota.
    pub fn put_media_blob(
        &self,
        auth: &AuthenticatedDevice,
        blob_id: BlobId,
        permit_id: PermitId,
        ciphertext: &[u8],
    ) -> Result<UploadBlobResponse, ServerError> {
        self.put_media_blob_with_presence(auth, blob_id, permit_id, ciphertext, |_| true)
    }

    /// Same as [`put_media_blob`], rejecting `online_only` uploads BEFORE writing any bytes to
    /// SQLite if the recipient has no active WebSocket connection.
    pub fn put_media_blob_with_presence<F>(
        &self,
        auth: &AuthenticatedDevice,
        blob_id: BlobId,
        permit_id: PermitId,
        ciphertext: &[u8],
        is_any_online: F,
    ) -> Result<UploadBlobResponse, ServerError>
    where
        F: Fn(&[DeviceId]) -> bool,
    {
        if ciphertext.is_empty() {
            return Err(ServerError::BadRequest("media blob must not be empty".into()));
        }
        if ciphertext.len() > MAX_MEDIA_BLOB_BYTES {
            return Err(ServerError::PayloadTooLarge(format!(
                "media blob exceeds {MAX_MEDIA_BLOB_BYTES} byte limit"
            )));
        }

        let now = now_unix();
        let sha256 = sha256_digest_hex(ciphertext);
        let size_bytes = ciphertext.len() as i64;

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some((old_dev, old_sha, old_size)) = tx
            .query_row(
                "SELECT uploader_device, sha256, size_bytes FROM media_blobs WHERE blob_id = ?1",
                params![blob_id.to_string()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
            )
            .optional()?
        {
            if old_dev == auth.device_id.to_string() && old_sha == sha256.as_str() {
                return Ok(UploadBlobResponse {
                    blob_id,
                    size_bytes: old_size as u64,
                    sha256,
                });
            }
            return Err(ServerError::Conflict(
                "blob_id already exists with different contents".into(),
            ));
        }

        let permit_row: Option<(String, String, i64, Option<i64>)> = tx
            .query_row(
                "SELECT grantor, epoch, online_only, max_bytes FROM media_permits
                 WHERE permit_id = ?1 AND sender = ?2",
                params![permit_id.to_string(), auth.profile.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((grantor_str, permit_epoch, online_only_int, max_bytes)) = permit_row else {
            return Err(ServerError::Forbidden(
                "no active directional media permit for this upload".into(),
            ));
        };
        let grantor = ProfileName::parse(grantor_str)?;
        let active = active_relationships_in_conn(&tx, &auth.profile)?;
        if active.get(&grantor).map(|e| e.to_string()).as_deref() != Some(permit_epoch.as_str()) {
            return Err(ServerError::Forbidden(
                "media permit no longer matches active relationship epoch".into(),
            ));
        }
        if online_only_int != 0 {
            let grantor_devs = active_devices_for_profile(&tx, &grantor)?;
            if !is_any_online(&grantor_devs) {
                return Err(ServerError::Conflict(
                    "recipient_offline: recipient's media permit requires them to be online"
                        .into(),
                ));
            }
        }
        if let Some(cap) = max_bytes
            && size_bytes > cap
        {
            return Err(ServerError::PayloadTooLarge(format!(
                "media blob exceeds recipient permit max_bytes ({cap})"
            )));
        }

        let used_msgs: i64 = tx.query_row(
            "SELECT COALESCE(SUM(payload_bytes), 0) FROM messages
             WHERE sender_profile = ?1 AND purged = 0",
            params![auth.profile.as_str()],
            |r| r.get(0),
        )?;
        let used_blobs: i64 = tx.query_row(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM media_blobs
             WHERE uploader_profile = ?1 AND expires_at > ?2",
            params![auth.profile.as_str(), now],
            |r| r.get(0),
        )?;
        if used_msgs + used_blobs + size_bytes > self.profile_quota_bytes {
            return Err(ServerError::PayloadTooLarge(
                "per-profile pending mailbox storage quota exceeded".into(),
            ));
        }

        tx.execute(
            "INSERT INTO media_blobs(
                blob_id, uploader_profile, uploader_device, permit_id, message_sender, message_id,
                sha256, size_bytes, ciphertext, created_at, expires_at
             ) VALUES(?1, ?2, ?3, ?4, NULL, NULL, ?5, ?6, ?7, ?8, ?9)",
            params![
                blob_id.to_string(),
                auth.profile.as_str(),
                auth.device_id.to_string(),
                permit_id.to_string(),
                sha256.as_str(),
                size_bytes,
                ciphertext,
                now,
                now + 3600
            ],
        )?;
        tx.commit()?;

        Ok(UploadBlobResponse {
            blob_id,
            size_bytes: size_bytes as u64,
            sha256,
        })
    }

    /// Downloads an encrypted media blob (`GET /v1/blobs/{blob_id}`), strictly authorized to the
    /// uploader or a target device listed on the bound message's `deliveries` table.
    pub fn get_media_blob(
        &self,
        auth: &AuthenticatedDevice,
        blob_id: BlobId,
    ) -> Result<Vec<u8>, ServerError> {
        let now = now_unix();
        let conn = self.connect()?;
        let row: Option<(String, Option<String>, Option<String>, Vec<u8>)> = conn
            .query_row(
                "SELECT uploader_profile, message_sender, message_id, ciphertext
                 FROM media_blobs
                 WHERE blob_id = ?1 AND expires_at > ?2",
                params![blob_id.to_string(), now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((uploader_profile, msg_sender, msg_id, ciphertext)) = row else {
            return Err(ServerError::NotFound(
                "media blob not found or expired".into(),
            ));
        };

        if uploader_profile == auth.profile.as_str() {
            return Ok(ciphertext);
        }
        if let (Some(ms), Some(mid)) = (msg_sender, msg_id) {
            let allowed: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM deliveries
                     WHERE device = ?1 AND sender = ?2 AND id = ?3 AND revoked = 0 AND expired = 0",
                    params![auth.device_id.to_string(), ms, mid],
                    |r| r.get(0),
                )
                .optional()?;
            if allowed.is_some() {
                return Ok(ciphertext);
            }
        }
        Err(ServerError::Forbidden(
            "device is not authorized to download this media blob".into(),
        ))
    }

    /// Accepts an encrypted message (`POST /v1/messages`) with:
    /// - Directional media permit, online-only presence, and blob ownership enforcement for `File`/`Voice`,
    /// - Strict `self_sync == (target_profile == auth.profile)` check and >=1 recipient target,
    /// - Idempotent `(sender, id)` check including `suite_id`,
    /// - Atomic `409 StaleDevices` rejection if ANY target device is inactive/revoked,
    /// - Full serialized payload + media blob accounting against the 50 MiB per-profile quota.
    pub fn accept_message(
        &self,
        auth: &AuthenticatedDevice,
        req: &SendMessageRequest,
    ) -> Result<AcceptedMessageEffect, ServerError> {
        self.accept_message_with_presence(auth, req, |_| true)
    }

    pub fn accept_message_with_presence<F>(
        &self,
        auth: &AuthenticatedDevice,
        req: &SendMessageRequest,
        is_any_online: F,
    ) -> Result<AcceptedMessageEffect, ServerError>
    where
        F: Fn(&[DeviceId]) -> bool,
    {
        req.validate()?;
        let body_bytes = STANDARD
            .decode(&req.encrypted_body)
            .map_err(|e| ServerError::BadRequest(e.to_string()))?;
        let computed_hash = sha256_digest_hex(&body_bytes);
        if computed_hash != req.body_hash {
            return Err(ServerError::BadRequest(
                "body_hash does not match SHA-256 of encrypted_body".into(),
            ));
        }

        let now = now_unix();
        let expires_at = now + MESSAGE_TTL_SECS;
        let kind_str = kind_to_str(req.kind);
        let permit_str = req.permit.map(|p| p.to_string());

        // Pre-serialize wrapped keys so quota accounts for exact stored bytes (including pqxdh_init).
        let mut serialized_wrappers = Vec::with_capacity(req.wrapped_keys.len());
        let mut payload_bytes = req.encrypted_body.len() as i64;
        for entry in &req.wrapped_keys {
            let wj = serde_json::to_string(entry)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
            payload_bytes += wj.len() as i64;
            serialized_wrappers.push((entry, wj));
        }

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. Idempotency check by (sender, id) including suite_id.
        let existing: Option<(i64, String, String, String, String, Option<String>)> = tx
            .query_row(
                "SELECT suite_id, conversation_id, epoch, kind, body_hash, permit
                 FROM messages WHERE sender = ?1 AND id = ?2",
                params![auth.device_id.to_string(), req.id.to_string()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;

        if let Some((old_suite, old_conv, old_epoch, old_kind, old_hash, old_permit)) = existing {
            if old_suite == i64::from(req.suite_id.as_u16())
                && old_conv == req.conversation_id.to_string()
                && old_epoch == req.epoch.to_string()
                && old_kind == kind_str
                && old_hash == req.body_hash.as_str()
                && old_permit == permit_str
            {
                return Ok(AcceptedMessageEffect {
                    response: SendMessageResponse::Accepted { accepted: req.id },
                    envelopes_to_push: vec![],
                });
            }
            return Err(ServerError::Conflict(
                "message ID reused with different contents".into(),
            ));
        }

        // 2. Verify conversation exists, is active, caller is a member, and epoch matches.
        let conv_row: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT kind, epoch, active FROM conversations WHERE id = ?1",
                params![req.conversation_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((conv_kind, active_epoch, is_active)) = conv_row else {
            return Ok(AcceptedMessageEffect {
                response: SendMessageResponse::Cancelled { cancelled: true },
                envelopes_to_push: vec![],
            });
        };
        if is_active == 0 || active_epoch != req.epoch.to_string() {
            return Ok(AcceptedMessageEffect {
                response: SendMessageResponse::Cancelled { cancelled: true },
                envelopes_to_push: vec![],
            });
        }

        let members: BTreeSet<String> = {
            let mut stmt = tx.prepare(
                "SELECT profile FROM conversation_members WHERE conversation_id = ?1",
            )?;
            let rows = stmt.query_map(params![req.conversation_id.to_string()], |r| r.get(0))?;
            rows.collect::<Result<BTreeSet<_>, _>>()?
        };
        if !members.contains(auth.profile.as_str()) {
            return Err(ServerError::Forbidden(
                "sender is not a member of this conversation".into(),
            ));
        }

        let mut bound_blob: Option<(BlobId, bool)> = None;
        if req.kind != MessageKind::Text {
            if conv_kind != "dm" {
                return Err(ServerError::Forbidden(
                    "directional media permits apply to 1-on-1 conversations".into(),
                ));
            }
            let Some(permit_id) = req.permit else {
                return Err(ServerError::Forbidden("media permit required".into()));
            };
            let Some(blob_id) = req.blob_id else {
                return Err(ServerError::BadRequest("blob_id required for media".into()));
            };
            let Some(peer_str) = members.iter().find(|m| m.as_str() != auth.profile.as_str())
            else {
                return Err(ServerError::Forbidden("no recipient found".into()));
            };
            let permit_row: Option<(String, i64, i64, i64)> = tx
                .query_row(
                    "SELECT epoch, allow_file, allow_voice, online_only
                     FROM media_permits
                     WHERE permit_id = ?1 AND grantor = ?2 AND sender = ?3",
                    params![permit_id.to_string(), peer_str, auth.profile.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((permit_epoch, allow_file, allow_voice, online_only_int)) = permit_row else {
                return Err(ServerError::Forbidden(
                    "missing or revoked directional media permit from recipient".into(),
                ));
            };
            if permit_epoch != active_epoch {
                return Err(ServerError::Forbidden(
                    "media permit does not match active conversation epoch".into(),
                ));
            }
            if req.kind == MessageKind::File && allow_file == 0 {
                return Err(ServerError::Forbidden(
                    "recipient media permit does not allow file transfers".into(),
                ));
            }
            if req.kind == MessageKind::Voice && allow_voice == 0 {
                return Err(ServerError::Forbidden(
                    "recipient media permit does not allow voice notes".into(),
                ));
            }
            let online_only = online_only_int != 0;
            if online_only {
                let peer_prof = ProfileName::parse(peer_str.clone())?;
                let peer_devs = active_devices_for_profile(&tx, &peer_prof)?;
                if !is_any_online(&peer_devs) {
                    // Clean up any staged unbound blob uploaded just before recipient disconnected.
                    tx.execute(
                        "DELETE FROM media_blobs
                         WHERE blob_id = ?1 AND uploader_device = ?2 AND message_id IS NULL",
                        params![blob_id.to_string(), auth.device_id.to_string()],
                    )?;
                    tx.commit()?;
                    return Err(ServerError::Conflict(
                        "recipient_offline: recipient's media permit requires them to be online"
                            .into(),
                    ));
                }
            }
            let blob_row: Option<(String, String, Option<String>)> = tx
                .query_row(
                    "SELECT uploader_device, permit_id, message_id
                     FROM media_blobs WHERE blob_id = ?1 AND expires_at > ?2",
                    params![blob_id.to_string(), now],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((up_dev, up_permit, existing_mid)) = blob_row else {
                return Err(ServerError::BadRequest(
                    "referenced media blob does not exist or expired".into(),
                ));
            };
            if up_dev != auth.device_id.to_string()
                || up_permit != permit_id.to_string()
                || existing_mid.is_some()
            {
                return Err(ServerError::Forbidden(
                    "media blob does not belong to this device/permit or is already bound".into(),
                ));
            }
            bound_blob = Some((blob_id, online_only));
        }

        // 3. Atomic StaleDevices check + strict self_sync ownership verification.
        let active_device_profiles = active_device_profile_map(&tx, &members)?;
        let mut revoked_targets = Vec::new();
        let mut recipient_target_count = 0usize;

        for (entry, _) in &serialized_wrappers {
            if entry.target_device == auth.device_id {
                return Err(ServerError::BadRequest(
                    "sender device should not target itself".into(),
                ));
            }
            if let Some(target_profile) = active_device_profiles.get(&entry.target_device) {
                let expected_self_sync = target_profile == auth.profile.as_str();
                if entry.self_sync != expected_self_sync {
                    return Err(ServerError::BadRequest(format!(
                        "wrapped_key.self_sync mismatch for target device {}",
                        entry.target_device
                    )));
                }
                if !expected_self_sync {
                    recipient_target_count += 1;
                }
            } else {
                let dev_profile: Option<String> = tx
                    .query_row(
                        "SELECT profile FROM devices WHERE id = ?1",
                        params![entry.target_device.to_string()],
                        |r| r.get(0),
                    )
                    .optional()?;
                match dev_profile {
                    Some(p) if members.contains(&p) => revoked_targets.push(entry.target_device),
                    _ => {
                        return Err(ServerError::BadRequest(format!(
                            "target device {} does not belong to this conversation",
                            entry.target_device
                        )));
                    }
                }
            }
        }

        if !revoked_targets.is_empty() {
            let expected_targets: Vec<DeviceId> = active_device_profiles
                .keys()
                .copied()
                .filter(|d| *d != auth.device_id)
                .collect();
            return Err(ServerError::StaleDevices(StaleDevicesError {
                error: "stale_devices".into(),
                revoked: revoked_targets,
                active_devices: expected_targets,
            }));
        }

        if recipient_target_count == 0 {
            return Err(ServerError::BadRequest(
                "message must target at least one active recipient device".into(),
            ));
        }

        // 4. Enforce per-profile pending storage quota (messages + encrypted blobs).
        let used_bytes: i64 = tx.query_row(
            "SELECT COALESCE(SUM(payload_bytes), 0) FROM messages
             WHERE sender_profile = ?1 AND purged = 0",
            params![auth.profile.as_str()],
            |r| r.get(0),
        )?;
        let used_blobs: i64 = tx.query_row(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM media_blobs
             WHERE uploader_profile = ?1 AND expires_at > ?2",
            params![auth.profile.as_str(), now],
            |r| r.get(0),
        )?;
        if used_bytes + used_blobs + payload_bytes > self.profile_quota_bytes {
            return Err(ServerError::PayloadTooLarge(
                "per-profile pending mailbox storage quota exceeded".into(),
            ));
        }

        // 5. Commit message + per-device delivery rows atomically.
        tx.execute(
            "INSERT INTO messages(
                sender, id, sender_profile, suite_id, conversation_id, epoch, kind, permit,
                encrypted_body, body_hash, payload_bytes, created_at, expires_at, purged, purged_at
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, NULL)",
            params![
                auth.device_id.to_string(),
                req.id.to_string(),
                auth.profile.as_str(),
                i64::from(req.suite_id.as_u16()),
                req.conversation_id.to_string(),
                req.epoch.to_string(),
                kind_str,
                permit_str,
                &req.encrypted_body,
                req.body_hash.as_str(),
                payload_bytes,
                now,
                expires_at
            ],
        )?;
        let seq = tx.last_insert_rowid();

        if let Some((blob_id, online_only)) = bound_blob {
            let blob_ttl = if online_only {
                now + 300
            } else {
                // Match the 30-day message retention TTL so recipients offline >7 days can still download!
                expires_at
            };
            tx.execute(
                "UPDATE media_blobs
                 SET message_sender = ?1, message_id = ?2, expires_at = ?3
                 WHERE blob_id = ?4",
                params![
                    auth.device_id.to_string(),
                    req.id.to_string(),
                    blob_ttl,
                    blob_id.to_string()
                ],
            )?;
        }

        let mut envelopes_to_push = Vec::with_capacity(serialized_wrappers.len());
        for (entry, wrapped_json) in serialized_wrappers {
            tx.execute(
                "INSERT INTO deliveries(device, sender, id, self_sync, wrapped_key_json)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    entry.target_device.to_string(),
                    auth.device_id.to_string(),
                    req.id.to_string(),
                    i64::from(entry.self_sync),
                    wrapped_json
                ],
            )?;
            envelopes_to_push.push((
                entry.target_device,
                InboxEnvelope {
                    seq,
                    sender_device: auth.device_id,
                    sender_address: Address::local(auth.profile.clone()),
                    message_id: req.id,
                    suite_id: req.suite_id,
                    conversation_id: req.conversation_id,
                    epoch: req.epoch,
                    kind: req.kind,
                    permit: req.permit,
                    encrypted_body: req.encrypted_body.clone(),
                    body_hash: req.body_hash.clone(),
                    wrapped_key: entry.clone(),
                },
            ));
        }

        tx.commit()?;
        Ok(AcceptedMessageEffect {
            response: SendMessageResponse::Accepted { accepted: req.id },
            envelopes_to_push,
        })
    }

    /// Paginated read-only inbox fetch (`GET /v1/inbox?after=<seq>&limit=<n>`).
    pub fn fetch_inbox(
        &self,
        auth: &AuthenticatedDevice,
        after: i64,
        limit: i64,
    ) -> Result<Vec<InboxEnvelope>, ServerError> {
        let limit = limit.clamp(1, 100);
        let now = now_unix();
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT m.seq, m.sender, m.sender_profile, m.id, m.suite_id, m.conversation_id,
                    m.epoch, m.kind, m.permit, m.encrypted_body, m.body_hash, d.wrapped_key_json
             FROM deliveries d
             JOIN messages m ON m.sender = d.sender AND m.id = d.id
             JOIN conversations c ON c.id = m.conversation_id
             WHERE d.device = ?1
               AND d.received = 0 AND d.rejected = 0 AND d.revoked = 0 AND d.expired = 0
               AND m.purged = 0 AND m.expires_at > ?2
               AND c.active = 1 AND c.epoch = m.epoch
               AND (m.permit IS NULL OR EXISTS (SELECT 1 FROM media_permits mp WHERE mp.permit_id = m.permit))
               AND m.seq > ?3
             ORDER BY m.seq ASC
             LIMIT ?4",
        )?;

        let rows = stmt.query_map(
            params![auth.device_id.to_string(), now, after, limit],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, Option<String>>(11)?,
                ))
            },
        )?;

        let mut messages = Vec::new();
        for row in rows {
            let (
                seq,
                sender_str,
                sender_profile_str,
                mid_str,
                suite_i64,
                conv_str,
                epoch_str,
                kind_str,
                permit_opt,
                body_opt,
                hash_str,
                wrapped_opt,
            ) = row?;

            let (Some(encrypted_body), Some(wrapped_json)) = (body_opt, wrapped_opt) else {
                continue;
            };
            let wrapped_key: WrappedKeyEntry = serde_json::from_str(&wrapped_json)
                .map_err(|e| ServerError::Storage(e.to_string()))?;

            messages.push(InboxEnvelope {
                seq,
                sender_device: sender_str
                    .parse()
                    .map_err(|_| ServerError::Storage("corrupt sender UUID".into()))?,
                sender_address: Address::local(ProfileName::parse(sender_profile_str)?),
                message_id: mid_str
                    .parse()
                    .map_err(|_| ServerError::Storage("corrupt message UUID".into()))?,
                suite_id: SuiteId::from_u16(suite_i64 as u16)?,
                conversation_id: conv_str
                    .parse()
                    .map_err(|_| ServerError::Storage("corrupt conv UUID".into()))?,
                epoch: epoch_str
                    .parse()
                    .map_err(|_| ServerError::Storage("corrupt epoch UUID".into()))?,
                kind: str_to_kind(&kind_str)?,
                permit: permit_opt
                    .map(|p| p.parse::<PermitId>())
                    .transpose()
                    .map_err(|_| ServerError::Storage("corrupt permit UUID".into()))?,
                encrypted_body,
                body_hash: Sha256Hex::parse(&hash_str)?,
                wrapped_key,
            });
        }
        Ok(messages)
    }

    /// Marks a delivery row as `received` (ack) or `rejected`, triggers payload GC if every
    /// target device is now terminal, and returns any updated receipt status for the sender.
    pub fn ack_or_reject_delivery(
        &self,
        auth: &AuthenticatedDevice,
        sender: DeviceId,
        message_id: MessageId,
        is_reject: bool,
    ) -> Result<DeliveryUpdateEffect, ServerError> {
        let now = now_unix();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, String, i64, i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT m.conversation_id, m.epoch, c.active,
                        d.received, d.rejected, d.revoked, d.expired
                 FROM deliveries d
                 JOIN messages m ON m.sender = d.sender AND m.id = d.id
                 JOIN conversations c ON c.id = m.conversation_id
                 WHERE d.device = ?1 AND d.sender = ?2 AND d.id = ?3",
                params![
                    auth.device_id.to_string(),
                    sender.to_string(),
                    message_id.to_string()
                ],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;

        let Some((conv_id, msg_epoch, conv_active, received, rejected, revoked, expired)) = row
        else {
            return Err(ServerError::NotFound("unknown delivery".into()));
        };

        let cur_epoch: String = tx.query_row(
            "SELECT epoch FROM conversations WHERE id = ?1",
            params![conv_id],
            |r| r.get(0),
        )?;

        if received == 0 && (conv_active == 0 || cur_epoch != msg_epoch) {
            return Ok(DeliveryUpdateEffect {
                cancelled: true,
                sender_device: None,
                new_receipt_status: None,
            });
        }

        if received == 0 && rejected == 0 && revoked == 0 && expired == 0 {
            tx.execute(
                "UPDATE deliveries
                 SET received = ?1, rejected = ?2, wrapped_key_json = NULL
                 WHERE device = ?3 AND sender = ?4 AND id = ?5",
                params![
                    i64::from(!is_reject),
                    i64::from(is_reject),
                    auth.device_id.to_string(),
                    sender.to_string(),
                    message_id.to_string()
                ],
            )?;
            purge_message_if_terminal(&tx, &sender.to_string(), &message_id.to_string(), now)?;
        }

        let receipt = compute_receipt_status(&tx, sender, message_id)?;
        tx.commit()?;

        Ok(DeliveryUpdateEffect {
            cancelled: false,
            sender_device: Some(sender),
            new_receipt_status: receipt,
        })
    }

    /// Bounded, snapshot-consistent batch receipt query (`POST /v1/receipts`).
    pub fn get_receipts(
        &self,
        auth: &AuthenticatedDevice,
        ids: &[MessageId],
    ) -> Result<Vec<ReceiptItem>, ServerError> {
        if ids.len() > MAX_RECEIPT_BATCH {
            return Err(ServerError::BadRequest(format!(
                "receipts batch exceeds maximum of {MAX_RECEIPT_BATCH} IDs"
            )));
        }
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let mut out = Vec::with_capacity(ids.len());
        for &mid in ids {
            if let Some(status) = compute_receipt_status(&tx, auth.device_id, mid)? {
                out.push(ReceiptItem { id: mid, status });
            }
        }
        tx.commit()?;
        Ok(out)
    }

    /// Expires undelivered messages past `expires_at` (30-day TTL), purges their encrypted
    /// payloads immediately (`purged_at = now`), prunes purged tombstones older than
    /// `purged_at + 7 days`, and cleans up expired `enroll_codes`, `invitations`, and old `mail_jobs`.
    pub fn run_expiry_sweep(&self, now: i64) -> Result<(usize, usize), ServerError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let expired_msgs: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT sender, id FROM messages WHERE purged = 0 AND expires_at <= ?1",
            )?;
            let rows = stmt.query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let expired_count = expired_msgs.len();
        for (sender, mid) in &expired_msgs {
            tx.execute(
                "UPDATE deliveries SET expired = 1, wrapped_key_json = NULL
                 WHERE sender = ?1 AND id = ?2
                   AND received = 0 AND rejected = 0 AND revoked = 0 AND expired = 0",
                params![sender, mid],
            )?;
            tx.execute(
                "UPDATE messages SET encrypted_body = NULL, payload_bytes = 0, purged = 1, purged_at = ?3
                 WHERE sender = ?1 AND id = ?2",
                params![sender, mid, now],
            )?;
        }

        // Prune tombstones 7 days after `purged_at` (matching PROTOCOL.md Section 5.3),
        // keeping delivery authorization rows alive while a bound media blob is still unexpired
        // so recipients who wait >7 days to run `/save` can still download within the 30-day TTL.
        let tombstone_cutoff = now - TOMBSTONE_RETENTION_SECS;
        tx.execute(
            "DELETE FROM deliveries
             WHERE (sender, id) IN (
                 SELECT m.sender, m.id FROM messages m
                 WHERE m.purged = 1
                   AND COALESCE(m.purged_at, m.expires_at) <= ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM media_blobs mb
                       WHERE mb.message_sender = m.sender
                         AND mb.message_id = m.id
                         AND mb.expires_at > ?2
                   )
             )",
            params![tombstone_cutoff, now],
        )?;
        let pruned_count = tx.execute(
            "DELETE FROM messages
             WHERE purged = 1
               AND COALESCE(purged_at, expires_at) <= ?1
               AND NOT EXISTS (
                   SELECT 1 FROM media_blobs mb
                   WHERE mb.message_sender = messages.sender
                     AND mb.message_id = messages.id
                     AND mb.expires_at > ?2
               )",
            params![tombstone_cutoff, now],
        )?;

        // Prune expired bootstrap codes, expired invitations, and finished mail jobs.
        tx.execute(
            "DELETE FROM enroll_codes
             WHERE (claimed_at IS NULL AND expires_at <= ?1)
                OR (claimed_at IS NOT NULL AND claimed_at <= ?2)",
            params![now, now - ENROLL_RETRY_WINDOW_SECS],
        )?;
        tx.execute(
            "DELETE FROM invitations WHERE expires_at <= ?1",
            params![now],
        )?;
        tx.execute(
            "DELETE FROM invite_codes WHERE expires_at <= ?1",
            params![now],
        )?;
        tx.execute(
            "DELETE FROM mail_jobs WHERE status != 'pending' AND created_at <= ?1",
            params![tombstone_cutoff],
        )?;
        tx.execute(
            "DELETE FROM media_blobs WHERE expires_at <= ?1",
            params![now],
        )?;
        tx.execute(
            "DELETE FROM device_cert_grace WHERE grace_until <= ?1",
            params![now],
        )?;

        tx.commit()?;
        Ok((expired_count, pruned_count))
    }

    /// Diagnostic helper (used by tests) verifying whether a message payload has been purged.
    pub fn is_message_purged(
        &self,
        sender: DeviceId,
        message_id: MessageId,
    ) -> Result<Option<bool>, ServerError> {
        let conn = self.connect()?;
        let row: Option<(i64, Option<String>)> = conn
            .query_row(
                "SELECT purged, encrypted_body FROM messages WHERE sender = ?1 AND id = ?2",
                params![sender.to_string(), message_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(p, body)| p == 1 && body.is_none()))
    }

    /// Diagnostic helper returning the count of stored encrypted media blobs.
    pub fn pending_media_blob_count(&self) -> Result<i64, ServerError> {
        let conn = self.connect()?;
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM media_blobs", [], |r| r.get(0))?;
        Ok(count)
    }
}

fn registered_ik_sign_pub(
    conn: &Connection,
    device_id: DeviceId,
) -> Result<Option<String>, ServerError> {
    let json: Option<String> = conn
        .query_row(
            "SELECT bundle_json FROM prekey_bundles WHERE device_id = ?1",
            params![device_id.to_string()],
            |r| r.get(0),
        )
        .optional()?;
    match json {
        Some(s) => {
            let bundle: PrekeyBundle =
                serde_json::from_str(&s).map_err(|e| ServerError::Storage(e.to_string()))?;
            Ok(Some(bundle.ik_sign_pub))
        }
        None => Ok(None),
    }
}

fn store_bundle_in_tx(
    tx: &Transaction<'_>,
    bundle: &PrekeyBundle,
    now: i64,
) -> Result<(), ServerError> {
    let mut base = bundle.clone();
    let opks = std::mem::take(&mut base.one_time_prekeys);
    let base_json =
        serde_json::to_string(&base).map_err(|e| ServerError::BadRequest(e.to_string()))?;

    tx.execute(
        "INSERT INTO prekey_bundles(device_id, profile, bundle_json, updated_at)
         VALUES(?1, ?2, ?3, ?4)
         ON CONFLICT(device_id) DO UPDATE SET
           bundle_json = excluded.bundle_json,
           updated_at = excluded.updated_at",
        params![
            bundle.device_id.to_string(),
            bundle.profile.as_str(),
            base_json,
            now
        ],
    )?;

    let mut unconsumed: i64 = tx.query_row(
        "SELECT COUNT(*) FROM one_time_prekeys WHERE device_id = ?1 AND consumed = 0",
        params![bundle.device_id.to_string()],
        |r| r.get(0),
    )?;

    for opk in opks {
        if unconsumed >= MAX_UNCONSUMED_OPKS_PER_DEVICE {
            break;
        }
        let opk_json =
            serde_json::to_string(&opk).map_err(|e| ServerError::BadRequest(e.to_string()))?;
        // INSERT OR IGNORE preserves already-consumed rows (`consumed = 1`) — zero OPK resurrection!
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO one_time_prekeys(device_id, opk_id, opk_json, consumed)
             VALUES(?1, ?2, ?3, 0)",
            params![bundle.device_id.to_string(), i64::from(opk.opk_id), opk_json],
        )?;
        if inserted == 1 {
            unconsumed += 1;
        }
    }
    Ok(())
}

fn active_relationships_in_conn(
    conn: &Connection,
    profile: &ProfileName,
) -> Result<BTreeMap<ProfileName, EpochId>, ServerError> {
    let mut stmt = conn.prepare(
        "SELECT a.peer, a.epoch
         FROM approvals a
         JOIN approvals b
           ON b.owner = a.peer AND b.peer = a.owner AND b.epoch = a.epoch
         WHERE a.owner = ?1",
    )?;
    let rows = stmt.query_map(params![profile.as_str()], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut map = BTreeMap::new();
    for row in rows {
        let (peer, epoch) = row?;
        map.insert(
            ProfileName::parse(peer)?,
            epoch
                .parse()
                .map_err(|_| ServerError::Storage("corrupt epoch UUID".into()))?,
        );
    }
    Ok(map)
}

fn share_active_group(
    conn: &Connection,
    a: &ProfileName,
    b: &ProfileName,
) -> Result<bool, ServerError> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1
             FROM conversation_members m1
             JOIN conversation_members m2 ON m2.conversation_id = m1.conversation_id
             JOIN conversations c ON c.id = m1.conversation_id
             WHERE c.kind = 'group' AND c.active = 1 AND m1.profile = ?1 AND m2.profile = ?2
             LIMIT 1",
            params![a.as_str(), b.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn approve_one_direction(
    tx: &Transaction<'_>,
    owner: &ProfileName,
    peer: &ProfileName,
) -> Result<Option<EpochId>, ServerError> {
    let peer_active: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM devices WHERE profile = ?1 AND active = 1 LIMIT 1",
            params![peer.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    if peer_active.is_none() {
        return Err(ServerError::BadRequest(
            "unknown or inactive contact profile".into(),
        ));
    }

    let other: Option<(String, String)> = tx
        .query_row(
            "SELECT epoch, conversation_id FROM approvals WHERE owner = ?1 AND peer = ?2",
            params![peer.as_str(), owner.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let (epoch_str, conv_str, became_mutual) = match other {
        Some((e, c)) => (e, c, true),
        None => (
            EpochId::new_v4().to_string(),
            ConversationId::new_v4().to_string(),
            false,
        ),
    };

    tx.execute(
        "INSERT OR IGNORE INTO approvals(owner, peer, epoch, conversation_id)
         VALUES(?1, ?2, ?3, ?4)",
        params![owner.as_str(), peer.as_str(), &epoch_str, &conv_str],
    )?;

    if became_mutual {
        tx.execute(
            "INSERT INTO conversations(id, kind, epoch, group_roster_json, active)
             VALUES(?1, 'dm', ?2, NULL, 1)
             ON CONFLICT(id) DO UPDATE SET epoch = excluded.epoch, active = 1",
            params![&conv_str, &epoch_str],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO conversation_members(conversation_id, profile) VALUES(?1, ?2)",
            params![&conv_str, owner.as_str()],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO conversation_members(conversation_id, profile) VALUES(?1, ?2)",
            params![&conv_str, peer.as_str()],
        )?;
        let epoch = epoch_str
            .parse::<EpochId>()
            .map_err(|_| ServerError::Storage("corrupt epoch".into()))?;
        Ok(Some(epoch))
    } else {
        Ok(None)
    }
}

fn active_devices_for_profile(
    conn: &Connection,
    profile: &ProfileName,
) -> Result<Vec<DeviceId>, ServerError> {
    let mut set = BTreeSet::new();
    set.insert(profile.as_str().to_owned());
    active_devices_for_profiles(conn, &set)
}

fn active_devices_for_profiles(
    conn: &Connection,
    profiles: &BTreeSet<String>,
) -> Result<Vec<DeviceId>, ServerError> {
    let map = active_device_profile_map(conn, profiles)?;
    Ok(map.into_keys().collect())
}

fn active_device_profile_map(
    conn: &Connection,
    profiles: &BTreeSet<String>,
) -> Result<BTreeMap<DeviceId, String>, ServerError> {
    let mut map = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT id FROM devices WHERE profile = ?1 AND active = 1 ORDER BY id",
    )?;
    for p in profiles {
        let rows = stmt.query_map(params![p], |r| r.get::<_, String>(0))?;
        for r in rows {
            let id_str = r?;
            let dev: DeviceId = id_str
                .parse()
                .map_err(|_| ServerError::Storage("corrupt device UUID".into()))?;
            map.insert(dev, p.clone());
        }
    }
    Ok(map)
}

fn purge_message_if_terminal(
    tx: &Transaction<'_>,
    sender: &str,
    mid: &str,
    now: i64,
) -> Result<(), ServerError> {
    let remaining: i64 = tx.query_row(
        "SELECT COUNT(*) FROM deliveries
         WHERE sender = ?1 AND id = ?2
           AND received = 0 AND rejected = 0 AND revoked = 0 AND expired = 0",
        params![sender, mid],
        |r| r.get(0),
    )?;
    if remaining == 0 {
        tx.execute(
            "UPDATE messages SET encrypted_body = NULL, payload_bytes = 0, purged = 1, purged_at = COALESCE(purged_at, ?3)
             WHERE sender = ?1 AND id = ?2",
            params![sender, mid, now],
        )?;
        tx.execute(
            "UPDATE deliveries SET wrapped_key_json = NULL WHERE sender = ?1 AND id = ?2",
            params![sender, mid],
        )?;
    }
    Ok(())
}

/// Immediately purges payloads & releases quota for cancelled messages in a conversation
/// (either all unpurged messages when `keep_epoch` is `None`, or those not matching `keep_epoch`).
fn purge_conversation_messages(
    tx: &Transaction<'_>,
    conversation_id: &str,
    keep_epoch: Option<&str>,
    now: i64,
) -> Result<(), ServerError> {
    if let Some(epoch) = keep_epoch {
        tx.execute(
            "UPDATE deliveries SET wrapped_key_json = NULL
             WHERE (sender, id) IN (
                 SELECT sender, id FROM messages
                 WHERE conversation_id = ?1 AND epoch != ?2 AND purged = 0
             )",
            params![conversation_id, epoch],
        )?;
        tx.execute(
            "UPDATE messages SET encrypted_body = NULL, payload_bytes = 0, purged = 1, purged_at = ?3
             WHERE conversation_id = ?1 AND epoch != ?2 AND purged = 0",
            params![conversation_id, epoch, now],
        )?;
    } else {
        tx.execute(
            "UPDATE deliveries SET wrapped_key_json = NULL
             WHERE (sender, id) IN (
                 SELECT sender, id FROM messages
                 WHERE conversation_id = ?1 AND purged = 0
             )",
            params![conversation_id],
        )?;
        tx.execute(
            "UPDATE messages SET encrypted_body = NULL, payload_bytes = 0, purged = 1, purged_at = ?2
             WHERE conversation_id = ?1 AND purged = 0",
            params![conversation_id, now],
        )?;
    }
    Ok(())
}

fn purge_permit_messages(
    tx: &Transaction<'_>,
    permit_id: &str,
    now: i64,
) -> Result<(), ServerError> {
    tx.execute(
        "UPDATE deliveries SET wrapped_key_json = NULL
         WHERE (sender, id) IN (
             SELECT sender, id FROM messages
             WHERE permit = ?1 AND purged = 0
         ) AND received = 0",
        params![permit_id],
    )?;
    tx.execute(
        "UPDATE messages SET encrypted_body = NULL, payload_bytes = 0, purged = 1, purged_at = ?2
         WHERE permit = ?1 AND purged = 0",
        params![permit_id, now],
    )?;
    Ok(())
}

fn compute_receipt_status(
    conn: &Connection,
    sender: DeviceId,
    mid: MessageId,
) -> Result<Option<DeliveryStatus>, ServerError> {
    let msg_row: Option<(String, String, i64, String, Option<String>)> = conn
        .query_row(
            "SELECT m.conversation_id, m.epoch, c.active, c.epoch, m.permit
             FROM messages m
             JOIN conversations c ON c.id = m.conversation_id
             WHERE m.sender = ?1 AND m.id = ?2",
            params![sender.to_string(), mid.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;

    let Some((_conv_id, msg_epoch, conv_active, cur_epoch, msg_permit)) = msg_row else {
        return Ok(None);
    };

    let mut stmt = conn.prepare(
        "SELECT received, rejected, revoked, expired FROM deliveries
         WHERE sender = ?1 AND id = ?2 AND self_sync = 0",
    )?;
    let rows: Vec<(i64, i64, i64, i64)> = stmt
        .query_map(params![sender.to_string(), mid.to_string()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    if rows.iter().any(|(rec, _, _, _)| *rec == 1) {
        return Ok(Some(DeliveryStatus::Delivered));
    }
    if conv_active == 0 || cur_epoch != msg_epoch {
        return Ok(Some(DeliveryStatus::Cancelled));
    }
    if let Some(ref pid) = msg_permit {
        let permit_alive: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM media_permits WHERE permit_id = ?1",
                params![pid],
                |r| r.get(0),
            )
            .optional()?;
        if permit_alive.is_none() {
            return Ok(Some(DeliveryStatus::Cancelled));
        }
    }
    let non_revoked: Vec<_> = rows.iter().filter(|(_, _, rev, _)| *rev == 0).collect();
    if !rows.is_empty() && non_revoked.is_empty() {
        return Ok(Some(DeliveryStatus::Cancelled));
    }
    if non_revoked
        .iter()
        .any(|(rec, rej, _, exp)| *rec == 0 && *rej == 0 && *exp == 0)
    {
        return Ok(Some(DeliveryStatus::Sent));
    }
    if !non_revoked.is_empty() && non_revoked.iter().all(|(_, rej, _, _)| *rej == 1) {
        return Ok(Some(DeliveryStatus::Rejected));
    }
    if !non_revoked.is_empty() && non_revoked.iter().any(|(_, _, _, exp)| *exp == 1) {
        return Ok(Some(DeliveryStatus::Expired));
    }
    Ok(Some(DeliveryStatus::Sent))
}

fn revoke_device_in_tx(
    tx: &rusqlite::Transaction<'_>,
    device_id: DeviceId,
    now: i64,
) -> Result<(), ServerError> {
    let updated = tx.execute(
        "UPDATE devices SET active = 0 WHERE id = ?1 AND active = 1",
        params![device_id.to_string()],
    )?;
    if updated != 1 {
        return Err(ServerError::NotFound(
            "unknown or already-revoked device".into(),
        ));
    }

    let affected: Vec<(String, String)> = {
        let mut stmt = tx.prepare(
            "SELECT sender, id FROM deliveries
             WHERE device = ?1 AND received = 0 AND rejected = 0 AND revoked = 0 AND expired = 0",
        )?;
        let rows = stmt.query_map(params![device_id.to_string()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };

    tx.execute(
        "UPDATE deliveries SET revoked = 1, wrapped_key_json = NULL
         WHERE device = ?1 AND received = 0 AND rejected = 0 AND revoked = 0 AND expired = 0",
        params![device_id.to_string()],
    )?;

    for (sender, mid) in affected {
        purge_message_if_terminal(tx, &sender, &mid, now)?;
    }
    Ok(())
}

fn kind_to_str(kind: MessageKind) -> &'static str {
    match kind {
        MessageKind::Text => "text",
        MessageKind::File => "file",
        MessageKind::Voice => "voice",
    }
}

fn str_to_kind(s: &str) -> Result<MessageKind, ServerError> {
    match s {
        "text" => Ok(MessageKind::Text),
        "file" => Ok(MessageKind::File),
        "voice" => Ok(MessageKind::Voice),
        other => Err(ServerError::Storage(format!("unknown message kind '{other}'"))),
    }
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs() as i64
}
