use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oc_crypto::encoding::random_bytes;
use oc_crypto::{sha256_digest_hex, verify_prekey_bundle};
use oc_proto::{
    AcceptInviteResponse, Address, ContactsResponse, ConversationId, ConversationKind,
    ConversationSummaryWire, DeliveryStatus, DeviceBundlesResponse, DeviceId, DeviceRoster,
    EmailAddress, EnrollClaimRequest, EnrollClaimResponse, EpochId, GroupRoster, InboxEnvelope,
    MessageId, MessageKind, OneTimePrekey, PermitId, PrekeyBundle, ProfileName, ReceiptItem,
    SendMessageRequest, SendMessageResponse, Sha256Hex, StaleDevicesError, SuiteId,
    WrappedKeyEntry,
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
/// 7-day tombstone retention after expiry/purge so senders can still read terminal receipts.
pub const TOMBSTONE_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;
/// Default maximum pending unpurged payload bytes per profile (50 MiB).
pub const DEFAULT_PROFILE_QUOTA_BYTES: i64 = 50 * 1024 * 1024;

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

/// SQLite WAL-backed mailbox store.
///
/// Opens short-lived connections per operation (backed by SQLite WAL + 5s busy timeout),
/// strictly using read-only transactions for reads and `BEGIN IMMEDIATE` for short writes.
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
        Ok(conn)
    }

    fn initialize(&self) -> Result<(), ServerError> {
        if let Some(parent) = self.db_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = self.connect()?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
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

            CREATE TABLE IF NOT EXISTS mail_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient_email TEXT NOT NULL,
                sender_profile TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at INTEGER NOT NULL
            );
            ",
        )?;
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
    pub fn claim_enroll_code(
        &self,
        req: &EnrollClaimRequest,
        server_cert_pem: &str,
    ) -> Result<EnrollClaimResponse, ServerError> {
        if req.prekey_bundle.device_id != req.device_id {
            return Err(ServerError::BadRequest(
                "prekey_bundle.device_id must match request device_id".into(),
            ));
        }
        verify_prekey_bundle(&req.prekey_bundle, None)?;
        let tls_cert_fp = cert_pem_fingerprint(&req.tls_cert_pem)?;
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

        let new_token = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
        let new_token_hash = sha256_digest_hex(new_token.as_bytes());

        match (claimed_claim, claimed_device, claimed_at) {
            (None, None, None) => {
                if expires_at <= now {
                    return Err(ServerError::Forbidden("enrollment code expired".into()));
                }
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
                // Drop-after-redemption recovery: same (code, claim_id, device_id) within 5 min
                // rotates and returns a fresh token; any mismatch is rejected with 403.
                if prev_claim != req.claim_id.to_string()
                    || prev_device != req.device_id.to_string()
                    || now > prev_at + ENROLL_RETRY_WINDOW_SECS
                {
                    return Err(ServerError::Forbidden(
                        "enrollment code already redeemed".into(),
                    ));
                }
                let updated = tx.execute(
                    "UPDATE devices SET token_hash = ?1, tls_cert_fp = ?2
                     WHERE id = ?3 AND active = 1",
                    params![
                        new_token_hash.as_str(),
                        tls_cert_fp.as_str(),
                        req.device_id.to_string()
                    ],
                )?;
                if updated != 1 {
                    return Err(ServerError::Forbidden("enrolled device is inactive".into()));
                }
                store_bundle_in_tx(&tx, &req.prekey_bundle, now)?;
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

    /// Authenticates a device using BOTH its Bearer token hash and verified client TLS cert fingerprint.
    /// Uses a read-only query (never takes a SQLite write lock).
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
                "unrecognized or revoked device token".into(),
            ));
        };

        if !bool::from(
            expected_fp
                .as_bytes()
                .ct_eq(presented_cert_fp.as_str().as_bytes()),
        ) {
            return Err(ServerError::Forbidden(
                "client TLS certificate does not match enrolled device".into(),
            ));
        }

        let device_id = id_str
            .parse::<DeviceId>()
            .map_err(|_| ServerError::Storage("corrupt device UUID in db".into()))?;
        let profile = ProfileName::parse(profile_str)?;
        Ok(AuthenticatedDevice { device_id, profile })
    }

    /// Revokes a device, marks its pending deliveries as `revoked=1`, and purges any
    /// completed message payloads.
    pub fn revoke_device(&self, device_id: DeviceId) -> Result<(), ServerError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE devices SET active = 0 WHERE id = ?1 AND active = 1",
            params![device_id.to_string()],
        )?;
        if updated != 1 {
            return Err(ServerError::NotFound("unknown or already-revoked device".into()));
        }

        // Find messages with pending deliveries for this revoked device so we can run GC.
        let affected: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT sender, id FROM deliveries
                 WHERE device = ?1 AND received = 0 AND rejected = 0 AND revoked = 0 AND expired = 0",
            )?;
            let rows = stmt.query_map(params![device_id.to_string()], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        tx.execute(
            "UPDATE deliveries SET revoked = 1, wrapped_key_json = NULL
             WHERE device = ?1 AND received = 0 AND rejected = 0 AND revoked = 0 AND expired = 0",
            params![device_id.to_string()],
        )?;

        for (sender, mid) in affected {
            purge_message_if_terminal(&tx, &sender, &mid)?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn put_prekey_bundle(
        &self,
        auth: &AuthenticatedDevice,
        bundle: &PrekeyBundle,
    ) -> Result<(), ServerError> {
        if bundle.device_id != auth.device_id || bundle.profile != auth.profile {
            return Err(ServerError::Forbidden(
                "cannot upload prekey bundle for another device or profile".into(),
            ));
        }
        verify_prekey_bundle(bundle, None)?;
        let now = now_unix();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        store_bundle_in_tx(&tx, bundle, now)?;
        tx.commit()?;
        Ok(())
    }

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
        let now = now_unix();
        let roster_json = serde_json::to_string(roster)
            .map_err(|e| ServerError::BadRequest(e.to_string()))?;

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let prev_seq: Option<i64> = tx
            .query_row(
                "SELECT roster_seq FROM device_rosters WHERE profile = ?1",
                params![auth.profile.as_str()],
                |r| r.get(0),
            )
            .optional()?;

        if let Some(prev) = prev_seq
            && (roster.roster_seq as i64) <= prev
        {
            return Err(ServerError::Conflict(format!(
                "roster_seq {} must be greater than current {}",
                roster.roster_seq, prev
            )));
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

        // Notify all devices of this profile and its active contacts so they refresh their roster.
        let mut notify_profiles = BTreeSet::new();
        notify_profiles.insert(auth.profile.as_str().to_owned());
        for peer in active_relationships_in_conn(&tx, &auth.profile)?.keys() {
            notify_profiles.insert(peer.as_str().to_owned());
        }
        let notify_devices = active_devices_for_profiles(&tx, &notify_profiles)?;

        tx.commit()?;
        Ok(notify_devices)
    }

    /// Returns the latest signed `DeviceRoster` and active `PrekeyBundle`s for `target_profile`,
    /// atomically popping at most 1 one-time prekey per active device.
    pub fn fetch_profile_devices(
        &self,
        auth: &AuthenticatedDevice,
        target_profile: &ProfileName,
    ) -> Result<DeviceBundlesResponse, ServerError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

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
            let mut bundle: PrekeyBundle =
                serde_json::from_str(&bundle_json).map_err(|e| ServerError::Storage(e.to_string()))?;
            bundle.one_time_prekeys.clear();

            // Pop at most 1 OPK for this device atomically.
            let opk_row: Option<(i64, String)> = tx
                .query_row(
                    "SELECT opk_id, opk_json FROM one_time_prekeys
                     WHERE device_id = ?1 ORDER BY opk_id ASC LIMIT 1",
                    params![dev_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            if let Some((opk_id, opk_json)) = opk_row {
                tx.execute(
                    "DELETE FROM one_time_prekeys WHERE device_id = ?1 AND opk_id = ?2",
                    params![dev_id, opk_id],
                )?;
                let opk: OneTimePrekey = serde_json::from_str(&opk_json)
                    .map_err(|e| ServerError::Storage(e.to_string()))?;
                bundle.one_time_prekeys.push(opk);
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

    /// Read-only contact list query.
    pub fn list_contacts(&self, profile: &ProfileName) -> Result<ContactsResponse, ServerError> {
        let conn = self.connect()?;
        let active = active_relationships_in_conn(&conn, profile)?;
        let mut stmt = conn.prepare(
            "SELECT peer FROM approvals WHERE owner = ?1 ORDER BY peer",
        )?;
        let all_outgoing: Vec<ProfileName> = stmt
            .query_map(params![profile.as_str()], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(ProfileName::parse)
            .collect::<Result<Vec<_>, _>>()?;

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
    ) -> Result<(ContactsResponse, Option<EpochId>, Vec<DeviceId>), ServerError> {
        if profile == peer {
            return Err(ServerError::BadRequest("cannot approve self".into()));
        }
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mutual_epoch = approve_one_direction(&tx, profile, peer)?;
        let mut notify_profiles = BTreeSet::new();
        notify_profiles.insert(profile.as_str().to_owned());
        notify_profiles.insert(peer.as_str().to_owned());
        let notify_devices = active_devices_for_profiles(&tx, &notify_profiles)?;
        tx.commit()?;

        let contacts = self.list_contacts(profile)?;
        Ok((contacts, mutual_epoch, notify_devices))
    }

    pub fn remove_contact(
        &self,
        profile: &ProfileName,
        peer: &ProfileName,
    ) -> Result<(ContactsResponse, Vec<DeviceId>), ServerError> {
        if profile == peer {
            return Err(ServerError::BadRequest("cannot remove self".into()));
        }
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Deactivate any existing DM conversation for this pair.
        let conv_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT conversation_id FROM approvals
                 WHERE (owner = ?1 AND peer = ?2) OR (owner = ?2 AND peer = ?1)",
            )?;
            let rows = stmt.query_map(params![profile.as_str(), peer.as_str()], |r| r.get(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for cid in conv_ids {
            tx.execute(
                "UPDATE conversations SET active = 0 WHERE id = ?1 AND kind = 'dm'",
                params![cid],
            )?;
        }

        tx.execute(
            "DELETE FROM invitations WHERE (sender = ?1 AND recipient = ?2) OR (sender = ?2 AND recipient = ?1)",
            params![profile.as_str(), peer.as_str()],
        )?;
        tx.execute(
            "DELETE FROM approvals WHERE (owner = ?1 AND peer = ?2) OR (owner = ?2 AND peer = ?1)",
            params![profile.as_str(), peer.as_str()],
        )?;

        let mut notify_profiles = BTreeSet::new();
        notify_profiles.insert(profile.as_str().to_owned());
        notify_profiles.insert(peer.as_str().to_owned());
        let notify_devices = active_devices_for_profiles(&tx, &notify_profiles)?;
        tx.commit()?;

        let contacts = self.list_contacts(profile)?;
        Ok((contacts, notify_devices))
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
    /// transaction (no external I/O inside DB locks!). Returns `true` if a mail job was queued.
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

        // Anti-enumeration: silent no-op if unknown or self.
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
            "INSERT INTO mail_jobs(recipient_email, sender_profile, subject, body, status, created_at)
             VALUES(?1, ?2, ?3, ?4, 'pending', ?5)",
            params![email.as_str(), sender.as_str(), subject, body, now],
        )?;

        tx.commit()?;
        Ok(true)
    }

    pub fn redeem_invite(
        &self,
        recipient: &ProfileName,
        token: &str,
    ) -> Result<(AcceptInviteResponse, Vec<DeviceId>), ServerError> {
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

        let sender_str: Option<String> = tx
            .query_row(
                "DELETE FROM invitations
                 WHERE token_hash = ?1 AND recipient = ?2 AND expires_at > ?3
                 RETURNING sender",
                params![token_hash.as_str(), recipient.as_str(), now],
                |r| r.get(0),
            )
            .optional()?;

        let Some(sender_str) = sender_str else {
            return Err(ServerError::Forbidden(
                "invalid or expired invitation for this profile".into(),
            ));
        };
        let peer = ProfileName::parse(sender_str)?;

        // Mutual approval creates fresh epoch & conversation.
        let _ = approve_one_direction(&tx, &peer, recipient)?;
        let epoch = approve_one_direction(&tx, recipient, &peer)?
            .ok_or_else(|| ServerError::Storage("failed to activate mutual epoch".into()))?;

        let active = active_relationships_in_conn(&tx, recipient)?;
        let mut notify_profiles = BTreeSet::new();
        notify_profiles.insert(peer.as_str().to_owned());
        notify_profiles.insert(recipient.as_str().to_owned());
        let notify_devices = active_devices_for_profiles(&tx, &notify_profiles)?;

        tx.commit()?;
        Ok((
            AcceptInviteResponse {
                peer,
                epoch,
                active,
            },
            notify_devices,
        ))
    }

    pub fn list_pending_mail_jobs(&self, limit: i64) -> Result<Vec<MailJob>, ServerError> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT id, recipient_email, sender_profile, subject, body
             FROM mail_jobs
             WHERE status = 'pending' AND attempts < 5
             ORDER BY id ASC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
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

    pub fn mark_mail_job_sent(&self, job_id: i64) -> Result<(), ServerError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE mail_jobs SET status = 'sent', attempts = attempts + 1, last_error = NULL
             WHERE id = ?1",
            params![job_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn mark_mail_job_failed(&self, job_id: i64, err: &str) -> Result<(), ServerError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE mail_jobs SET attempts = attempts + 1, last_error = ?2 WHERE id = ?1",
            params![job_id, err],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all active conversations (DMs & groups) for `profile` (read-only query).
    pub fn list_conversations(
        &self,
        profile: &ProfileName,
    ) -> Result<Vec<ConversationSummaryWire>, ServerError> {
        let conn = self.connect()?;
        let mut out = Vec::new();

        // Active mutual DMs
        let mut dm_stmt = conn.prepare(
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

        // Active Groups (Phase 1G)
        let mut grp_stmt = conn.prepare(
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

        Ok(out)
    }

    /// Creates or updates a group conversation with a signed `GroupRoster` (Phase 1G ready).
    pub fn upsert_group_roster(
        &self,
        auth: &AuthenticatedDevice,
        roster: &GroupRoster,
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

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let prev_json: Option<String> = tx
            .query_row(
                "SELECT group_roster_json FROM conversations WHERE id = ?1 AND kind = 'group'",
                params![roster.group_id.to_string()],
                |r| r.get(0),
            )
            .optional()?
            .flatten();

        if let Some(prev_str) = prev_json {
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
        } else if !roster.admins.contains(&auth.profile) {
            return Err(ServerError::Forbidden(
                "group creator must be listed as an admin".into(),
            ));
        }

        tx.execute(
            "INSERT INTO conversations(id, kind, epoch, group_roster_json, active)
             VALUES(?1, 'group', ?2, ?3, 1)
             ON CONFLICT(id) DO UPDATE SET
               epoch = excluded.epoch,
               group_roster_json = excluded.group_roster_json,
               active = 1",
            params![roster.group_id.to_string(), new_epoch.to_string(), roster_json],
        )?;
        tx.execute(
            "DELETE FROM conversation_members WHERE conversation_id = ?1",
            params![roster.group_id.to_string()],
        )?;
        let mut notify_profiles = BTreeSet::new();
        for member in &roster.members {
            tx.execute(
                "INSERT INTO conversation_members(conversation_id, profile) VALUES(?1, ?2)",
                params![roster.group_id.to_string(), member.as_str()],
            )?;
            notify_profiles.insert(member.as_str().to_owned());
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

    /// Accepts an encrypted message (`POST /v1/messages`) with:
    /// - Idempotent `(sender, id)` check (`409 Conflict` on payload mismatch),
    /// - Active conversation + `epoch` validation (`Cancelled` if relationship removed/stale),
    /// - Atomic `409 StaleDevices` rejection if ANY target device is inactive/revoked,
    /// - Per-profile pending payload quota enforcement.
    pub fn accept_message(
        &self,
        auth: &AuthenticatedDevice,
        req: &SendMessageRequest,
    ) -> Result<AcceptedMessageEffect, ServerError> {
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
        let payload_bytes = req.encrypted_body.len() as i64
            + req
                .wrapped_keys
                .iter()
                .map(|w| w.ciphertext.len() as i64)
                .sum::<i64>();

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. Idempotency check by (sender, id).
        let existing: Option<(String, String, String, String, Option<String>)> = tx
            .query_row(
                "SELECT conversation_id, epoch, kind, body_hash, permit
                 FROM messages WHERE sender = ?1 AND id = ?2",
                params![auth.device_id.to_string(), req.id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        if let Some((old_conv, old_epoch, old_kind, old_hash, old_permit)) = existing {
            if old_conv == req.conversation_id.to_string()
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

        let Some((_conv_kind, active_epoch, is_active)) = conv_row else {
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

        // 3. Atomic StaleDevices check: every target in wrapped_keys MUST be active and belong
        //    to a valid conversation member. If ANY target is revoked/inactive -> 409 StaleDevices!
        let valid_active_devices = active_devices_for_profiles(&tx, &members)?;
        let active_set: BTreeSet<DeviceId> = valid_active_devices.iter().copied().collect();

        let mut revoked_targets = Vec::new();
        for entry in &req.wrapped_keys {
            if entry.target_device == auth.device_id {
                return Err(ServerError::BadRequest(
                    "sender device should not target itself".into(),
                ));
            }
            if !active_set.contains(&entry.target_device) {
                // Distinguish unauthorized foreign device vs revoked member device.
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
            let expected_targets: Vec<DeviceId> = valid_active_devices
                .into_iter()
                .filter(|d| *d != auth.device_id)
                .collect();
            return Err(ServerError::StaleDevices(StaleDevicesError {
                error: "stale_devices".into(),
                revoked: revoked_targets,
                active_devices: expected_targets,
            }));
        }

        // 4. Enforce per-profile pending storage quota.
        let used_bytes: i64 = tx.query_row(
            "SELECT COALESCE(SUM(payload_bytes), 0) FROM messages
             WHERE sender_profile = ?1 AND purged = 0",
            params![auth.profile.as_str()],
            |r| r.get(0),
        )?;
        if used_bytes + payload_bytes > self.profile_quota_bytes {
            return Err(ServerError::PayloadTooLarge(
                "per-profile pending mailbox storage quota exceeded".into(),
            ));
        }

        // 5. Commit message + per-device delivery rows atomically.
        tx.execute(
            "INSERT INTO messages(
                sender, id, sender_profile, suite_id, conversation_id, epoch, kind, permit,
                encrypted_body, body_hash, payload_bytes, created_at, expires_at, purged
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0)",
            params![
                auth.device_id.to_string(),
                req.id.to_string(),
                auth.profile.as_str(),
                req.suite_id.as_u16() as i64,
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

        let mut envelopes_to_push = Vec::with_capacity(req.wrapped_keys.len());
        for entry in &req.wrapped_keys {
            let wrapped_json = serde_json::to_string(entry)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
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
            purge_message_if_terminal(&tx, &sender.to_string(), &message_id.to_string())?;
        }

        let receipt = compute_receipt_status(&tx, sender, message_id)?;
        tx.commit()?;

        Ok(DeliveryUpdateEffect {
            cancelled: false,
            sender_device: Some(sender),
            new_receipt_status: receipt,
        })
    }

    /// Batch read-only receipt query (`POST /v1/receipts`).
    pub fn get_receipts(
        &self,
        auth: &AuthenticatedDevice,
        ids: &[MessageId],
    ) -> Result<Vec<ReceiptItem>, ServerError> {
        let conn = self.connect()?;
        let mut out = Vec::with_capacity(ids.len());
        for &mid in ids {
            if let Some(status) = compute_receipt_status(&conn, auth.device_id, mid)? {
                out.push(ReceiptItem { id: mid, status });
            }
        }
        Ok(out)
    }

    /// Expires undelivered messages past `expires_at` (30-day TTL), purges their encrypted
    /// payloads immediately, and prunes expired tombstones older than `expires_at + 7 days`.
    /// Takes `now` explicitly so tests can verify 30-day expiry deterministically without sleeping!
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
                "UPDATE messages SET encrypted_body = NULL, payload_bytes = 0, purged = 1
                 WHERE sender = ?1 AND id = ?2",
                params![sender, mid],
            )?;
        }

        // Prune tombstones past 7-day retention window after expiry.
        let tombstone_cutoff = now - TOMBSTONE_RETENTION_SECS;
        tx.execute(
            "DELETE FROM deliveries
             WHERE (sender, id) IN (
                 SELECT sender, id FROM messages WHERE purged = 1 AND expires_at <= ?1
             )",
            params![tombstone_cutoff],
        )?;
        let pruned_count = tx.execute(
            "DELETE FROM messages WHERE purged = 1 AND expires_at <= ?1",
            params![tombstone_cutoff],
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

    for opk in opks {
        let opk_json =
            serde_json::to_string(&opk).map_err(|e| ServerError::BadRequest(e.to_string()))?;
        tx.execute(
            "INSERT OR IGNORE INTO one_time_prekeys(device_id, opk_id, opk_json)
             VALUES(?1, ?2, ?3)",
            params![bundle.device_id.to_string(), opk.opk_id as i64, opk_json],
        )?;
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

fn active_devices_for_profiles(
    conn: &Connection,
    profiles: &BTreeSet<String>,
) -> Result<Vec<DeviceId>, ServerError> {
    let mut devices = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT id FROM devices WHERE profile = ?1 AND active = 1 ORDER BY id",
    )?;
    for p in profiles {
        let rows = stmt.query_map(params![p], |r| r.get::<_, String>(0))?;
        for r in rows {
            let id_str = r?;
            devices.push(
                id_str
                    .parse()
                    .map_err(|_| ServerError::Storage("corrupt device UUID".into()))?,
            );
        }
    }
    Ok(devices)
}

fn purge_message_if_terminal(
    tx: &Transaction<'_>,
    sender: &str,
    mid: &str,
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
            "UPDATE messages SET encrypted_body = NULL, payload_bytes = 0, purged = 1
             WHERE sender = ?1 AND id = ?2",
            params![sender, mid],
        )?;
        tx.execute(
            "UPDATE deliveries SET wrapped_key_json = NULL WHERE sender = ?1 AND id = ?2",
            params![sender, mid],
        )?;
    }
    Ok(())
}

fn compute_receipt_status(
    conn: &Connection,
    sender: DeviceId,
    mid: MessageId,
) -> Result<Option<DeliveryStatus>, ServerError> {
    let msg_row: Option<(String, String, i64, String)> = conn
        .query_row(
            "SELECT m.conversation_id, m.epoch, c.active, c.epoch
             FROM messages m
             JOIN conversations c ON c.id = m.conversation_id
             WHERE m.sender = ?1 AND m.id = ?2",
            params![sender.to_string(), mid.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;

    let Some((_conv_id, msg_epoch, conv_active, cur_epoch)) = msg_row else {
        return Ok(None);
    };

    // Evaluate receipt strictly across non-self-sync recipient deliveries.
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
    if !rows.is_empty() && rows.iter().all(|(_, _, _, exp)| *exp == 1) {
        return Ok(Some(DeliveryStatus::Expired));
    }
    let non_revoked: Vec<_> = rows.iter().filter(|(_, _, rev, _)| *rev == 0).collect();
    if !non_revoked.is_empty() && non_revoked.iter().all(|(_, rej, _, _)| *rej == 1) {
        return Ok(Some(DeliveryStatus::Rejected));
    }
    if !rows.is_empty() && non_revoked.is_empty() {
        // Every recipient device was revoked before fetching.
        return Ok(Some(DeliveryStatus::Cancelled));
    }
    Ok(Some(DeliveryStatus::Sent))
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
