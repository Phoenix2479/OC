use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use oc_crypto::RatchetSession;
use oc_proto::{
    Address, ConversationId, ConversationKind, ConversationSummaryWire, ConversationView,
    DeliveryStatus, DeviceId, EmailAddress, EpochId, GroupRoster, InboxEnvelope, MailboxId,
    MediaAttachmentMeta, MediaPermitWire, MessageId, MessageKind, MessageView, PermitId,
    ProfileName, RosterDeviceEntry, SendMessageRequest, Sha256Hex,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

#[derive(Debug, Clone)]
pub struct AccountRow {
    pub mailbox_id: MailboxId,
    pub profile: ProfileName,
    pub device_id: DeviceId,
    pub mailbox_url: String,
    /// `Some(pin)` = direct pinned TLS 1.3; `None` = public WebPKI HTTPS (`"webpki"` in SQLite).
    pub server_cert_pin: Option<Sha256Hex>,
    pub own_email: Option<EmailAddress>,
}

#[derive(Debug, Clone)]
pub struct LocalConversation {
    pub mailbox_id: MailboxId,
    pub conversation_id: ConversationId,
    pub kind: ConversationKind,
    pub title: String,
    pub members: Vec<ProfileName>,
    pub peer: Option<ProfileName>,
    pub epoch: EpochId,
    pub active: bool,
    pub unread_count: u64,
    pub group_roster: Option<GroupRoster>,
}

#[derive(Debug, Clone)]
pub struct OutboxRow {
    pub id: MessageId,
    pub mailbox_id: MailboxId,
    pub conversation_id: ConversationId,
    pub epoch: EpochId,
    pub kind: MessageKind,
    pub plaintext_body: String,
    pub reply_to: Option<MessageId>,
    pub send_request: SendMessageRequest,
    pub status: DeliveryStatus,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct PendingDraftRow {
    pub id: MessageId,
    pub mailbox_id: MailboxId,
    pub conversation_id: ConversationId,
    pub epoch: EpochId,
    pub kind: MessageKind,
    pub plaintext_body: String,
    pub reply_to: Option<MessageId>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct TrustedRosterRecord {
    pub roster_seq: u64,
    pub active_devices: BTreeMap<DeviceId, RosterDeviceEntry>,
}

#[derive(Debug, Clone)]
pub struct DeviceAlertRow {
    pub profile: ProfileName,
    pub device_id: DeviceId,
    pub ik_sign_pub: String,
    pub ik_dh_pub: String,
    pub fingerprint: Sha256Hex,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct MediaAttachmentRow {
    pub message_id: MessageId,
    pub mailbox_id: MailboxId,
    pub conversation_id: ConversationId,
    pub permit_id: PermitId,
    pub kind: MessageKind,
    pub meta: MediaAttachmentMeta,
    pub local_path: Option<String>,
}

/// Locally trusted record of a directional media permit that THIS device explicitly granted.
/// Used on receive so a compromised server or lying sender can never bypass recipient consent.
#[derive(Debug, Clone)]
pub struct LocalGrantedPermit {
    pub permit_id: PermitId,
    pub epoch: EpochId,
    pub allow_file: bool,
    pub allow_voice: bool,
    pub online_only: bool,
    pub max_bytes: Option<u64>,
}

/// Local SQLite WAL store owned by `ocd`, namespaced by `mailbox_id`.
///
/// Guarantees single-transaction atomicity between Double Ratchet state transitions and
/// `outbox` / `messages` mutations so process crashes can never desync ratchet state.
pub struct LocalStore {
    db_path: PathBuf,
}

impl LocalStore {
    pub fn open(db_path: impl Into<PathBuf>) -> anyhow::Result<Self> {
        let store = Self {
            db_path: db_path.into(),
        };
        store.initialize()?;
        Ok(store)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn connect(&self) -> anyhow::Result<Connection> {
        let conn = Connection::open(&self.db_path)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Ok(conn)
    }

    fn initialize(&self) -> anyhow::Result<()> {
        if let Some(parent) = self.db_path.parent() {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        let conn = self.connect()?;
        if self.db_path.is_file() {
            let _ = std::fs::set_permissions(&self.db_path, std::fs::Permissions::from_mode(0o600));
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS accounts (
                mailbox_id TEXT PRIMARY KEY,
                profile TEXT NOT NULL,
                device_id TEXT NOT NULL,
                mailbox_url TEXT NOT NULL,
                server_cert_pin TEXT NOT NULL,
                own_email TEXT
            );

            CREATE TABLE IF NOT EXISTS trusted_rosters (
                mailbox_id TEXT NOT NULL,
                profile TEXT NOT NULL,
                roster_seq INTEGER NOT NULL DEFAULT 0,
                active_devices_json TEXT NOT NULL,
                PRIMARY KEY(mailbox_id, profile)
            );

            CREATE TABLE IF NOT EXISTS device_alerts (
                mailbox_id TEXT NOT NULL,
                profile TEXT NOT NULL,
                device_id TEXT NOT NULL,
                ik_sign_pub TEXT NOT NULL,
                ik_dh_pub TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                reason TEXT NOT NULL,
                PRIMARY KEY(mailbox_id, profile, device_id)
            );

            CREATE TABLE IF NOT EXISTS contact_emails (
                mailbox_id TEXT NOT NULL,
                peer TEXT NOT NULL,
                email TEXT NOT NULL,
                PRIMARY KEY(mailbox_id, peer)
            );

            CREATE TABLE IF NOT EXISTS conversations (
                mailbox_id TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                members_json TEXT NOT NULL,
                peer TEXT,
                epoch TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                unread_count INTEGER NOT NULL DEFAULT 0,
                group_roster_json TEXT,
                PRIMARY KEY(mailbox_id, conversation_id)
            );

            CREATE TABLE IF NOT EXISTS sessions (
                mailbox_id TEXT NOT NULL,
                remote_device TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                epoch TEXT NOT NULL,
                session_json TEXT NOT NULL,
                PRIMARY KEY(mailbox_id, remote_device, conversation_id, epoch)
            );

            CREATE TABLE IF NOT EXISTS outbox (
                id TEXT PRIMARY KEY,
                mailbox_id TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                epoch TEXT NOT NULL,
                kind TEXT NOT NULL,
                plaintext_body TEXT NOT NULL,
                reply_to TEXT,
                send_request_json TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_id TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                id TEXT NOT NULL,
                sender TEXT NOT NULL,
                outgoing INTEGER NOT NULL,
                kind TEXT NOT NULL,
                body TEXT NOT NULL,
                status TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                reply_to TEXT,
                UNIQUE(mailbox_id, conversation_id, id)
            );
            CREATE INDEX IF NOT EXISTS idx_messages_conv_seq
                ON messages(mailbox_id, conversation_id, seq);

            CREATE TABLE IF NOT EXISTS quarantined (
                mailbox_id TEXT NOT NULL,
                sender_device TEXT NOT NULL,
                message_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                PRIMARY KEY(mailbox_id, sender_device, message_id)
            );

            CREATE TABLE IF NOT EXISTS pending_envelopes (
                mailbox_id TEXT NOT NULL,
                sender_device TEXT NOT NULL,
                message_id TEXT NOT NULL,
                sender_profile TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                PRIMARY KEY(mailbox_id, sender_device, message_id)
            );

            CREATE TABLE IF NOT EXISTS revoked_epochs (
                mailbox_id TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                epoch TEXT NOT NULL,
                PRIMARY KEY(mailbox_id, conversation_id, epoch)
            );

            CREATE TABLE IF NOT EXISTS pending_drafts (
                id TEXT PRIMARY KEY,
                mailbox_id TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                epoch TEXT NOT NULL,
                kind TEXT NOT NULL,
                plaintext_body TEXT NOT NULL,
                reply_to TEXT,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS media_attachments (
                mailbox_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                conversation_id TEXT NOT NULL,
                permit_id TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'file',
                meta_json TEXT NOT NULL,
                local_path TEXT,
                PRIMARY KEY(mailbox_id, message_id)
            );

            CREATE TABLE IF NOT EXISTS local_granted_permits (
                mailbox_id TEXT NOT NULL,
                sender TEXT NOT NULL,
                permit_id TEXT NOT NULL,
                epoch TEXT NOT NULL,
                allow_file INTEGER NOT NULL,
                allow_voice INTEGER NOT NULL,
                online_only INTEGER NOT NULL DEFAULT 0,
                max_bytes INTEGER,
                PRIMARY KEY(mailbox_id, sender)
            );

            CREATE TABLE IF NOT EXISTS revoked_media_permits (
                mailbox_id TEXT NOT NULL,
                permit_id TEXT NOT NULL,
                sender TEXT NOT NULL,
                revoked_at INTEGER NOT NULL,
                PRIMARY KEY(mailbox_id, permit_id)
            );
            ",
        )?;
        migrate_composite_keys_if_needed(&conn)?;
        Ok(())
    }

    pub fn upsert_account(&self, acct: &AccountRow) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pin_str = acct
            .server_cert_pin
            .as_ref()
            .map(|p| p.as_str())
            .unwrap_or("webpki");
        tx.execute(
            "INSERT INTO accounts(mailbox_id, profile, device_id, mailbox_url, server_cert_pin, own_email)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(mailbox_id) DO UPDATE SET
               profile = excluded.profile,
               device_id = excluded.device_id,
               mailbox_url = excluded.mailbox_url,
               server_cert_pin = excluded.server_cert_pin,
               own_email = COALESCE(excluded.own_email, accounts.own_email)",
            params![
                acct.mailbox_id.as_str(),
                acct.profile.as_str(),
                acct.device_id.to_string(),
                &acct.mailbox_url,
                pin_str,
                acct.own_email.as_ref().map(|e| e.as_str())
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_account(&self, mailbox_id: &MailboxId) -> anyhow::Result<Option<AccountRow>> {
        let conn = self.connect()?;
        let row: Option<(String, String, String, String, String, Option<String>)> = conn
            .query_row(
                "SELECT mailbox_id, profile, device_id, mailbox_url, server_cert_pin, own_email
                 FROM accounts WHERE mailbox_id = ?1",
                params![mailbox_id.as_str()],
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

        row.map(|(mid, prof, dev, url, pin, email)| {
            let parsed_pin = if pin == "webpki" {
                None
            } else {
                Some(Sha256Hex::parse(&pin)?)
            };
            Ok(AccountRow {
                mailbox_id: MailboxId::parse(mid)?,
                profile: ProfileName::parse(prof)?,
                device_id: dev.parse()?,
                mailbox_url: url,
                server_cert_pin: parsed_pin,
                own_email: email.map(|e| EmailAddress::parse(&e)).transpose()?,
            })
        })
        .transpose()
    }

    pub fn list_accounts(&self) -> anyhow::Result<Vec<AccountRow>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT mailbox_id, profile, device_id, mailbox_url, server_cert_pin, own_email
             FROM accounts
             ORDER BY CASE WHEN mailbox_id = 'primary' THEN 0 ELSE 1 END, mailbox_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (mid, prof, dev, url, pin, email) = row?;
            let parsed_pin = if pin == "webpki" {
                None
            } else {
                Some(Sha256Hex::parse(&pin)?)
            };
            out.push(AccountRow {
                mailbox_id: MailboxId::parse(mid)?,
                profile: ProfileName::parse(prof)?,
                device_id: dev.parse()?,
                mailbox_url: url,
                server_cert_pin: parsed_pin,
                own_email: email.map(|e| EmailAddress::parse(&e)).transpose()?,
            });
        }
        Ok(out)
    }

    pub fn get_trusted_roster(
        &self,
        mailbox_id: &MailboxId,
        profile: &ProfileName,
    ) -> anyhow::Result<TrustedRosterRecord> {
        let conn = self.connect()?;
        let row: Option<(i64, String)> = conn
            .query_row(
                "SELECT roster_seq, active_devices_json FROM trusted_rosters
                 WHERE mailbox_id = ?1 AND profile = ?2",
                params![mailbox_id.as_str(), profile.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((seq, json)) => {
                let entries: Vec<RosterDeviceEntry> = serde_json::from_str(&json)?;
                let mut map = BTreeMap::new();
                for e in entries {
                    map.insert(e.device_id, e);
                }
                Ok(TrustedRosterRecord {
                    roster_seq: seq as u64,
                    active_devices: map,
                })
            }
            None => Ok(TrustedRosterRecord {
                roster_seq: 0,
                active_devices: BTreeMap::new(),
            }),
        }
    }

    pub fn save_trusted_roster(
        &self,
        mailbox_id: &MailboxId,
        profile: &ProfileName,
        roster_seq: u64,
        active_devices: &BTreeMap<DeviceId, RosterDeviceEntry>,
    ) -> anyhow::Result<()> {
        let entries: Vec<&RosterDeviceEntry> = active_devices.values().collect();
        let json = serde_json::to_string(&entries)?;
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO trusted_rosters(mailbox_id, profile, roster_seq, active_devices_json)
             VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(mailbox_id, profile) DO UPDATE SET
               roster_seq = excluded.roster_seq,
               active_devices_json = excluded.active_devices_json",
            params![mailbox_id.as_str(), profile.as_str(), roster_seq as i64, json],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn pin_trusted_device(
        &self,
        mailbox_id: &MailboxId,
        profile: &ProfileName,
        entry: RosterDeviceEntry,
    ) -> anyhow::Result<()> {
        let mut rec = self.get_trusted_roster(mailbox_id, profile)?;
        let dev_id = entry.device_id;
        rec.active_devices.insert(dev_id, entry);
        self.save_trusted_roster(mailbox_id, profile, rec.roster_seq, &rec.active_devices)?;
        // Clear any pending alert for this device.
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM device_alerts WHERE mailbox_id = ?1 AND profile = ?2 AND device_id = ?3",
            params![mailbox_id.as_str(), profile.as_str(), dev_id.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn record_device_alert(
        &self,
        mailbox_id: &MailboxId,
        alert: &DeviceAlertRow,
    ) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO device_alerts(mailbox_id, profile, device_id, ik_sign_pub, ik_dh_pub, fingerprint, reason)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(mailbox_id, profile, device_id) DO UPDATE SET
               ik_sign_pub = excluded.ik_sign_pub,
               ik_dh_pub = excluded.ik_dh_pub,
               fingerprint = excluded.fingerprint,
               reason = excluded.reason",
            params![
                mailbox_id.as_str(),
                alert.profile.as_str(),
                alert.device_id.to_string(),
                &alert.ik_sign_pub,
                &alert.ik_dh_pub,
                alert.fingerprint.as_str(),
                &alert.reason
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_device_alerts(
        &self,
        mailbox_id: &MailboxId,
    ) -> anyhow::Result<Vec<DeviceAlertRow>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT profile, device_id, ik_sign_pub, ik_dh_pub, fingerprint, reason
             FROM device_alerts WHERE mailbox_id = ?1 ORDER BY profile, device_id",
        )?;
        let rows = stmt.query_map(params![mailbox_id.as_str()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (p, d, sign, dh, fp, reason) = row?;
            out.push(DeviceAlertRow {
                profile: ProfileName::parse(p)?,
                device_id: d.parse()?,
                ik_sign_pub: sign,
                ik_dh_pub: dh,
                fingerprint: Sha256Hex::parse(&fp)?,
                reason,
            });
        }
        Ok(out)
    }

    pub fn set_contact_email(
        &self,
        mailbox_id: &MailboxId,
        peer: &ProfileName,
        email: &EmailAddress,
    ) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO contact_emails(mailbox_id, peer, email) VALUES(?1, ?2, ?3)
             ON CONFLICT(mailbox_id, peer) DO UPDATE SET email = excluded.email",
            params![mailbox_id.as_str(), peer.as_str(), email.as_str()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_contact_email(
        &self,
        mailbox_id: &MailboxId,
        peer: &ProfileName,
    ) -> anyhow::Result<Option<EmailAddress>> {
        let conn = self.connect()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT email FROM contact_emails WHERE mailbox_id = ?1 AND peer = ?2",
                params![mailbox_id.as_str(), peer.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        raw.map(|s| EmailAddress::parse(&s)).transpose().map_err(Into::into)
    }

    /// Synchronizes server-reported active conversations into the local `conversations` table,
    /// deactivating conversations that are no longer active on the server.
    pub fn sync_conversations(
        &self,
        mailbox_id: &MailboxId,
        own_profile: &ProfileName,
        server_convs: &[ConversationSummaryWire],
    ) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let active_ids: Vec<String> = server_convs
            .iter()
            .map(|c| c.conversation_id.to_string())
            .collect();

        // Mark conversations not in the active list as inactive.
        let existing: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT conversation_id FROM conversations WHERE mailbox_id = ?1 AND active = 1",
            )?;
            let rows = stmt.query_map(params![mailbox_id.as_str()], |r| r.get(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for cid in existing {
            if !active_ids.contains(&cid) {
                tx.execute(
                    "UPDATE conversations SET active = 0
                     WHERE mailbox_id = ?1 AND conversation_id = ?2",
                    params![mailbox_id.as_str(), cid],
                )?;
            }
        }

        for conv in server_convs {
            // Never allow a lagging or rogue server to resurrect an epoch the user revoked locally!
            let epoch_revoked: bool = tx
                .query_row(
                    "SELECT 1 FROM revoked_epochs
                     WHERE mailbox_id = ?1 AND conversation_id = ?2 AND epoch = ?3",
                    params![
                        mailbox_id.as_str(),
                        conv.conversation_id.to_string(),
                        conv.epoch.to_string()
                    ],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            if epoch_revoked {
                continue;
            }

            // If this conversation rotated to a newer epoch, permanently record the old epoch as revoked.
            if let Some(prev_epoch) = tx
                .query_row(
                    "SELECT epoch FROM conversations WHERE mailbox_id = ?1 AND conversation_id = ?2",
                    params![mailbox_id.as_str(), conv.conversation_id.to_string()],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                && prev_epoch != conv.epoch.to_string()
            {
                tx.execute(
                    "INSERT OR IGNORE INTO revoked_epochs(mailbox_id, conversation_id, epoch)
                     VALUES(?1, ?2, ?3)",
                    params![
                        mailbox_id.as_str(),
                        conv.conversation_id.to_string(),
                        prev_epoch
                    ],
                )?;
            }

            let (kind_str, title, members, peer_str, group_json) = match conv.kind {
                ConversationKind::Dm => {
                    let peer = conv
                        .peer
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("DM summary missing peer"))?;
                    let members = vec![own_profile.clone(), peer.clone()];
                    (
                        "dm",
                        peer.as_str().to_owned(),
                        members,
                        Some(peer.as_str().to_owned()),
                        None,
                    )
                }
                ConversationKind::Group => {
                    let roster = conv
                        .group_roster
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("group summary missing group_roster"))?;
                    (
                        "group",
                        roster.name.clone(),
                        roster.members.clone(),
                        None,
                        Some(serde_json::to_string(roster)?),
                    )
                }
            };
            let members_json = serde_json::to_string(&members)?;
            tx.execute(
                "INSERT INTO conversations(
                    mailbox_id, conversation_id, kind, title, members_json, peer, epoch, active, group_roster_json
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)
                 ON CONFLICT(mailbox_id, conversation_id) DO UPDATE SET
                    title = excluded.title,
                    members_json = excluded.members_json,
                    peer = excluded.peer,
                    epoch = excluded.epoch,
                    active = 1,
                    group_roster_json = excluded.group_roster_json",
                params![
                    mailbox_id.as_str(),
                    conv.conversation_id.to_string(),
                    kind_str,
                    title,
                    members_json,
                    peer_str,
                    conv.epoch.to_string(),
                    group_json
                ],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Persists the user's local contact-removal decision immediately: marks every DM with `peer`
    /// inactive, records its `(conversation_id, epoch)` in `revoked_epochs` so delayed or replayed
    /// messages from that relationship can NEVER be committed (even after re-approval), deletes
    /// sessions for those revoked epochs, and cancels any queued drafts/outbox items.
    pub fn mark_peer_removed_locally(
        &self,
        mailbox_id: &MailboxId,
        peer: &ProfileName,
    ) -> anyhow::Result<Vec<(ConversationId, MessageId)>> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let dms: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT conversation_id, epoch FROM conversations
                 WHERE mailbox_id = ?1 AND kind = 'dm' AND peer = ?2",
            )?;
            let rows = stmt.query_map(params![mailbox_id.as_str(), peer.as_str()], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut cancelled_msgs = Vec::new();
        for (cid, ep) in &dms {
            tx.execute(
                "INSERT OR IGNORE INTO revoked_epochs(mailbox_id, conversation_id, epoch)
                 VALUES(?1, ?2, ?3)",
                params![mailbox_id.as_str(), cid, ep],
            )?;
            tx.execute(
                "UPDATE conversations SET active = 0 WHERE mailbox_id = ?1 AND conversation_id = ?2",
                params![mailbox_id.as_str(), cid],
            )?;
            tx.execute(
                "DELETE FROM sessions
                 WHERE mailbox_id = ?1 AND conversation_id = ?2 AND epoch = ?3",
                params![mailbox_id.as_str(), cid, ep],
            )?;

            let outbox_ids: Vec<String> = {
                let mut stmt = tx.prepare(
                    "SELECT id FROM outbox
                     WHERE mailbox_id = ?1 AND conversation_id = ?2 AND status = 'queued'",
                )?;
                let rows = stmt.query_map(params![mailbox_id.as_str(), cid], |r| r.get(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            let draft_ids: Vec<String> = {
                let mut stmt = tx.prepare(
                    "SELECT id FROM pending_drafts
                     WHERE mailbox_id = ?1 AND conversation_id = ?2",
                )?;
                let rows = stmt.query_map(params![mailbox_id.as_str(), cid], |r| r.get(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            tx.execute(
                "DELETE FROM outbox WHERE mailbox_id = ?1 AND conversation_id = ?2 AND status = 'queued'",
                params![mailbox_id.as_str(), cid],
            )?;
            tx.execute(
                "DELETE FROM pending_drafts WHERE mailbox_id = ?1 AND conversation_id = ?2",
                params![mailbox_id.as_str(), cid],
            )?;

            if let Ok(parsed_cid) = cid.parse::<ConversationId>() {
                for mid in outbox_ids.into_iter().chain(draft_ids) {
                    tx.execute(
                        "UPDATE messages SET status = 'cancelled' WHERE id = ?1 AND outgoing = 1",
                        params![mid],
                    )?;
                    if let Ok(parsed_mid) = mid.parse::<MessageId>() {
                        cancelled_msgs.push((parsed_cid, parsed_mid));
                    }
                }
            }
        }

        tx.execute(
            "DELETE FROM local_granted_permits WHERE mailbox_id = ?1 AND sender = ?2",
            params![mailbox_id.as_str(), peer.as_str()],
        )?;

        tx.commit()?;
        Ok(cancelled_msgs)
    }

    pub fn save_local_granted_permit(
        &self,
        mailbox_id: &MailboxId,
        permit: &MediaPermitWire,
    ) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Durable replay defense: NEVER re-accept a permit_id that was explicitly revoked
        // or superseded on this device (or via a verified signed revocation from a sibling device).
        let is_revoked: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM revoked_media_permits WHERE mailbox_id = ?1 AND permit_id = ?2",
                params![mailbox_id.as_str(), permit.permit_id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        if is_revoked.is_some() {
            anyhow::bail!(
                "refusing to accept previously revoked media permit {}",
                permit.permit_id
            );
        }

        // If a newer permit supersedes a different existing permit for `(mailbox_id, sender)`,
        // tombstone the old permit_id immediately so it can never be replayed later!
        if let Some(old_pid) = tx
            .query_row(
                "SELECT permit_id FROM local_granted_permits WHERE mailbox_id = ?1 AND sender = ?2",
                params![mailbox_id.as_str(), permit.sender.as_str()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            && old_pid != permit.permit_id.to_string()
        {
            tx.execute(
                "INSERT OR IGNORE INTO revoked_media_permits(mailbox_id, permit_id, sender, revoked_at)
                 VALUES(?1, ?2, ?3, ?4)",
                params![
                    mailbox_id.as_str(),
                    old_pid,
                    permit.sender.as_str(),
                    permit.created_at
                ],
            )?;
        }

        tx.execute(
            "INSERT INTO local_granted_permits(
                mailbox_id, sender, permit_id, epoch, allow_file, allow_voice, online_only, max_bytes
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(mailbox_id, sender) DO UPDATE SET
               permit_id = excluded.permit_id,
               epoch = excluded.epoch,
               allow_file = excluded.allow_file,
               allow_voice = excluded.allow_voice,
               online_only = excluded.online_only,
               max_bytes = excluded.max_bytes",
            params![
                mailbox_id.as_str(),
                permit.sender.as_str(),
                permit.permit_id.to_string(),
                permit.epoch.to_string(),
                i64::from(permit.allow_file),
                i64::from(permit.allow_voice),
                i64::from(permit.online_only),
                permit.max_bytes.map(|v| v as i64)
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Durably tombstones any currently granted permit for `(mailbox_id, sender)` in
    /// `revoked_media_permits` and deletes it from `local_granted_permits`, returning the
    /// revoked permit so the caller can sign and publish a revocation record.
    pub fn revoke_local_granted_permit(
        &self,
        mailbox_id: &MailboxId,
        sender: &ProfileName,
        revoked_at: i64,
    ) -> anyhow::Result<Option<LocalGrantedPermit>> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, String, i64, i64, i64, Option<i64>)> = tx
            .query_row(
                "SELECT permit_id, epoch, allow_file, allow_voice, online_only, max_bytes
                 FROM local_granted_permits WHERE mailbox_id = ?1 AND sender = ?2",
                params![mailbox_id.as_str(), sender.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        let parsed = existing
            .map(|(pid, ep, af, av, oo, mb)| -> anyhow::Result<LocalGrantedPermit> {
                Ok(LocalGrantedPermit {
                    permit_id: pid.parse()?,
                    epoch: ep.parse()?,
                    allow_file: af != 0,
                    allow_voice: av != 0,
                    online_only: oo != 0,
                    max_bytes: mb.map(|v| v.max(0) as u64),
                })
            })
            .transpose()?;
        if let Some(ref p) = parsed {
            tx.execute(
                "INSERT OR IGNORE INTO revoked_media_permits(mailbox_id, permit_id, sender, revoked_at)
                 VALUES(?1, ?2, ?3, ?4)",
                params![
                    mailbox_id.as_str(),
                    p.permit_id.to_string(),
                    sender.as_str(),
                    revoked_at
                ],
            )?;
        }
        tx.execute(
            "DELETE FROM local_granted_permits WHERE mailbox_id = ?1 AND sender = ?2",
            params![mailbox_id.as_str(), sender.as_str()],
        )?;
        tx.commit()?;
        Ok(parsed)
    }

    /// Durably records `permit_id` as revoked and removes it from `local_granted_permits` if cached.
    pub fn record_revoked_permit(
        &self,
        mailbox_id: &MailboxId,
        permit_id: PermitId,
        sender: &ProfileName,
        revoked_at: i64,
    ) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO revoked_media_permits(mailbox_id, permit_id, sender, revoked_at)
             VALUES(?1, ?2, ?3, ?4)",
            params![
                mailbox_id.as_str(),
                permit_id.to_string(),
                sender.as_str(),
                revoked_at
            ],
        )?;
        tx.execute(
            "DELETE FROM local_granted_permits WHERE mailbox_id = ?1 AND permit_id = ?2",
            params![mailbox_id.as_str(), permit_id.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn is_permit_revoked(
        &self,
        mailbox_id: &MailboxId,
        permit_id: PermitId,
    ) -> anyhow::Result<bool> {
        let conn = self.connect()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM revoked_media_permits WHERE mailbox_id = ?1 AND permit_id = ?2",
                params![mailbox_id.as_str(), permit_id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn list_local_granted_permits(
        &self,
        mailbox_id: &MailboxId,
    ) -> anyhow::Result<Vec<(ProfileName, LocalGrantedPermit)>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT sender, permit_id, epoch, allow_file, allow_voice, online_only, max_bytes
             FROM local_granted_permits WHERE mailbox_id = ?1",
        )?;
        let rows = stmt.query_map(params![mailbox_id.as_str()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<i64>>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (sender_s, pid, ep, af, av, oo, mb) = row?;
            out.push((
                ProfileName::parse(sender_s)?,
                LocalGrantedPermit {
                    permit_id: pid.parse()?,
                    epoch: ep.parse()?,
                    allow_file: af != 0,
                    allow_voice: av != 0,
                    online_only: oo != 0,
                    max_bytes: mb.map(|v| v.max(0) as u64),
                },
            ));
        }
        Ok(out)
    }

    pub fn delete_local_granted_permit(
        &self,
        mailbox_id: &MailboxId,
        sender: &ProfileName,
    ) -> anyhow::Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let _ = self.revoke_local_granted_permit(mailbox_id, sender, now)?;
        Ok(())
    }

    pub fn get_local_granted_permit(
        &self,
        mailbox_id: &MailboxId,
        sender: &ProfileName,
    ) -> anyhow::Result<Option<LocalGrantedPermit>> {
        let conn = self.connect()?;
        let row: Option<(String, String, i64, i64, i64, Option<i64>)> = conn
            .query_row(
                "SELECT permit_id, epoch, allow_file, allow_voice, online_only, max_bytes
                 FROM local_granted_permits WHERE mailbox_id = ?1 AND sender = ?2",
                params![mailbox_id.as_str(), sender.as_str()],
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
        row.map(|(pid, ep, af, av, oo, mb)| {
            Ok(LocalGrantedPermit {
                permit_id: pid.parse()?,
                epoch: ep.parse()?,
                allow_file: af != 0,
                allow_voice: av != 0,
                online_only: oo != 0,
                max_bytes: mb.map(|v| v.max(0) as u64),
            })
        })
        .transpose()
    }

    pub fn is_epoch_revoked(
        &self,
        mailbox_id: &MailboxId,
        conversation_id: ConversationId,
        epoch: EpochId,
    ) -> anyhow::Result<bool> {
        let conn = self.connect()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM revoked_epochs
                 WHERE mailbox_id = ?1 AND conversation_id = ?2 AND epoch = ?3",
                params![
                    mailbox_id.as_str(),
                    conversation_id.to_string(),
                    epoch.to_string()
                ],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Returns `true` iff `(conversation_id, epoch)` is NOT locally revoked AND matches a
    /// currently `active = 1` local conversation with that exact `epoch`.
    pub fn is_epoch_active_for_inbox(
        &self,
        mailbox_id: &MailboxId,
        conversation_id: ConversationId,
        epoch: EpochId,
    ) -> anyhow::Result<bool> {
        let conn = self.connect()?;
        let revoked: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM revoked_epochs
                 WHERE mailbox_id = ?1 AND conversation_id = ?2 AND epoch = ?3",
                params![
                    mailbox_id.as_str(),
                    conversation_id.to_string(),
                    epoch.to_string()
                ],
                |r| r.get(0),
            )
            .optional()?;
        if revoked.is_some() {
            return Ok(false);
        }
        let active_match: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM conversations
                 WHERE mailbox_id = ?1 AND conversation_id = ?2 AND active = 1 AND epoch = ?3",
                params![
                    mailbox_id.as_str(),
                    conversation_id.to_string(),
                    epoch.to_string()
                ],
                |r| r.get(0),
            )
            .optional()?;
        Ok(active_match.is_some())
    }

    pub fn delete_sessions_for_device(
        &self,
        mailbox_id: &MailboxId,
        remote_device: DeviceId,
    ) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM sessions WHERE mailbox_id = ?1 AND remote_device = ?2",
            params![mailbox_id.as_str(), remote_device.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_conversation_in(
        &self,
        mailbox_id: &MailboxId,
        conversation_id: ConversationId,
    ) -> anyhow::Result<Option<LocalConversation>> {
        let conn = self.connect()?;
        let row: Option<(
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            String,
            i64,
            i64,
            Option<String>,
        )> = conn
            .query_row(
                "SELECT mailbox_id, conversation_id, kind, title, members_json, peer, epoch,
                        active, unread_count, group_roster_json
                 FROM conversations WHERE mailbox_id = ?1 AND conversation_id = ?2",
                params![mailbox_id.as_str(), conversation_id.to_string()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                    ))
                },
            )
            .optional()?;

        row.map(parse_local_conversation).transpose()
    }

    pub fn find_conversations_by_id(
        &self,
        conversation_id: ConversationId,
    ) -> anyhow::Result<Vec<LocalConversation>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT mailbox_id, conversation_id, kind, title, members_json, peer, epoch,
                    active, unread_count, group_roster_json
             FROM conversations WHERE conversation_id = ?1",
        )?;
        let rows = stmt.query_map(params![conversation_id.to_string()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, Option<String>>(9)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(parse_local_conversation(row?)?);
        }
        Ok(out)
    }

    pub fn get_conversation(
        &self,
        conversation_id: ConversationId,
    ) -> anyhow::Result<Option<LocalConversation>> {
        Ok(self.find_conversations_by_id(conversation_id)?.into_iter().next())
    }

    pub fn list_conversation_views(&self) -> anyhow::Result<Vec<ConversationView>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT c.mailbox_id, c.conversation_id, c.kind, c.title, c.members_json, c.peer,
                    c.epoch, c.active, c.unread_count, c.group_roster_json,
                    (SELECT m.body FROM messages m WHERE m.mailbox_id = c.mailbox_id AND m.conversation_id = c.conversation_id ORDER BY m.seq DESC LIMIT 1),
                    (SELECT m.timestamp_ms FROM messages m WHERE m.mailbox_id = c.mailbox_id AND m.conversation_id = c.conversation_id ORDER BY m.seq DESC LIMIT 1)
             FROM conversations c
             ORDER BY c.active DESC, COALESCE((SELECT m.timestamp_ms FROM messages m WHERE m.mailbox_id = c.mailbox_id AND m.conversation_id = c.conversation_id ORDER BY m.seq DESC LIMIT 1), 0) DESC, c.title ASC",
        )?;

        let rows = stmt.query_map([], |r| {
            Ok((
                (
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ),
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<i64>>(11)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (raw_conv, preview, last_ts) = row?;
            let conv = parse_local_conversation(raw_conv)?;
            let email = match &conv.peer {
                Some(p) => self.get_contact_email(&conv.mailbox_id, p)?,
                None => None,
            };
            let verified = match &conv.peer {
                Some(p) => !self
                    .get_trusted_roster(&conv.mailbox_id, p)?
                    .active_devices
                    .is_empty(),
                None => true,
            };
            out.push(ConversationView {
                mailbox_id: conv.mailbox_id,
                conversation_id: conv.conversation_id,
                kind: conv.kind,
                title: conv.title,
                members: conv.members.into_iter().map(Address::local).collect(),
                email,
                active: conv.active,
                verified,
                unread_count: conv.unread_count,
                last_message_preview: preview,
                last_event_at_ms: last_ts,
            });
        }
        Ok(out)
    }

    pub fn total_unread(&self) -> anyhow::Result<u64> {
        let conn = self.connect()?;
        let sum: i64 = conn.query_row(
            "SELECT COALESCE(SUM(unread_count), 0) FROM conversations WHERE active = 1",
            [],
            |r| r.get(0),
        )?;
        Ok(sum.max(0) as u64)
    }

    pub fn total_unread_for_mailbox(&self, mailbox_id: &MailboxId) -> anyhow::Result<u64> {
        let conn = self.connect()?;
        let sum: i64 = conn.query_row(
            "SELECT COALESCE(SUM(unread_count), 0) FROM conversations
             WHERE mailbox_id = ?1 AND active = 1",
            params![mailbox_id.as_str()],
            |r| r.get(0),
        )?;
        Ok(sum.max(0) as u64)
    }

    pub fn mark_read(&self, conversation_id: ConversationId) -> anyhow::Result<()> {
        self.mark_read_in(None, conversation_id)
    }

    pub fn mark_read_in(
        &self,
        mailbox_id: Option<&MailboxId>,
        conversation_id: ConversationId,
    ) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(mb) = mailbox_id {
            tx.execute(
                "UPDATE conversations SET unread_count = 0
                 WHERE mailbox_id = ?1 AND conversation_id = ?2",
                params![mb.as_str(), conversation_id.to_string()],
            )?;
        } else {
            tx.execute(
                "UPDATE conversations SET unread_count = 0 WHERE conversation_id = ?1",
                params![conversation_id.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_media_attachment(
        &self,
        mailbox_id: &MailboxId,
        conversation_id: ConversationId,
        message_id: MessageId,
        permit_id: PermitId,
        kind: MessageKind,
        meta: &MediaAttachmentMeta,
        local_path: Option<&str>,
    ) -> anyhow::Result<()> {
        let meta_json = serde_json::to_string(meta)?;
        let kind_str = kind_to_str(kind);
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO media_attachments(mailbox_id, message_id, conversation_id, permit_id, kind, meta_json, local_path)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(mailbox_id, message_id) DO UPDATE SET
               local_path = COALESCE(excluded.local_path, media_attachments.local_path)",
            params![
                mailbox_id.as_str(),
                message_id.to_string(),
                conversation_id.to_string(),
                permit_id.to_string(),
                kind_str,
                meta_json,
                local_path
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_media_attachment_in(
        &self,
        mailbox_id: &MailboxId,
        message_id: MessageId,
    ) -> anyhow::Result<Option<MediaAttachmentRow>> {
        let conn = self.connect()?;
        let row: Option<(String, String, String, String, String, String, Option<String>)> = conn
            .query_row(
                "SELECT message_id, mailbox_id, conversation_id, permit_id, kind, meta_json, local_path
                 FROM media_attachments WHERE mailbox_id = ?1 AND message_id = ?2",
                params![mailbox_id.as_str(), message_id.to_string()],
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
        row.map(|(mid, mb, cid, pid, kind, meta_json, local_path)| {
            Ok(MediaAttachmentRow {
                message_id: mid.parse()?,
                mailbox_id: MailboxId::parse(mb)?,
                conversation_id: cid.parse()?,
                permit_id: pid.parse()?,
                kind: str_to_kind(&kind)?,
                meta: serde_json::from_str(&meta_json)?,
                local_path,
            })
        })
        .transpose()
    }

    pub fn find_media_attachments_by_id(
        &self,
        message_id: MessageId,
    ) -> anyhow::Result<Vec<MediaAttachmentRow>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT message_id, mailbox_id, conversation_id, permit_id, kind, meta_json, local_path
             FROM media_attachments WHERE message_id = ?1",
        )?;
        let rows = stmt.query_map(params![message_id.to_string()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (mid, mb, cid, pid, kind, meta_json, local_path) = row?;
            out.push(MediaAttachmentRow {
                message_id: mid.parse()?,
                mailbox_id: MailboxId::parse(mb)?,
                conversation_id: cid.parse()?,
                permit_id: pid.parse()?,
                kind: str_to_kind(&kind)?,
                meta: serde_json::from_str(&meta_json)?,
                local_path,
            });
        }
        Ok(out)
    }

    pub fn get_media_attachment(
        &self,
        message_id: MessageId,
    ) -> anyhow::Result<Option<MediaAttachmentRow>> {
        Ok(self.find_media_attachments_by_id(message_id)?.into_iter().next())
    }

    pub fn set_media_local_path(
        &self,
        mailbox_id: &MailboxId,
        message_id: MessageId,
        path: &str,
    ) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE media_attachments SET local_path = ?3
             WHERE mailbox_id = ?1 AND message_id = ?2",
            params![mailbox_id.as_str(), message_id.to_string(), path],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_session(
        &self,
        mailbox_id: &MailboxId,
        remote_device: DeviceId,
        conversation_id: ConversationId,
        epoch: EpochId,
    ) -> anyhow::Result<Option<RatchetSession>> {
        let conn = self.connect()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT session_json FROM sessions
                 WHERE mailbox_id = ?1 AND remote_device = ?2 AND conversation_id = ?3 AND epoch = ?4",
                params![
                    mailbox_id.as_str(),
                    remote_device.to_string(),
                    conversation_id.to_string(),
                    epoch.to_string()
                ],
                |r| r.get(0),
            )
            .optional()?;
        json.map(|s| serde_json::from_str(&s)).transpose().map_err(Into::into)
    }

    /// **Atomic crash-safe send commit**: saves all updated pairwise `RatchetSession`s,
    /// inserts the ready-to-send `SendMessageRequest` into `outbox`, and appends the outgoing
    /// message to `messages` inside ONE SQLite `BEGIN IMMEDIATE ... COMMIT` transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_queued_send(
        &self,
        mailbox_id: &MailboxId,
        conversation_id: ConversationId,
        epoch: EpochId,
        sender_profile: &ProfileName,
        plaintext_body: &str,
        reply_to: Option<MessageId>,
        send_req: &SendMessageRequest,
        updated_sessions: &[(DeviceId, RatchetSession)],
        timestamp_ms: i64,
    ) -> anyhow::Result<MessageView> {
        let req_json = serde_json::to_string(send_req)?;
        let kind_str = kind_to_str(send_req.kind);
        let reply_str = reply_to.map(|r| r.to_string());

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        for (remote_dev, sess) in updated_sessions {
            let sess_json = serde_json::to_string(sess)?;
            tx.execute(
                "INSERT INTO sessions(mailbox_id, remote_device, conversation_id, epoch, session_json)
                 VALUES(?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(mailbox_id, remote_device, conversation_id, epoch) DO UPDATE SET
                   session_json = excluded.session_json",
                params![
                    mailbox_id.as_str(),
                    remote_dev.to_string(),
                    conversation_id.to_string(),
                    epoch.to_string(),
                    sess_json
                ],
            )?;
        }

        tx.execute(
            "INSERT INTO outbox(
                id, mailbox_id, conversation_id, epoch, kind, plaintext_body, reply_to,
                send_request_json, status, created_at_ms
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9)",
            params![
                send_req.id.to_string(),
                mailbox_id.as_str(),
                conversation_id.to_string(),
                epoch.to_string(),
                kind_str,
                plaintext_body,
                reply_str,
                req_json,
                timestamp_ms
            ],
        )?;

        tx.execute(
            "INSERT OR IGNORE INTO messages(
                mailbox_id, conversation_id, id, sender, outgoing, kind, body, status, timestamp_ms, reply_to
             ) VALUES(?1, ?2, ?3, ?4, 1, ?5, ?6, 'queued', ?7, ?8)",
            params![
                mailbox_id.as_str(),
                conversation_id.to_string(),
                send_req.id.to_string(),
                sender_profile.as_str(),
                kind_str,
                plaintext_body,
                timestamp_ms,
                reply_str
            ],
        )?;
        let seq = tx.last_insert_rowid();

        tx.commit()?;
        Ok(MessageView {
            seq,
            id: send_req.id,
            conversation_id,
            sender: Address::local(sender_profile.clone()),
            outgoing: true,
            kind: send_req.kind,
            body: plaintext_body.to_owned(),
            status: DeliveryStatus::Queued,
            timestamp_ms,
            reply_to,
        })
    }

    /// Persists an offline text draft waiting for peer prekey bundles AND inserts the local
    /// `messages` row (`status = 'queued'`) inside ONE atomic SQLite transaction so offline typing
    /// survives crashes and restarts without advancing any ratchet prematurely.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_pending_draft(
        &self,
        mailbox_id: &MailboxId,
        conversation_id: ConversationId,
        epoch: EpochId,
        sender_profile: &ProfileName,
        message_id: MessageId,
        kind: MessageKind,
        plaintext_body: &str,
        reply_to: Option<MessageId>,
        timestamp_ms: i64,
    ) -> anyhow::Result<MessageView> {
        let kind_str = kind_to_str(kind);
        let reply_str = reply_to.map(|r| r.to_string());
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        tx.execute(
            "INSERT INTO pending_drafts(
                id, mailbox_id, conversation_id, epoch, kind, plaintext_body, reply_to, created_at_ms
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                message_id.to_string(),
                mailbox_id.as_str(),
                conversation_id.to_string(),
                epoch.to_string(),
                kind_str,
                plaintext_body,
                reply_str,
                timestamp_ms
            ],
        )?;

        tx.execute(
            "INSERT OR IGNORE INTO messages(
                mailbox_id, conversation_id, id, sender, outgoing, kind, body, status, timestamp_ms, reply_to
             ) VALUES(?1, ?2, ?3, ?4, 1, ?5, ?6, 'queued', ?7, ?8)",
            params![
                mailbox_id.as_str(),
                conversation_id.to_string(),
                message_id.to_string(),
                sender_profile.as_str(),
                kind_str,
                plaintext_body,
                timestamp_ms,
                reply_str
            ],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;

        Ok(MessageView {
            seq,
            id: message_id,
            conversation_id,
            sender: Address::local(sender_profile.clone()),
            outgoing: true,
            kind,
            body: plaintext_body.to_owned(),
            status: DeliveryStatus::Queued,
            timestamp_ms,
            reply_to,
        })
    }

    pub fn list_pending_drafts(&self, mailbox_id: &MailboxId) -> anyhow::Result<Vec<PendingDraftRow>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT id, mailbox_id, conversation_id, epoch, kind, plaintext_body, reply_to, created_at_ms
             FROM pending_drafts WHERE mailbox_id = ?1 ORDER BY created_at_ms ASC",
        )?;
        let rows = stmt.query_map(params![mailbox_id.as_str()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, mid, cid, ep, kind, body, reply, ts) = row?;
            out.push(PendingDraftRow {
                id: id.parse()?,
                mailbox_id: MailboxId::parse(mid)?,
                conversation_id: cid.parse()?,
                epoch: ep.parse()?,
                kind: str_to_kind(&kind)?,
                plaintext_body: body,
                reply_to: reply.map(|s| s.parse()).transpose()?,
                created_at_ms: ts,
            });
        }
        Ok(out)
    }

    /// Atomically promotes a `pending_drafts` row into `outbox` while committing all newly
    /// initiated/advanced `RatchetSession` states in ONE SQLite transaction.
    pub fn promote_draft_to_outbox(
        &self,
        mailbox_id: &MailboxId,
        draft: &PendingDraftRow,
        send_req: &SendMessageRequest,
        updated_sessions: &[(DeviceId, RatchetSession)],
    ) -> anyhow::Result<()> {
        let req_json = serde_json::to_string(send_req)?;
        let kind_str = kind_to_str(draft.kind);
        let reply_str = draft.reply_to.map(|r| r.to_string());

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (dev_id, sess) in updated_sessions {
            let sess_json = serde_json::to_string(sess)?;
            tx.execute(
                "INSERT INTO sessions(mailbox_id, remote_device, conversation_id, epoch, session_json)
                 VALUES(?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(mailbox_id, remote_device, conversation_id, epoch) DO UPDATE SET
                   session_json = excluded.session_json",
                params![
                    mailbox_id.as_str(),
                    dev_id.to_string(),
                    draft.conversation_id.to_string(),
                    draft.epoch.to_string(),
                    sess_json
                ],
            )?;
        }
        tx.execute(
            "INSERT INTO outbox(
                id, mailbox_id, conversation_id, epoch, kind, plaintext_body, reply_to,
                send_request_json, status, created_at_ms
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9)",
            params![
                draft.id.to_string(),
                mailbox_id.as_str(),
                draft.conversation_id.to_string(),
                draft.epoch.to_string(),
                kind_str,
                &draft.plaintext_body,
                reply_str,
                req_json,
                draft.created_at_ms
            ],
        )?;
        tx.execute(
            "DELETE FROM pending_drafts WHERE id = ?1",
            params![draft.id.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn cancel_pending_draft(&self, id: MessageId) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM pending_drafts WHERE id = ?1",
            params![id.to_string()],
        )?;
        tx.execute(
            "UPDATE messages SET status = 'cancelled' WHERE id = ?1 AND outgoing = 1",
            params![id.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically removes revoked devices' sessions and updates `outbox.send_request_json`
    /// with only the surviving `wrapped_keys` (WITHOUT advancing surviving devices' ratchets
    /// or stripping `pqxdh_init`!).
    pub fn prune_stale_outbox_targets(
        &self,
        mailbox_id: &MailboxId,
        revoked_devices: &[DeviceId],
        updated_send_req: &SendMessageRequest,
    ) -> anyhow::Result<()> {
        let req_json = serde_json::to_string(updated_send_req)?;
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for dev in revoked_devices {
            tx.execute(
                "DELETE FROM sessions WHERE mailbox_id = ?1 AND remote_device = ?2",
                params![mailbox_id.as_str(), dev.to_string()],
            )?;
        }
        tx.execute(
            "UPDATE outbox SET send_request_json = ?1 WHERE id = ?2",
            params![req_json, updated_send_req.id.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_outbox_by_status(
        &self,
        mailbox_id: &MailboxId,
        status: DeliveryStatus,
    ) -> anyhow::Result<Vec<OutboxRow>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT id, mailbox_id, conversation_id, epoch, kind, plaintext_body, reply_to,
                    send_request_json, status, created_at_ms
             FROM outbox WHERE mailbox_id = ?1 AND status = ?2
             ORDER BY created_at_ms ASC",
        )?;
        let rows = stmt.query_map(params![mailbox_id.as_str(), status_to_str(status)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, mid, cid, ep, kind, body, reply, req_json, st, ts) = row?;
            out.push(OutboxRow {
                id: id.parse()?,
                mailbox_id: MailboxId::parse(mid)?,
                conversation_id: cid.parse()?,
                epoch: ep.parse()?,
                kind: str_to_kind(&kind)?,
                plaintext_body: body,
                reply_to: reply.map(|s| s.parse()).transpose()?,
                send_request: serde_json::from_str(&req_json)?,
                status: str_to_status(&st)?,
                created_at_ms: ts,
            });
        }
        Ok(out)
    }

    pub fn update_outbox_status(
        &self,
        message_id: MessageId,
        status: DeliveryStatus,
    ) -> anyhow::Result<Option<ConversationId>> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let conv_str: Option<String> = tx
            .query_row(
                "SELECT conversation_id FROM outbox WHERE id = ?1",
                params![message_id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        let st = status_to_str(status);
        let is_terminal = matches!(
            status,
            DeliveryStatus::Delivered
                | DeliveryStatus::Rejected
                | DeliveryStatus::Cancelled
                | DeliveryStatus::Expired
        );
        if is_terminal {
            // Prune settled outbox payload once terminal while preserving timeline `messages` row.
            tx.execute(
                "DELETE FROM outbox WHERE id = ?1",
                params![message_id.to_string()],
            )?;
        } else {
            tx.execute(
                "UPDATE outbox SET status = ?1 WHERE id = ?2",
                params![st, message_id.to_string()],
            )?;
        }
        tx.execute(
            "UPDATE messages SET status = ?1 WHERE id = ?2 AND outgoing = 1",
            params![st, message_id.to_string()],
        )?;
        tx.commit()?;
        conv_str.map(|s| s.parse().map_err(Into::into)).transpose()
    }

    pub fn has_message(
        &self,
        mailbox_id: &MailboxId,
        conversation_id: ConversationId,
        message_id: MessageId,
    ) -> anyhow::Result<bool> {
        let conn = self.connect()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM messages
                 WHERE mailbox_id = ?1 AND conversation_id = ?2 AND id = ?3",
                params![
                    mailbox_id.as_str(),
                    conversation_id.to_string(),
                    message_id.to_string()
                ],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn save_pending_envelope(
        &self,
        mailbox_id: &MailboxId,
        env: &InboxEnvelope,
    ) -> anyhow::Result<()> {
        let json = serde_json::to_string(env)?;
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO pending_envelopes(mailbox_id, sender_device, message_id, sender_profile, envelope_json)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                mailbox_id.as_str(),
                env.sender_device.to_string(),
                env.message_id.to_string(),
                env.sender_address.local_part().as_str(),
                json
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn take_pending_envelopes_for_device(
        &self,
        mailbox_id: &MailboxId,
        sender_device: DeviceId,
    ) -> anyhow::Result<Vec<InboxEnvelope>> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let raw_list: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT envelope_json FROM pending_envelopes
                 WHERE mailbox_id = ?1 AND sender_device = ?2 ORDER BY rowid ASC",
            )?;
            let rows = stmt.query_map(
                params![mailbox_id.as_str(), sender_device.to_string()],
                |r| r.get(0),
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        tx.execute(
            "DELETE FROM pending_envelopes WHERE mailbox_id = ?1 AND sender_device = ?2",
            params![mailbox_id.as_str(), sender_device.to_string()],
        )?;
        tx.commit()?;

        let mut out = Vec::with_capacity(raw_list.len());
        for s in raw_list {
            out.push(serde_json::from_str(&s)?);
        }
        Ok(out)
    }

    /// **Atomic crash-safe receive commit**: persists the updated `RatchetSession` and inserts
    /// the decrypted message (incrementing `unread_count` if incoming) inside ONE transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_decrypted_message(
        &self,
        mailbox_id: &MailboxId,
        remote_device: DeviceId,
        conversation_id: ConversationId,
        epoch: EpochId,
        updated_session: &RatchetSession,
        message_id: MessageId,
        sender: &Address,
        outgoing_self_sync: bool,
        kind: MessageKind,
        body: &str,
        timestamp_ms: i64,
        reply_to: Option<MessageId>,
    ) -> anyhow::Result<Option<MessageView>> {
        let sess_json = serde_json::to_string(updated_session)?;
        let kind_str = kind_to_str(kind);
        let status = if outgoing_self_sync {
            DeliveryStatus::Sent
        } else {
            DeliveryStatus::Delivered
        };
        let status_str = status_to_str(status);
        let reply_str = reply_to.map(|r| r.to_string());

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Enforce local contact removal & active-epoch matching INSIDE the atomic commit
        // transaction so no delayed/replayed envelope from a removed relationship can ever land.
        let epoch_revoked: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM revoked_epochs
                 WHERE mailbox_id = ?1 AND conversation_id = ?2 AND epoch = ?3",
                params![
                    mailbox_id.as_str(),
                    conversation_id.to_string(),
                    epoch.to_string()
                ],
                |r| r.get(0),
            )
            .optional()?;
        if epoch_revoked.is_some() {
            anyhow::bail!("refused inbox commit for locally revoked conversation epoch");
        }
        let active_match: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM conversations
                 WHERE mailbox_id = ?1 AND conversation_id = ?2 AND active = 1 AND epoch = ?3",
                params![
                    mailbox_id.as_str(),
                    conversation_id.to_string(),
                    epoch.to_string()
                ],
                |r| r.get(0),
            )
            .optional()?;
        if active_match.is_none() {
            anyhow::bail!("refused inbox commit for inactive conversation or mismatched epoch");
        }

        tx.execute(
            "INSERT INTO sessions(mailbox_id, remote_device, conversation_id, epoch, session_json)
             VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(mailbox_id, remote_device, conversation_id, epoch) DO UPDATE SET
               session_json = excluded.session_json",
            params![
                mailbox_id.as_str(),
                remote_device.to_string(),
                conversation_id.to_string(),
                epoch.to_string(),
                sess_json
            ],
        )?;

        let inserted = tx.execute(
            "INSERT OR IGNORE INTO messages(
                mailbox_id, conversation_id, id, sender, outgoing, kind, body, status, timestamp_ms, reply_to
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                mailbox_id.as_str(),
                conversation_id.to_string(),
                message_id.to_string(),
                sender.to_string(),
                i64::from(outgoing_self_sync),
                kind_str,
                body,
                status_str,
                timestamp_ms,
                reply_str
            ],
        )?;

        let view = if inserted == 1 {
            let seq = tx.last_insert_rowid();
            if !outgoing_self_sync {
                tx.execute(
                    "UPDATE conversations SET unread_count = unread_count + 1
                     WHERE mailbox_id = ?1 AND conversation_id = ?2",
                    params![mailbox_id.as_str(), conversation_id.to_string()],
                )?;
            }
            Some(MessageView {
                seq,
                id: message_id,
                conversation_id,
                sender: sender.clone(),
                outgoing: outgoing_self_sync,
                kind,
                body: body.to_owned(),
                status,
                timestamp_ms,
                reply_to,
            })
        } else {
            None
        };

        tx.commit()?;
        Ok(view)
    }

    pub fn get_messages(
        &self,
        conversation_id: ConversationId,
        before_seq: Option<i64>,
        limit: u32,
    ) -> anyhow::Result<Vec<MessageView>> {
        self.get_messages_in(None, conversation_id, before_seq, limit)
    }

    pub fn get_messages_in(
        &self,
        mailbox_id: Option<&MailboxId>,
        conversation_id: ConversationId,
        before_seq: Option<i64>,
        limit: u32,
    ) -> anyhow::Result<Vec<MessageView>> {
        let limit = i64::from(limit.clamp(1, 200));
        let conn = self.connect()?;
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, Option<String>>(9)?,
            ))
        };

        let mut rows_vec = Vec::new();
        match (mailbox_id, before_seq) {
            (Some(mb), Some(before)) => {
                let mut stmt = conn.prepare(
                    "SELECT seq, id, conversation_id, sender, outgoing, kind, body, status, timestamp_ms, reply_to
                     FROM messages
                     WHERE mailbox_id = ?1 AND conversation_id = ?2 AND seq < ?3
                     ORDER BY seq DESC LIMIT ?4",
                )?;
                for r in stmt.query_map(
                    params![mb.as_str(), conversation_id.to_string(), before, limit],
                    map_row,
                )? {
                    rows_vec.push(r?);
                }
            }
            (Some(mb), None) => {
                let mut stmt = conn.prepare(
                    "SELECT seq, id, conversation_id, sender, outgoing, kind, body, status, timestamp_ms, reply_to
                     FROM messages
                     WHERE mailbox_id = ?1 AND conversation_id = ?2
                     ORDER BY seq DESC LIMIT ?3",
                )?;
                for r in stmt.query_map(
                    params![mb.as_str(), conversation_id.to_string(), limit],
                    map_row,
                )? {
                    rows_vec.push(r?);
                }
            }
            (None, Some(before)) => {
                let mut stmt = conn.prepare(
                    "SELECT seq, id, conversation_id, sender, outgoing, kind, body, status, timestamp_ms, reply_to
                     FROM messages
                     WHERE conversation_id = ?1 AND seq < ?2
                     ORDER BY seq DESC LIMIT ?3",
                )?;
                for r in stmt.query_map(params![conversation_id.to_string(), before, limit], map_row)?
                {
                    rows_vec.push(r?);
                }
            }
            (None, None) => {
                let mut stmt = conn.prepare(
                    "SELECT seq, id, conversation_id, sender, outgoing, kind, body, status, timestamp_ms, reply_to
                     FROM messages
                     WHERE conversation_id = ?1
                     ORDER BY seq DESC LIMIT ?2",
                )?;
                for r in stmt.query_map(params![conversation_id.to_string(), limit], map_row)? {
                    rows_vec.push(r?);
                }
            }
        }

        // Return in chronological order (oldest -> newest).
        rows_vec.reverse();
        let mut out = Vec::with_capacity(rows_vec.len());
        for (seq, id, cid, sender, outgoing, kind, body, status, ts, reply) in rows_vec {
            out.push(MessageView {
                seq,
                id: id.parse()?,
                conversation_id: cid.parse()?,
                sender: Address::parse(&sender)?,
                outgoing: outgoing != 0,
                kind: str_to_kind(&kind)?,
                body,
                status: str_to_status(&status)?,
                timestamp_ms: ts,
                reply_to: reply.map(|s| s.parse()).transpose()?,
            });
        }
        Ok(out)
    }

    pub fn is_quarantined(
        &self,
        mailbox_id: &MailboxId,
        sender_device: DeviceId,
        message_id: MessageId,
    ) -> anyhow::Result<bool> {
        let conn = self.connect()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM quarantined
                 WHERE mailbox_id = ?1 AND sender_device = ?2 AND message_id = ?3",
                params![
                    mailbox_id.as_str(),
                    sender_device.to_string(),
                    message_id.to_string()
                ],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn mark_quarantined(
        &self,
        mailbox_id: &MailboxId,
        sender_device: DeviceId,
        message_id: MessageId,
        reason: &str,
    ) -> anyhow::Result<()> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO quarantined(mailbox_id, sender_device, message_id, reason)
             VALUES(?1, ?2, ?3, ?4)",
            params![
                mailbox_id.as_str(),
                sender_device.to_string(),
                message_id.to_string(),
                reason
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Permanently erases all local messages, drafts, outbox entries, and media attachment rows
    /// for `(mailbox_id, conversation_id)`, shreds any locally downloaded files belonging to that
    /// conversation, and overwrites freed SQLite pages via `PRAGMA secure_delete = ON; VACUUM;`.
    /// Leaves the conversation's active encrypted session intact so chatting can continue cleanly.
    pub fn erase_conversation(
        &self,
        mailbox_id: &MailboxId,
        conversation_id: ConversationId,
    ) -> anyhow::Result<(u64, u64)> {
        let mut conn = self.connect()?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let local_paths: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT local_path FROM media_attachments
                 WHERE mailbox_id = ?1 AND conversation_id = ?2 AND local_path IS NOT NULL",
            )?;
            let rows = stmt.query_map(
                params![mailbox_id.as_str(), conversation_id.to_string()],
                |r| r.get(0),
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let messages_deleted = tx.execute(
            "DELETE FROM messages WHERE mailbox_id = ?1 AND conversation_id = ?2",
            params![mailbox_id.as_str(), conversation_id.to_string()],
        )? as u64;
        tx.execute(
            "DELETE FROM outbox WHERE mailbox_id = ?1 AND conversation_id = ?2",
            params![mailbox_id.as_str(), conversation_id.to_string()],
        )?;
        tx.execute(
            "DELETE FROM pending_drafts WHERE mailbox_id = ?1 AND conversation_id = ?2",
            params![mailbox_id.as_str(), conversation_id.to_string()],
        )?;
        tx.execute(
            "DELETE FROM media_attachments WHERE mailbox_id = ?1 AND conversation_id = ?2",
            params![mailbox_id.as_str(), conversation_id.to_string()],
        )?;
        tx.execute(
            "UPDATE conversations SET unread_count = 0
             WHERE mailbox_id = ?1 AND conversation_id = ?2",
            params![mailbox_id.as_str(), conversation_id.to_string()],
        )?;
        tx.commit()?;

        let _ = conn.execute_batch("VACUUM;");

        let mut files_shredded = 0u64;
        if let Some(state_dir) = self.db_path.parent() {
            for p in local_paths {
                let candidate = Path::new(&p);
                if crate::backup::is_managed_download_path(state_dir, candidate)
                    && crate::backup::shred_file(candidate)
                {
                    files_shredded += 1;
                }
            }
        }
        Ok((messages_deleted, files_shredded))
    }

    /// Permanently erases ALL local chat messages, drafts, outbox entries, pending envelopes,
    /// and media metadata across all mailboxes (or scoped to `mailbox_id` when provided), shreds
    /// downloaded files, and runs `PRAGMA secure_delete = ON; VACUUM;` on `client.db`.
    pub fn erase_all_history(
        &self,
        mailbox_id: Option<&MailboxId>,
    ) -> anyhow::Result<(u64, u64)> {
        let mut conn = self.connect()?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let (messages_deleted, local_paths): (u64, Vec<String>) = if let Some(mb) = mailbox_id {
            let paths: Vec<String> = {
                let mut stmt = tx.prepare(
                    "SELECT local_path FROM media_attachments
                     WHERE mailbox_id = ?1 AND local_path IS NOT NULL",
                )?;
                let rows = stmt.query_map(params![mb.as_str()], |r| r.get(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            let deleted = tx.execute(
                "DELETE FROM messages WHERE mailbox_id = ?1",
                params![mb.as_str()],
            )? as u64;
            tx.execute("DELETE FROM outbox WHERE mailbox_id = ?1", params![mb.as_str()])?;
            tx.execute(
                "DELETE FROM pending_drafts WHERE mailbox_id = ?1",
                params![mb.as_str()],
            )?;
            tx.execute(
                "DELETE FROM pending_envelopes WHERE mailbox_id = ?1",
                params![mb.as_str()],
            )?;
            tx.execute(
                "DELETE FROM media_attachments WHERE mailbox_id = ?1",
                params![mb.as_str()],
            )?;
            tx.execute(
                "UPDATE conversations SET unread_count = 0 WHERE mailbox_id = ?1",
                params![mb.as_str()],
            )?;
            (deleted, paths)
        } else {
            let paths: Vec<String> = {
                let mut stmt = tx.prepare(
                    "SELECT local_path FROM media_attachments WHERE local_path IS NOT NULL",
                )?;
                let rows = stmt.query_map([], |r| r.get(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            let deleted = tx.execute("DELETE FROM messages", [])? as u64;
            tx.execute("DELETE FROM outbox", [])?;
            tx.execute("DELETE FROM pending_drafts", [])?;
            tx.execute("DELETE FROM pending_envelopes", [])?;
            tx.execute("DELETE FROM media_attachments", [])?;
            tx.execute("UPDATE conversations SET unread_count = 0", [])?;
            (deleted, paths)
        };
        tx.commit()?;

        let _ = conn.execute_batch("VACUUM;");

        let mut files_shredded = 0u64;
        if let Some(state_dir) = self.db_path.parent() {
            for p in local_paths {
                let candidate = Path::new(&p);
                if crate::backup::is_managed_download_path(state_dir, candidate)
                    && crate::backup::shred_file(candidate)
                {
                    files_shredded += 1;
                }
            }
            // On full erase (all mailboxes), also shred any remaining files in `<state_dir>/downloads/`.
            if mailbox_id.is_none() {
                files_shredded +=
                    crate::backup::shred_directory_files(&state_dir.join("downloads"));
            }
        }
        Ok((messages_deleted, files_shredded))
    }
}

fn parse_local_conversation(
    row: (
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        String,
        i64,
        i64,
        Option<String>,
    ),
) -> anyhow::Result<LocalConversation> {
    let (mid, cid, kind, title, members_json, peer, epoch, active, unread, group_json) = row;
    Ok(LocalConversation {
        mailbox_id: MailboxId::parse(mid)?,
        conversation_id: cid.parse()?,
        kind: match kind.as_str() {
            "dm" => ConversationKind::Dm,
            "group" => ConversationKind::Group,
            other => anyhow::bail!("unknown conversation kind '{other}'"),
        },
        title,
        members: serde_json::from_str(&members_json)?,
        peer: peer.map(ProfileName::parse).transpose()?,
        epoch: epoch.parse()?,
        active: active != 0,
        unread_count: unread.max(0) as u64,
        group_roster: group_json
            .map(|s| serde_json::from_str(&s))
            .transpose()?,
    })
}

fn kind_to_str(k: MessageKind) -> &'static str {
    match k {
        MessageKind::Text => "text",
        MessageKind::File => "file",
        MessageKind::Voice => "voice",
    }
}

fn str_to_kind(s: &str) -> anyhow::Result<MessageKind> {
    match s {
        "text" => Ok(MessageKind::Text),
        "file" => Ok(MessageKind::File),
        "voice" => Ok(MessageKind::Voice),
        other => anyhow::bail!("unknown message kind '{other}'"),
    }
}

fn status_to_str(s: DeliveryStatus) -> &'static str {
    match s {
        DeliveryStatus::Queued => "queued",
        DeliveryStatus::Sent => "sent",
        DeliveryStatus::Delivered => "delivered",
        DeliveryStatus::Rejected => "rejected",
        DeliveryStatus::Cancelled => "cancelled",
        DeliveryStatus::Expired => "expired",
    }
}

fn str_to_status(s: &str) -> anyhow::Result<DeliveryStatus> {
    match s {
        "queued" => Ok(DeliveryStatus::Queued),
        "sent" => Ok(DeliveryStatus::Sent),
        "delivered" => Ok(DeliveryStatus::Delivered),
        "rejected" => Ok(DeliveryStatus::Rejected),
        "cancelled" => Ok(DeliveryStatus::Cancelled),
        "expired" => Ok(DeliveryStatus::Expired),
        other => anyhow::bail!("unknown delivery status '{other}'"),
    }
}

pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as i64
}

/// Losslessly upgrades legacy single-column PK `conversations` / `media_attachments` tables
/// (from Milestone 1 / early Phase 2) to composite `(mailbox_id, ...)` primary keys so two
/// mailboxes sharing the same `conversation_id` (e.g., original + restored copy) never collide.
fn migrate_composite_keys_if_needed(conn: &Connection) -> anyhow::Result<()> {
    let mut conv_pks = 0usize;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(conversations)")?;
        let rows = stmt.query_map([], |r| r.get::<_, i64>(5))?;
        for r in rows {
            if r? > 0 {
                conv_pks += 1;
            }
        }
    }
    if conv_pks == 1 {
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             CREATE TABLE conversations_new (
                 mailbox_id TEXT NOT NULL,
                 conversation_id TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 title TEXT NOT NULL,
                 members_json TEXT NOT NULL,
                 peer TEXT,
                 epoch TEXT NOT NULL,
                 active INTEGER NOT NULL DEFAULT 1,
                 unread_count INTEGER NOT NULL DEFAULT 0,
                 group_roster_json TEXT,
                 PRIMARY KEY(mailbox_id, conversation_id)
             );
             INSERT INTO conversations_new
                 SELECT mailbox_id, conversation_id, kind, title, members_json, peer, epoch,
                        active, unread_count, group_roster_json
                 FROM conversations;
             DROP TABLE conversations;
             ALTER TABLE conversations_new RENAME TO conversations;
             COMMIT;",
        )?;
    }

    let mut has_kind_col = false;
    let mut media_pks = 0usize;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(media_attachments)")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(5)?)))?;
        for r in rows {
            let (name, pk) = r?;
            if name == "kind" {
                has_kind_col = true;
            }
            if pk > 0 {
                media_pks += 1;
            }
        }
    }
    if media_pks == 1 || !has_kind_col {
        let select_kind = if has_kind_col { "kind" } else { "'file'" };
        conn.execute_batch(&format!(
            "BEGIN IMMEDIATE;
             CREATE TABLE media_attachments_new (
                 mailbox_id TEXT NOT NULL,
                 message_id TEXT NOT NULL,
                 conversation_id TEXT NOT NULL,
                 permit_id TEXT NOT NULL,
                 kind TEXT NOT NULL DEFAULT 'file',
                 meta_json TEXT NOT NULL,
                 local_path TEXT,
                 PRIMARY KEY(mailbox_id, message_id)
             );
             INSERT INTO media_attachments_new(mailbox_id, message_id, conversation_id, permit_id, kind, meta_json, local_path)
                 SELECT mailbox_id, message_id, conversation_id, permit_id, {select_kind}, meta_json, local_path
                 FROM media_attachments;
             DROP TABLE media_attachments;
             ALTER TABLE media_attachments_new RENAME TO media_attachments;
             COMMIT;"
        ))?;
    }
    Ok(())
}
