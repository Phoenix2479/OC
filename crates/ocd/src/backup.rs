//! Passphrase-encrypted local history backup (`ocbackup` / `ochat backup`) and secure file shredding.
//!
//! Security boundary:
//! - Backups contain ONLY readable chat history, conversations, contact emails, and optionally
//!   saved files from `<state>/downloads/`.
//! - Backups NEVER export device private keys (`IK_sign`, `IK_dh`, `SPK`, `OPK`, TLS keys, bearer
//!   tokens) or live Double Ratchet sessions, avoiding ratchet-clone hazards across OS reinstalls.
//! - On a freshly installed OS, users pair a fresh device identity and run `ocbackup import` to
//!   restore their readable chat archive idempotently.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::Context;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use oc_crypto::{
    DEFAULT_BACKUP_KDF_ITERATIONS, open_backup_blob, seal_backup_blob_with_iterations,
};
use oc_proto::{
    Address, ConversationId, ConversationKind, DeliveryStatus, EmailAddress, EpochId, GroupRoster,
    MailboxId, MessageId, MessageKind, ProfileName, sanitize_media_filename,
};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::secrets::{KeyStore, KeyStoreMode};
use crate::store::LocalStore;

pub const BACKUP_PAYLOAD_SCHEMA_VERSION: u32 = 1;
/// Hard safety cap on bundled downloads inside a single encrypted backup (200 MiB).
pub const MAX_BACKUP_DOWNLOADS_BYTES: u64 = 200 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupMailboxSummary {
    pub mailbox_id: MailboxId,
    pub profile: ProfileName,
    pub mailbox_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_email: Option<EmailAddress>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupContact {
    pub mailbox_id: MailboxId,
    pub peer: ProfileName,
    pub email: EmailAddress,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConversation {
    pub mailbox_id: MailboxId,
    pub conversation_id: ConversationId,
    pub kind: ConversationKind,
    pub title: String,
    pub members: Vec<ProfileName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<ProfileName>,
    pub epoch: EpochId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_roster: Option<GroupRoster>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupMessage {
    pub mailbox_id: MailboxId,
    pub conversation_id: ConversationId,
    pub id: MessageId,
    pub sender: Address,
    pub outgoing: bool,
    pub kind: MessageKind,
    pub body: String,
    pub status: DeliveryStatus,
    pub timestamp_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<MessageId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupDownloadFile {
    pub filename: String,
    pub content_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPayload {
    pub schema_version: u32,
    pub exported_at_ms: i64,
    pub mailboxes: Vec<BackupMailboxSummary>,
    pub contacts: Vec<BackupContact>,
    pub conversations: Vec<BackupConversation>,
    pub messages: Vec<BackupMessage>,
    #[serde(default)]
    pub downloads: Vec<BackupDownloadFile>,
}

#[derive(Debug, Clone)]
pub struct BackupSummary {
    pub output_path: Option<PathBuf>,
    pub exported_at_ms: i64,
    pub mailbox_count: usize,
    pub contact_count: usize,
    pub conversation_count: usize,
    pub message_count: usize,
    pub download_count: usize,
    pub archive_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct BackupImportReport {
    pub contacts_imported: usize,
    pub conversations_imported: usize,
    pub messages_imported: usize,
    pub downloads_restored: usize,
}

#[derive(Debug, Clone)]
pub struct NukeReport {
    pub files_shredded: u64,
    pub keyring_entries_deleted: u64,
}

/// Returns `true` ONLY if `candidate` is an existing non-symlink regular file strictly inside
/// `<state_dir>/downloads/`. Used by local erase to guarantee OC NEVER overwrites or deletes a
/// user's original files outside OC's managed downloads directory (even for legacy DB records).
pub fn is_managed_download_path(state_dir: &Path, candidate: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(candidate) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let dl_root = state_dir.join("downloads");
    let Ok(canon_root) = std::fs::canonicalize(&dl_root) else {
        return false;
    };
    let Ok(canon_candidate) = std::fs::canonicalize(candidate) else {
        return false;
    };
    canon_candidate.starts_with(&canon_root) && canon_candidate != canon_root
}

/// Overwrites a regular file in-place with zero bytes, fsyncs, and removes it.
/// Never follows symlinks. Returns `true` if a file existed and was removed.
pub fn shred_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return std::fs::remove_file(path).is_ok();
    }
    if !meta.is_file() {
        return false;
    }
    let len = meta.len();
    if len > 0
        && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path)
    {
        let zeros = [0u8; 8192];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = (remaining as usize).min(zeros.len());
            if f.write_all(&zeros[..chunk]).is_err() {
                break;
            }
            remaining -= chunk as u64;
        }
        let _ = f.sync_all();
    }
    std::fs::remove_file(path).is_ok()
}

/// Shreds every regular file inside `dir` (non-recursively, ignoring symlinks safely).
pub fn shred_directory_files(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if shred_file(&p) {
            count += 1;
        }
    }
    count
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn resolve_backup_output_path(dest: &Path) -> PathBuf {
    if dest.is_dir() {
        let ts = now_millis() / 1000;
        dest.join(format!("oc-backup-{ts}.ocbackup"))
    } else {
        dest.to_path_buf()
    }
}

/// Exports readable local chat history, conversations, contact emails (and optionally downloaded
/// attachments) into a passphrase-encrypted `OCBK` v1 archive (`0600` atomic write).
pub fn export_encrypted_backup(
    state_dir: &Path,
    dest: &Path,
    passphrase: &str,
    include_downloads: bool,
) -> anyhow::Result<BackupSummary> {
    export_encrypted_backup_with_iterations(
        state_dir,
        dest,
        passphrase,
        include_downloads,
        DEFAULT_BACKUP_KDF_ITERATIONS,
    )
}

/// Same as [`export_encrypted_backup`] with an explicit PBKDF2 iteration count (for tests).
pub fn export_encrypted_backup_with_iterations(
    state_dir: &Path,
    dest: &Path,
    passphrase: &str,
    include_downloads: bool,
    iterations: u32,
) -> anyhow::Result<BackupSummary> {
    let db_path = state_dir.join("client.db");
    if !db_path.is_file() {
        anyhow::bail!(
            "no local OC database found at {} (nothing to back up)",
            db_path.display()
        );
    }
    let store = LocalStore::open(&db_path)?;
    let accounts = store.list_accounts()?;
    let mailboxes: Vec<BackupMailboxSummary> = accounts
        .into_iter()
        .map(|a| BackupMailboxSummary {
            mailbox_id: a.mailbox_id,
            profile: a.profile,
            mailbox_url: a.mailbox_url,
            own_email: a.own_email,
        })
        .collect();

    let conn = Connection::open(&db_path)?;
    conn.pragma_update(None, "busy_timeout", 5000)?;

    let contacts = {
        let mut stmt = conn.prepare(
            "SELECT mailbox_id, peer, email FROM contact_emails ORDER BY mailbox_id, peer",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (mb, peer, email) = row?;
            if let (Ok(mailbox_id), Ok(peer), Ok(email)) = (
                MailboxId::parse(mb),
                ProfileName::parse(peer),
                EmailAddress::parse(&email),
            ) {
                out.push(BackupContact {
                    mailbox_id,
                    peer,
                    email,
                });
            }
        }
        out
    };

    let conversations = {
        let mut stmt = conn.prepare(
            "SELECT mailbox_id, conversation_id, kind, title, members_json, peer, epoch, group_roster_json
             FROM conversations ORDER BY mailbox_id, conversation_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, Option<String>>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (mb, cid, kind_s, title, members_json, peer_opt, epoch_s, roster_opt) = row?;
            let mailbox_id = MailboxId::parse(mb)?;
            let conversation_id: ConversationId = cid.parse()?;
            let kind = match kind_s.as_str() {
                "group" => ConversationKind::Group,
                _ => ConversationKind::Dm,
            };
            let members: Vec<ProfileName> = serde_json::from_str(&members_json)?;
            let peer = peer_opt.map(ProfileName::parse).transpose()?;
            let epoch: EpochId = epoch_s.parse()?;
            let group_roster: Option<GroupRoster> = roster_opt
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?;
            out.push(BackupConversation {
                mailbox_id,
                conversation_id,
                kind,
                title,
                members,
                peer,
                epoch,
                group_roster,
            });
        }
        out
    };

    let messages = {
        let mut stmt = conn.prepare(
            "SELECT mailbox_id, conversation_id, id, sender, outgoing, kind, body, status, timestamp_ms, reply_to
             FROM messages ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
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
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (mb, cid, id_s, sender_s, out_i, kind_s, body, status_s, ts, reply_opt) = row?;
            let mailbox_id = MailboxId::parse(mb)?;
            let conversation_id: ConversationId = cid.parse()?;
            let id: MessageId = id_s.parse()?;
            let sender = Address::parse(&sender_s)?;
            let kind = match kind_s.as_str() {
                "file" => MessageKind::File,
                "voice" => MessageKind::Voice,
                _ => MessageKind::Text,
            };
            let status = match status_s.as_str() {
                "queued" => DeliveryStatus::Queued,
                "sent" => DeliveryStatus::Sent,
                "delivered" => DeliveryStatus::Delivered,
                "expired" => DeliveryStatus::Expired,
                "cancelled" => DeliveryStatus::Cancelled,
                _ => DeliveryStatus::Rejected,
            };
            let reply_to = reply_opt.map(|s| s.parse::<MessageId>()).transpose()?;
            out.push(BackupMessage {
                mailbox_id,
                conversation_id,
                id,
                sender,
                outgoing: out_i != 0,
                kind,
                body,
                status,
                timestamp_ms: ts,
                reply_to,
            });
        }
        out
    };

    let mut downloads = Vec::new();
    if include_downloads {
        let dl_dir = state_dir.join("downloads");
        if dl_dir.is_dir() {
            let mut total_bytes = 0u64;
            for entry in std::fs::read_dir(&dl_dir)?.flatten() {
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let size = meta.len();
                if total_bytes.saturating_add(size) > MAX_BACKUP_DOWNLOADS_BYTES {
                    anyhow::bail!(
                        "downloads folder exceeds {MAX_BACKUP_DOWNLOADS_BYTES} byte backup cap; copy large files manually or omit --include-downloads"
                    );
                }
                let raw_name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("attachment.bin");
                let filename = sanitize_media_filename(raw_name);
                let bytes = std::fs::read(&p)?;
                total_bytes += size;
                downloads.push(BackupDownloadFile {
                    filename,
                    content_b64: STANDARD.encode(bytes),
                });
            }
        }
    }

    let exported_at_ms = now_millis();
    let payload = BackupPayload {
        schema_version: BACKUP_PAYLOAD_SCHEMA_VERSION,
        exported_at_ms,
        mailboxes,
        contacts,
        conversations,
        messages,
        downloads,
    };

    let json = Zeroizing::new(serde_json::to_vec(&payload)?);
    let sealed = seal_backup_blob_with_iterations(&json, passphrase, iterations)?;

    let out_path = resolve_backup_output_path(dest);
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp_name = format!(".ocbackup.{}.tmp", uuid::Uuid::new_v4().simple());
    let tmp_path = parent.join(tmp_name);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(&sealed)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, &out_path)?;

    Ok(BackupSummary {
        output_path: Some(out_path),
        exported_at_ms,
        mailbox_count: payload.mailboxes.len(),
        contact_count: payload.contacts.len(),
        conversation_count: payload.conversations.len(),
        message_count: payload.messages.len(),
        download_count: payload.downloads.len(),
        archive_bytes: sealed.len() as u64,
    })
}

fn read_and_decrypt_backup(src: &Path, passphrase: &str) -> anyhow::Result<(BackupPayload, u64)> {
    let sealed =
        std::fs::read(src).with_context(|| format!("failed to read backup {}", src.display()))?;
    let archive_bytes = sealed.len() as u64;
    let plaintext = Zeroizing::new(
        open_backup_blob(&sealed, passphrase)
            .map_err(|e| anyhow::anyhow!("failed to decrypt backup (wrong passphrase or corrupt file): {e}"))?,
    );
    let payload: BackupPayload =
        serde_json::from_slice(&plaintext).context("corrupt JSON inside encrypted backup")?;
    if payload.schema_version != BACKUP_PAYLOAD_SCHEMA_VERSION {
        anyhow::bail!(
            "unsupported backup payload schema version {}",
            payload.schema_version
        );
    }
    Ok((payload, archive_bytes))
}

/// Decrypts and summarizes an encrypted `.ocbackup` file without modifying local state.
pub fn inspect_encrypted_backup(src: &Path, passphrase: &str) -> anyhow::Result<BackupSummary> {
    let (payload, archive_bytes) = read_and_decrypt_backup(src, passphrase)?;
    Ok(BackupSummary {
        output_path: None,
        exported_at_ms: payload.exported_at_ms,
        mailbox_count: payload.mailboxes.len(),
        contact_count: payload.contacts.len(),
        conversation_count: payload.conversations.len(),
        message_count: payload.messages.len(),
        download_count: payload.downloads.len(),
        archive_bytes,
    })
}

/// Decrypts an `.ocbackup` file and idempotently merges contacts, conversations, message history,
/// and any bundled `0600` downloads into `<state_dir>/client.db` (never touching private keys).
///
/// Ownership safety: when `<state_dir>/client.db` already contains enrolled accounts, refuses
/// BEFORE writing any rows or files if the backup belongs to a different profile.
pub fn import_encrypted_backup(
    state_dir: &Path,
    src: &Path,
    passphrase: &str,
) -> anyhow::Result<BackupImportReport> {
    let (payload, _) = read_and_decrypt_backup(src, passphrase)?;

    let db_path = state_dir.join("client.db");
    if db_path.is_file() {
        let existing_store = LocalStore::open(&db_path)?;
        let existing_accounts = existing_store.list_accounts()?;
        if !existing_accounts.is_empty() {
            validate_backup_ownership(&payload, &existing_accounts)?;
        }
    }

    std::fs::create_dir_all(state_dir)?;
    let _ = std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700));
    let _store = LocalStore::open(&db_path)?;

    let mut conn = Connection::open(&db_path)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let mut contacts_imported = 0usize;
    for c in &payload.contacts {
        contacts_imported += tx.execute(
            "INSERT OR IGNORE INTO contact_emails(mailbox_id, peer, email)
             VALUES(?1, ?2, ?3)",
            params![c.mailbox_id.as_str(), c.peer.as_str(), c.email.as_str()],
        )?;
    }

    let mut conversations_imported = 0usize;
    for conv in &payload.conversations {
        let kind_s = match conv.kind {
            ConversationKind::Dm => "dm",
            ConversationKind::Group => "group",
        };
        let members_json = serde_json::to_string(&conv.members)?;
        let roster_json = conv
            .group_roster
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        // Insert restored conversations as archived (`active = 0`) if not already synced live,
        // so freshly enrolled devices retain their live `active = 1` conversations while still
        // displaying all restored historical threads.
        conversations_imported += tx.execute(
            "INSERT OR IGNORE INTO conversations(
                mailbox_id, conversation_id, kind, title, members_json, peer, epoch, active, unread_count, group_roster_json
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, ?8)",
            params![
                conv.mailbox_id.as_str(),
                conv.conversation_id.to_string(),
                kind_s,
                conv.title,
                members_json,
                conv.peer.as_ref().map(ProfileName::as_str),
                conv.epoch.to_string(),
                roster_json,
            ],
        )?;
    }

    let mut messages_imported = 0usize;
    for m in &payload.messages {
        let kind_s = match m.kind {
            MessageKind::Text => "text",
            MessageKind::File => "file",
            MessageKind::Voice => "voice",
        };
        let status_s = match m.status {
            DeliveryStatus::Queued => "queued",
            DeliveryStatus::Sent => "sent",
            DeliveryStatus::Delivered => "delivered",
            DeliveryStatus::Rejected => "rejected",
            DeliveryStatus::Expired => "expired",
            DeliveryStatus::Cancelled => "cancelled",
        };
        messages_imported += tx.execute(
            "INSERT OR IGNORE INTO messages(
                mailbox_id, conversation_id, id, sender, outgoing, kind, body, status, timestamp_ms, reply_to
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                m.mailbox_id.as_str(),
                m.conversation_id.to_string(),
                m.id.to_string(),
                m.sender.to_string(),
                if m.outgoing { 1i64 } else { 0i64 },
                kind_s,
                m.body,
                status_s,
                m.timestamp_ms,
                m.reply_to.map(|r| r.to_string()),
            ],
        )?;
    }

    tx.commit()?;

    let mut downloads_restored = 0usize;
    if !payload.downloads.is_empty() {
        let dl_dir = state_dir.join("downloads");
        std::fs::create_dir_all(&dl_dir)?;
        let _ = std::fs::set_permissions(&dl_dir, std::fs::Permissions::from_mode(0o700));
        for dl in &payload.downloads {
            let safe_name = sanitize_media_filename(&dl.filename);
            let bytes = STANDARD
                .decode(&dl.content_b64)
                .context("invalid base64 attachment inside backup")?;
            let incoming_sha = oc_crypto::sha256_digest_hex(&bytes);
            // Idempotent restore: if `<downloads>/<safe_name>` already exists with identical bytes,
            // do NOT write a duplicate `name_2.ext` file on retry!
            let direct = dl_dir.join(&safe_name);
            if let Ok(meta) = std::fs::symlink_metadata(&direct)
                && meta.is_file()
                && !meta.file_type().is_symlink()
                && let Ok(existing) = std::fs::read(&direct)
                && oc_crypto::sha256_digest_hex(&existing) == incoming_sha
            {
                continue;
            }
            let target = unique_nonclobber_path(&dl_dir, &safe_name);
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&target)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            downloads_restored += 1;
        }
    }

    Ok(BackupImportReport {
        contacts_imported,
        conversations_imported,
        messages_imported,
        downloads_restored,
    })
}

/// Ensures an encrypted backup matches the already-enrolled account(s) in `state_dir` BEFORE any
/// database row or downloaded file is written (prevents restoring Bob's backup into Carol).
fn validate_backup_ownership(
    payload: &BackupPayload,
    existing_accounts: &[crate::store::AccountRow],
) -> anyhow::Result<()> {
    use std::collections::{BTreeMap, BTreeSet};

    let enrolled_by_mb: BTreeMap<&MailboxId, &ProfileName> = existing_accounts
        .iter()
        .map(|a| (&a.mailbox_id, &a.profile))
        .collect();
    let enrolled_profiles: BTreeSet<&ProfileName> =
        existing_accounts.iter().map(|a| &a.profile).collect();

    let has_records = !payload.contacts.is_empty()
        || !payload.conversations.is_empty()
        || !payload.messages.is_empty()
        || !payload.downloads.is_empty();

    if payload.mailboxes.is_empty() {
        if has_records {
            anyhow::bail!(
                "backup is missing mailbox ownership metadata; refusing to import into an already-enrolled profile"
            );
        }
        return Ok(());
    }

    let mut backup_owners: BTreeMap<&MailboxId, &ProfileName> = BTreeMap::new();
    let mut matched_any = false;
    for bm in &payload.mailboxes {
        if let Some(prev) = backup_owners.insert(&bm.mailbox_id, &bm.profile)
            && prev != &bm.profile
        {
            anyhow::bail!(
                "corrupt backup: conflicting owners ('{}' vs '{}') for mailbox '{}'",
                prev,
                bm.profile,
                bm.mailbox_id
            );
        }
        if let Some(&enrolled_prof) = enrolled_by_mb.get(&bm.mailbox_id) {
            if enrolled_prof != &bm.profile {
                anyhow::bail!(
                    "backup ownership mismatch: backup mailbox '{}' belongs to '{}', but this device is enrolled as '{}' — refusing to import",
                    bm.mailbox_id,
                    bm.profile,
                    enrolled_prof
                );
            }
            matched_any = true;
        } else if enrolled_profiles.contains(&bm.profile) {
            matched_any = true;
        }
    }

    if !matched_any {
        let backup_list: Vec<String> = payload
            .mailboxes
            .iter()
            .map(|m| format!("{} ({})", m.profile, m.mailbox_id))
            .collect();
        let local_list: Vec<String> = existing_accounts
            .iter()
            .map(|a| format!("{} ({})", a.profile, a.mailbox_id))
            .collect();
        anyhow::bail!(
            "backup ownership mismatch: backup belongs to [{}], but this device is enrolled as [{}] — refusing to import",
            backup_list.join(", "),
            local_list.join(", ")
        );
    }

    // Also reject any undeclared mailbox_id inside records so a backup cannot smuggle records
    // into an enrolled mailbox that wasn't listed in `payload.mailboxes`.
    for mb in payload
        .contacts
        .iter()
        .map(|c| &c.mailbox_id)
        .chain(payload.conversations.iter().map(|c| &c.mailbox_id))
        .chain(payload.messages.iter().map(|m| &m.mailbox_id))
    {
        if !backup_owners.contains_key(mb) {
            anyhow::bail!(
                "backup contains records for undeclared mailbox '{mb}'; refusing to import"
            );
        }
    }

    Ok(())
}

fn unique_nonclobber_path(dir: &Path, filename: &str) -> PathBuf {
    let initial = dir.join(filename);
    if !initial.exists() {
        return initial;
    }
    let stem = Path::new(filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("attachment");
    let ext = Path::new(filename)
        .extension()
        .and_then(|s| s.to_str());
    for n in 2..10_000 {
        let candidate = match ext {
            Some(e) => dir.join(format!("{stem}_{n}.{e}")),
            None => dir.join(format!("{stem}_{n}")),
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!("{stem}_{}.bin", uuid::Uuid::new_v4().simple()))
}

/// Panic wipe of ALL local OC state in `state_dir`:
/// - Deletes all OC secrets from OS keyring (`oo7`) and shreds all local secret/pending files,
/// - Shreds all downloaded files in `<state_dir>/downloads/`,
/// - Shreds `client.db`, `client.db-wal`, `client.db-shm`.
pub async fn nuke_local_state(
    state_dir: &Path,
    keystore_mode: KeyStoreMode,
) -> anyhow::Result<NukeReport> {
    let mut files_shredded = 0u64;
    let mut mailbox_ids: Vec<MailboxId> = vec![MailboxId::primary()];

    let db_path = state_dir.join("client.db");
    if db_path.is_file()
        && let Ok(store) = LocalStore::open(&db_path)
        && let Ok(accts) = store.list_accounts()
    {
        for a in accts {
            if !mailbox_ids.contains(&a.mailbox_id) {
                mailbox_ids.push(a.mailbox_id);
            }
        }
    }

    // Also discover any mailbox IDs from keystore marker/secret filenames.
    if let Ok(entries) = std::fs::read_dir(state_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                let candidate = name
                    .strip_prefix("secrets.")
                    .and_then(|s| s.strip_suffix(".json"))
                    .or_else(|| {
                        name.strip_prefix("keystore.")
                            .and_then(|s| s.strip_suffix(".backend"))
                    })
                    .or_else(|| {
                        name.strip_prefix("pending-enroll.")
                            .and_then(|s| s.strip_suffix(".json"))
                    })
                    .or_else(|| {
                        name.strip_prefix("pending-cert-rot.")
                            .and_then(|s| s.strip_suffix(".json"))
                    });
                if let Some(raw) = candidate
                    && let Ok(mid) = MailboxId::parse(raw)
                    && !mailbox_ids.contains(&mid)
                {
                    mailbox_ids.push(mid);
                }
            }
        }
    }

    let ks = KeyStore::new(state_dir, keystore_mode);
    let (ks_files, keyring_entries_deleted) = ks.wipe_mailboxes(&mailbox_ids).await?;
    files_shredded += ks_files;

    let dl_dir = state_dir.join("downloads");
    files_shredded += shred_directory_files(&dl_dir);
    let _ = std::fs::remove_dir(&dl_dir);

    for name in ["client.db", "client.db-wal", "client.db-shm"] {
        if shred_file(&state_dir.join(name)) {
            files_shredded += 1;
        }
    }

    Ok(NukeReport {
        files_shredded,
        keyring_entries_deleted,
    })
}
