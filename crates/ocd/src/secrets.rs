use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use oc_crypto::DeviceSecrets;
use oc_proto::{ClaimId, DeviceId, MailboxId, ProfileName, Sha256Hex};
use serde::{Deserialize, Serialize};

/// All sensitive per-mailbox device credentials stored in the OS keyring (`oo7`) or
/// private `0600` local fallback.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccountSecretBundle {
    pub mailbox_id: MailboxId,
    pub mailbox_url: String,
    /// `Some(pin)` = direct TLS 1.3 cert-pinned mode (`pin=sha256:...`).
    /// `None` = public WebPKI HTTPS mode (`pin=webpki`, e.g. nginx + Let's Encrypt).
    #[serde(default)]
    pub server_cert_pin: Option<Sha256Hex>,
    pub server_cert_pem: String,
    pub device_secrets: DeviceSecrets,
    pub client_tls_cert_pem: String,
    pub client_tls_key_pem: String,
    pub bearer_token: String,
}

/// Durable pre-network enrollment state persisted BEFORE calling `POST /v1/enroll/claim`
/// so a network drop right after server commit can be resumed cleanly with `ochat setup --resume`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingEnrollment {
    pub mailbox_id: MailboxId,
    pub profile: ProfileName,
    pub enroll_uri: String,
    pub claim_id: ClaimId,
    pub device_secrets: DeviceSecrets,
    pub client_tls_cert_pem: String,
    pub client_tls_key_pem: String,
}

/// Write-ahead state persisted (`0600`, fsync'd) BEFORE calling `POST /v1/devices/rotate-cert`
/// so a crash between server commit and keystore update can never lock out a device even after
/// the 10-minute old-cert grace window expires.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingCertRotation {
    pub mailbox_id: MailboxId,
    pub device_id: DeviceId,
    pub new_tls_cert_pem: String,
    pub new_tls_key_pem: String,
    pub new_tls_cert_fp: Sha256Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStoreMode {
    /// Try freedesktop Secret Service (`oo7`) on first save; once bound to `oo7`, never silently
    /// downgrade to plaintext disk on a transient lock/timeout.
    AutoKeyring,
    /// Always use the private `0600` file inside `<state_dir>` (deterministic for headless tests).
    FileOnly,
}

/// Manages persistence of `AccountSecretBundle`s and `PendingEnrollment` keyed by `MailboxId`.
#[derive(Debug, Clone)]
pub struct KeyStore {
    state_dir: PathBuf,
    mode: KeyStoreMode,
}

impl KeyStore {
    pub fn new(state_dir: impl Into<PathBuf>, mode: KeyStoreMode) -> Self {
        Self {
            state_dir: state_dir.into(),
            mode,
        }
    }

    fn fallback_path(&self, mailbox_id: &MailboxId) -> PathBuf {
        self.state_dir
            .join(format!("secrets.{}.json", mailbox_id.as_str()))
    }

    fn backend_marker_path(&self, mailbox_id: &MailboxId) -> PathBuf {
        self.state_dir
            .join(format!("keystore.{}.backend", mailbox_id.as_str()))
    }

    fn pending_enrollment_path(&self, mailbox_id: &MailboxId) -> PathBuf {
        self.state_dir
            .join(format!("pending-enroll.{}.json", mailbox_id.as_str()))
    }

    fn pending_cert_rotation_path(&self, mailbox_id: &MailboxId) -> PathBuf {
        self.state_dir
            .join(format!("pending-cert-rot.{}.json", mailbox_id.as_str()))
    }

    /// Stable SHA-256 scope derived from the canonicalized `state_dir` path so separate OC state
    /// directories on the same Linux login (e.g. Alice & Bob, or disposable test profiles) NEVER
    /// overwrite or read each other's OS keyring (`oo7`) items even when both use `primary`.
    pub fn state_scope(&self) -> String {
        canonical_scope_hash(&self.state_dir)
    }

    pub fn keyring_attrs(&self, mailbox_id: &MailboxId) -> Vec<(&'static str, String)> {
        vec![
            ("application", "oc-daemon".to_owned()),
            ("state_scope", self.state_scope()),
            ("mailbox_id", mailbox_id.as_str().to_owned()),
        ]
    }

    fn recorded_backend(&self, mailbox_id: &MailboxId) -> Option<String> {
        std::fs::read_to_string(self.backend_marker_path(mailbox_id))
            .ok()
            .map(|s| s.trim().to_owned())
    }

    pub fn save_pending_enrollment(&self, pending: &PendingEnrollment) -> anyhow::Result<()> {
        let json = serde_json::to_vec(pending)?;
        write_private_atomic(
            &self.state_dir,
            &self.pending_enrollment_path(&pending.mailbox_id),
            &json,
        )
    }

    pub fn load_pending_enrollment(
        &self,
        mailbox_id: &MailboxId,
    ) -> anyhow::Result<Option<PendingEnrollment>> {
        let path = self.pending_enrollment_path(mailbox_id);
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)?;
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    pub fn clear_pending_enrollment(&self, mailbox_id: &MailboxId) {
        let _ = std::fs::remove_file(self.pending_enrollment_path(mailbox_id));
    }

    pub fn save_pending_cert_rotation(&self, pending: &PendingCertRotation) -> anyhow::Result<()> {
        let json = serde_json::to_vec(pending)?;
        write_private_atomic(
            &self.state_dir,
            &self.pending_cert_rotation_path(&pending.mailbox_id),
            &json,
        )
    }

    pub fn load_pending_cert_rotation(
        &self,
        mailbox_id: &MailboxId,
    ) -> anyhow::Result<Option<PendingCertRotation>> {
        let path = self.pending_cert_rotation_path(mailbox_id);
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)?;
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    pub fn clear_pending_cert_rotation(&self, mailbox_id: &MailboxId) {
        let _ = std::fs::remove_file(self.pending_cert_rotation_path(mailbox_id));
    }

    pub async fn save(&self, bundle: &AccountSecretBundle) -> anyhow::Result<()> {
        let json = serde_json::to_vec(bundle)?;
        if self.mode == KeyStoreMode::AutoKeyring {
            let prior = self.recorded_backend(&bundle.mailbox_id);
            let attrs = self.keyring_attrs(&bundle.mailbox_id);
            let scope_short = &self.state_scope()[..8];
            match save_oo7(&bundle.mailbox_id, scope_short, &attrs, &json).await {
                Ok(()) => {
                    write_private_atomic(
                        &self.state_dir,
                        &self.backend_marker_path(&bundle.mailbox_id),
                        b"oo7\n",
                    )?;
                    let _ = std::fs::remove_file(self.fallback_path(&bundle.mailbox_id));
                    return Ok(());
                }
                Err(err) => {
                    // Never silently downgrade an existing oo7 account to plaintext disk!
                    if prior.as_deref() == Some("oo7") {
                        anyhow::bail!(
                            "OS Secret Service keyring (oo7) is unavailable or locked; refusing to downgrade secrets to disk: {err}"
                        );
                    }
                    tracing::warn!(
                        error = %err,
                        "oo7 Secret Service unavailable during initial setup; using 0600 file keystore"
                    );
                }
            }
        }
        write_private_atomic(
            &self.state_dir,
            &self.fallback_path(&bundle.mailbox_id),
            &json,
        )?;
        write_private_atomic(
            &self.state_dir,
            &self.backend_marker_path(&bundle.mailbox_id),
            b"file\n",
        )?;
        Ok(())
    }

    pub async fn load(&self, mailbox_id: &MailboxId) -> anyhow::Result<Option<AccountSecretBundle>> {
        let recorded = self.recorded_backend(mailbox_id);
        if self.mode == KeyStoreMode::AutoKeyring && recorded.as_deref() != Some("file") {
            let attrs = self.keyring_attrs(mailbox_id);
            match load_oo7(&attrs).await {
                Ok(Some(bytes)) => {
                    let bundle: AccountSecretBundle = serde_json::from_slice(&bytes)
                        .context("corrupt secret bundle in OS keyring")?;
                    return Ok(Some(bundle));
                }
                Ok(None) => {}
                Err(err) => {
                    if recorded.as_deref() == Some("oo7") {
                        anyhow::bail!(
                            "OS Secret Service keyring (oo7) is locked or unavailable: {err}"
                        );
                    }
                    tracing::debug!(error = %err, "oo7 lookup skipped; trying file keystore");
                }
            }
        }
        let path = self.fallback_path(mailbox_id);
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)?;
        let bundle: AccountSecretBundle =
            serde_json::from_slice(&bytes).context("corrupt local secret bundle")?;
        Ok(Some(bundle))
    }

    /// Loads all configured accounts (supports Milestone 2 multi-mailbox seamlessly).
    pub async fn load_all(
        &self,
        mailbox_ids: &[MailboxId],
    ) -> anyhow::Result<BTreeMap<MailboxId, AccountSecretBundle>> {
        let mut out = BTreeMap::new();
        for id in mailbox_ids {
            if let Some(bundle) = self.load(id).await? {
                out.insert(id.clone(), bundle);
            }
        }
        Ok(out)
    }

    /// Permanently deletes secrets for `mailbox_ids` from the OS keyring (`oo7`) and shreds all
    /// local fallback/marker/pending files. Returns an error if an account recorded as `oo7`
    /// cannot be deleted from the OS keyring (never silently reports success while keys remain!).
    pub async fn wipe_mailboxes(&self, mailbox_ids: &[MailboxId]) -> anyhow::Result<(u64, u64)> {
        let mut files = 0u64;
        let mut keyring_deleted = 0u64;
        let mut keyring_errors: Vec<String> = Vec::new();
        for mid in mailbox_ids {
            let recorded = self.recorded_backend(mid);
            if self.mode == KeyStoreMode::AutoKeyring && recorded.as_deref() != Some("file") {
                let attrs = self.keyring_attrs(mid);
                match delete_oo7(&attrs).await {
                    Ok(deleted) => {
                        keyring_deleted += deleted;
                    }
                    Err(err) => {
                        if recorded.as_deref() == Some("oo7") {
                            keyring_errors.push(format!(
                                "failed to delete OS keyring secret for mailbox '{}': {err}",
                                mid.as_str()
                            ));
                            // Keep the backend marker intact so a retry still knows oo7 holds the key!
                            continue;
                        }
                        tracing::debug!(
                            mailbox = %mid,
                            error = %err,
                            "oo7 unavailable during wipe for non-oo7 mailbox"
                        );
                    }
                }
            }
            for p in [
                self.fallback_path(mid),
                self.backend_marker_path(mid),
                self.pending_enrollment_path(mid),
                self.pending_cert_rotation_path(mid),
            ] {
                if crate::backup::shred_file(&p) {
                    files += 1;
                }
            }
        }
        if !keyring_errors.is_empty() {
            anyhow::bail!(
                "panic wipe incomplete — OS keyring deletion failed (unlock keyring and retry): {}",
                keyring_errors.join("; ")
            );
        }
        Ok((files, keyring_deleted))
    }
}

const OO7_B64U_PREFIX: &str = "oc-b64u:";

fn canonical_scope_hash(state_dir: &Path) -> String {
    let normalized = if let Ok(canon) = std::fs::canonicalize(state_dir) {
        canon
    } else {
        // Walk up to the nearest existing ancestor so relative or not-yet-created directories
        // produce the exact same scope before and after `create_dir_all`.
        let abs = if state_dir.is_absolute() {
            state_dir.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(state_dir))
                .unwrap_or_else(|_| state_dir.to_path_buf())
        };
        let mut suffix = Vec::new();
        let mut cur = abs.as_path();
        let base = loop {
            if let Ok(canon) = std::fs::canonicalize(cur) {
                break canon;
            }
            if let Some(name) = cur.file_name() {
                suffix.push(name.to_os_string());
            }
            match cur.parent() {
                Some(p) if p != cur => cur = p,
                _ => break cur.to_path_buf(),
            }
        };
        let mut full = base;
        for part in suffix.into_iter().rev() {
            full.push(part);
        }
        full
    };
    oc_crypto::sha256_digest_hex(normalized.to_string_lossy().as_bytes()).to_string()
}

async fn save_oo7(
    mailbox_id: &MailboxId,
    scope_short: &str,
    attrs: &[(&'static str, String)],
    secret: &[u8],
) -> anyhow::Result<()> {
    let attrs = attrs.to_vec();
    let label = format!("OC device secrets ({} @ {})", mailbox_id.as_str(), scope_short);
    // Encode as pure ASCII base64url text so plaintext-INI Secret Service backends (e.g.,
    // GNOME Keyring's Default_keyring.keyring) never unescape JSON `\n` sequences inside PEMs.
    let encoded = format!(
        "{OO7_B64U_PREFIX}{}",
        oc_crypto::encoding::b64url_encode(secret)
    );
    tokio::time::timeout(Duration::from_secs(2), async move {
        let keyring = oo7::Keyring::new().await?;
        let _ = keyring.unlock().await;
        let attr_refs: Vec<(&str, &str)> = attrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        keyring
            .create_item(&label, &attr_refs, oo7::Secret::text(encoded), true)
            .await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("oo7 keyring save timed out"))??;
    Ok(())
}

async fn load_oo7(attrs: &[(&'static str, String)]) -> anyhow::Result<Option<Vec<u8>>> {
    let attrs = attrs.to_vec();
    tokio::time::timeout(Duration::from_secs(2), async move {
        let keyring = oo7::Keyring::new().await?;
        let _ = keyring.unlock().await;
        let attr_refs: Vec<(&str, &str)> = attrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let items = keyring.search_items(&attr_refs).await?;
        if let Some(item) = items.first() {
            let secret = item.secret().await?;
            let raw = secret.as_bytes();
            if let Some(rest) = raw.strip_prefix(OO7_B64U_PREFIX.as_bytes()) {
                let s = std::str::from_utf8(rest)
                    .context("non-UTF8 base64url payload in OS keyring")?;
                let decoded = oc_crypto::encoding::b64url_decode(s)
                    .context("invalid base64url payload in OS keyring")?;
                return Ok(Some(decoded));
            }
            return Ok(Some(raw.to_vec()));
        }
        Ok::<Option<Vec<u8>>, anyhow::Error>(None)
    })
    .await
    .map_err(|_| anyhow::anyhow!("oo7 keyring load timed out"))?
}

async fn delete_oo7(attrs: &[(&'static str, String)]) -> anyhow::Result<u64> {
    let attrs = attrs.to_vec();
    tokio::time::timeout(Duration::from_secs(2), async move {
        let keyring = oo7::Keyring::new().await?;
        let _ = keyring.unlock().await;
        let attr_refs: Vec<(&str, &str)> = attrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let items = keyring.search_items(&attr_refs).await?;
        let count = items.len() as u64;
        if count > 0 {
            keyring.delete(&attr_refs).await?;
        }
        Ok::<u64, anyhow::Error>(count)
    })
    .await
    .map_err(|_| anyhow::anyhow!("oo7 keyring delete timed out"))?
}

/// Atomically writes `bytes` to `path` creating the temporary file strictly with mode `0600`
/// and a random filename (zero `0644 -> 0600` race window), and enforces `0700` on `dir`
/// (appropriate for OC's own private state/downloads directories).
pub fn write_private_atomic(dir: &Path, path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    write_file_0600_atomic(dir, path, bytes, true)
}

/// Atomically writes `bytes` to `path` strictly with mode `0600` (non-executable).
/// When `enforce_private_dir` is `false` (user-selected `--out-dir` destinations), creates the
/// directory if missing without altering permissions on an already-existing folder (e.g. `0755`).
pub fn write_file_0600_atomic(
    dir: &Path,
    path: &Path,
    bytes: &[u8],
    enforce_private_dir: bool,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    if enforce_private_dir {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let rand_suffix = uuid::Uuid::new_v4().simple().to_string();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let tmp = dir.join(format!(".{file_name}.{rand_suffix}.tmp"));

    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}
