use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use oc_crypto::DeviceSecrets;
use oc_proto::{MailboxId, Sha256Hex};
use serde::{Deserialize, Serialize};

/// All sensitive per-mailbox device credentials stored in the OS keyring (`oo7`) or
/// private `0600` local fallback.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccountSecretBundle {
    pub mailbox_id: MailboxId,
    pub mailbox_url: String,
    pub server_cert_pin: Sha256Hex,
    pub server_cert_pem: String,
    pub device_secrets: DeviceSecrets,
    pub client_tls_cert_pem: String,
    pub client_tls_key_pem: String,
    pub bearer_token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStoreMode {
    /// Try freedesktop Secret Service (`oo7`) with a 2s timeout, falling back to `0600` file.
    AutoKeyring,
    /// Always use the private `0600` file inside `<state_dir>` (deterministic for headless tests).
    FileOnly,
}

/// Manages persistence of `AccountSecretBundle`s keyed by `MailboxId`.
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

    fn keyring_attrs(mailbox_id: &MailboxId) -> Vec<(&'static str, String)> {
        vec![
            ("application", "oc-daemon".to_owned()),
            ("mailbox_id", mailbox_id.as_str().to_owned()),
        ]
    }

    pub async fn save(&self, bundle: &AccountSecretBundle) -> anyhow::Result<()> {
        let json = serde_json::to_vec(bundle)?;
        if self.mode == KeyStoreMode::AutoKeyring
            && save_oo7(&bundle.mailbox_id, &json).await.is_ok()
        {
            // Remove any stale fallback file if keyring succeeded.
            let _ = std::fs::remove_file(self.fallback_path(&bundle.mailbox_id));
            return Ok(());
        }
        write_private_atomic(&self.state_dir, &self.fallback_path(&bundle.mailbox_id), &json)
    }

    pub async fn load(&self, mailbox_id: &MailboxId) -> anyhow::Result<Option<AccountSecretBundle>> {
        if self.mode == KeyStoreMode::AutoKeyring
            && let Ok(Some(bytes)) = load_oo7(mailbox_id).await
        {
            let bundle: AccountSecretBundle = serde_json::from_slice(&bytes)
                .context("corrupt secret bundle in OS keyring")?;
            return Ok(Some(bundle));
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
}

async fn save_oo7(mailbox_id: &MailboxId, secret: &[u8]) -> anyhow::Result<()> {
    let attrs = KeyStore::keyring_attrs(mailbox_id);
    let label = format!("OC device secrets ({})", mailbox_id.as_str());
    tokio::time::timeout(Duration::from_secs(2), async move {
        let keyring = oo7::Keyring::new().await?;
        let attr_refs: Vec<(&str, &str)> = attrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        keyring
            .create_item(&label, &attr_refs, secret, true)
            .await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("oo7 keyring save timed out"))??;
    Ok(())
}

async fn load_oo7(mailbox_id: &MailboxId) -> anyhow::Result<Option<Vec<u8>>> {
    let attrs = KeyStore::keyring_attrs(mailbox_id);
    tokio::time::timeout(Duration::from_secs(2), async move {
        let keyring = oo7::Keyring::new().await?;
        let attr_refs: Vec<(&str, &str)> = attrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let items = keyring.search_items(&attr_refs).await?;
        if let Some(item) = items.first() {
            let secret = item.secret().await?;
            return Ok(Some(secret.as_bytes().to_vec()));
        }
        Ok::<Option<Vec<u8>>, anyhow::Error>(None)
    })
    .await
    .map_err(|_| anyhow::anyhow!("oo7 keyring load timed out"))?
}

fn write_private_atomic(dir: &Path, path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    std::fs::rename(&tmp, path)?;
    Ok(())
}
