use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use oc_crypto::encoding::random_bytes;
use oc_proto::EmailAddress;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Notify;

use crate::db::{MailJob, MailboxStore, now_unix};

/// Mail delivery transport for invitation jobs (always runs outside SQLite locks).
#[derive(Debug, Clone)]
pub enum MailTransport {
    /// Default Overlook-optional mode: writes private `0600` `.eml` files into `<dir>`.
    PickupDir { from: EmailAddress, dir: PathBuf },
    /// Optional direct delivery via `/usr/sbin/sendmail`.
    Sendmail { from: EmailAddress },
}

impl MailTransport {
    pub fn from_address(&self) -> &EmailAddress {
        match self {
            Self::PickupDir { from, .. } | Self::Sendmail { from } => from,
        }
    }
}

/// Formats a clean plain-text RFC 5322 email containing a mail-scanner-safe `/accept` command.
pub fn format_eml(from: &EmailAddress, job: &MailJob) -> String {
    format!(
        "From: {from}\r\nTo: {}\r\nSubject: {}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
        job.recipient_email, job.subject, job.body
    )
}

/// Spawns the background durable mail worker that drains `mail_jobs` without ever holding
/// a SQLite lock across filesystem or subprocess I/O.
pub fn spawn_mail_worker(
    store: Arc<MailboxStore>,
    transport: MailTransport,
    wake: Arc<Notify>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            drain_pending_jobs(&store, &transport).await;
            tokio::select! {
                _ = wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(15)) => {}
            }
        }
    })
}

/// Drains all currently eligible pending `mail_jobs` (looping across batches).
pub async fn drain_pending_jobs(store: &Arc<MailboxStore>, transport: &MailTransport) {
    const BATCH_LIMIT: i64 = 20;
    loop {
        let store_clone = Arc::clone(store);
        let now = now_unix();
        let jobs = match tokio::task::spawn_blocking(move || {
            store_clone.list_pending_mail_jobs(now, BATCH_LIMIT)
        })
        .await
        {
            Ok(Ok(jobs)) => jobs,
            Ok(Err(err)) => {
                tracing::error!(error = %err, "failed to load pending mail jobs");
                return;
            }
            Err(err) => {
                tracing::error!(error = %err, "mail worker task join error");
                return;
            }
        };

        let batch_len = jobs.len() as i64;
        for job in jobs {
            let res = deliver_one(&job, transport).await;
            let store_update = Arc::clone(store);
            let job_id = job.id;
            match res {
                Ok(()) => {
                    let _ = tokio::task::spawn_blocking(move || {
                        store_update.mark_mail_job_sent(job_id)
                    })
                    .await;
                }
                Err(err) => {
                    tracing::warn!(job_id, error = %err, "mail delivery attempt failed");
                    let err_msg = err.to_string();
                    let _ = tokio::task::spawn_blocking(move || {
                        store_update.mark_mail_job_failed(job_id, &err_msg)
                    })
                    .await;
                }
            }
        }

        if batch_len < BATCH_LIMIT {
            break;
        }
    }
}

async fn deliver_one(job: &MailJob, transport: &MailTransport) -> anyhow::Result<()> {
    let raw = format_eml(transport.from_address(), job);
    match transport {
        MailTransport::PickupDir { dir, .. } => {
            tokio::fs::create_dir_all(dir).await?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            let suffix = oc_crypto::sha256_digest_hex(&random_bytes::<16>()?);
            let final_path = dir.join(format!("{}.eml", &suffix.as_str()[..24]));
            let tmp_path = dir.join(format!(".tmp-{}.eml", &suffix.as_str()[..24]));

            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)
                .await?;
            file.write_all(raw.as_bytes()).await?;
            file.sync_all().await?;
            drop(file);
            tokio::fs::rename(&tmp_path, &final_path).await?;
            Ok(())
        }
        MailTransport::Sendmail { .. } => {
            let mut child = Command::new("/usr/sbin/sendmail")
                .args(["-i", "-t"])
                .kill_on_drop(true)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()?;

            let output = tokio::time::timeout(Duration::from_secs(10), async move {
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(raw.as_bytes()).await?;
                    stdin.shutdown().await?;
                }
                child.wait_with_output().await
            })
            .await
            .map_err(|_| anyhow::anyhow!("sendmail timed out after 10s"))??;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                anyhow::bail!("sendmail exited {}: {}", output.status, stderr.trim());
            }
            Ok(())
        }
    }
}
