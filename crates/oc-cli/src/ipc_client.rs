use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Context;
use oc_proto::{IpcCommand, IpcEvent, IpcRequest, IpcResponse, IpcResponseData, MailboxId};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

/// Simple request/response NDJSON client talking to `ocd`'s local Unix socket.
pub struct IpcClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
    next_id: AtomicU64,
}

impl IpcClient {
    pub async fn connect(socket_path: &Path) -> anyhow::Result<Self> {
        let stream = UnixStream::connect(socket_path).await.with_context(|| {
            format!(
                "could not connect to ocd at {} — is `ocd` running? (try `systemctl --user status ocd` or `ochat setup`)",
                socket_path.display()
            )
        })?;
        let (read_half, write_half) = stream.into_split();
        Ok(Self {
            reader: BufReader::new(read_half),
            writer: write_half,
            next_id: AtomicU64::new(1),
        })
    }

    pub async fn request(&mut self, command: IpcCommand) -> anyhow::Result<IpcResponseData> {
        self.request_for_mailbox(None, command).await
    }

    pub async fn request_for_mailbox(
        &mut self,
        mailbox_id: Option<MailboxId>,
        command: IpcCommand,
    ) -> anyhow::Result<IpcResponseData> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = IpcRequest::for_mailbox(id, mailbox_id, command);
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;

        loop {
            let mut resp_line = String::new();
            let n = self.reader.read_line(&mut resp_line).await?;
            if n == 0 {
                anyhow::bail!("ocd closed the IPC connection unexpectedly");
            }
            let trimmed = resp_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(resp) = serde_json::from_str::<IpcResponse>(trimmed)
                && resp.id == id
            {
                if resp.ok {
                    return Ok(resp.data.unwrap_or(IpcResponseData::Ok));
                }
                anyhow::bail!(
                    "{}",
                    resp.error.unwrap_or_else(|| "daemon returned error".into())
                );
            }
        }
    }
}

/// Multiplexed IPC handle for the interactive `oc` TUI: sends commands AND receives live
/// `IpcEvent` push updates simultaneously on one Unix socket connection.
pub struct LiveIpcSession {
    cmd_tx: mpsc::UnboundedSender<(
        Option<MailboxId>,
        IpcCommand,
        tokio::sync::oneshot::Sender<anyhow::Result<IpcResponseData>>,
    )>,
    pub events_rx: mpsc::UnboundedReceiver<IpcEvent>,
    writer_task: tokio::task::JoinHandle<()>,
    reader_task: tokio::task::JoinHandle<()>,
}

impl Drop for LiveIpcSession {
    fn drop(&mut self) {
        self.writer_task.abort();
        self.reader_task.abort();
    }
}

impl LiveIpcSession {
    pub async fn connect(socket_path: &Path) -> anyhow::Result<Self> {
        let stream = UnixStream::connect(socket_path).await.with_context(|| {
            format!(
                "could not connect to ocd at {} — start `ocd` or run `ochat setup` first",
                socket_path.display()
            )
        })?;
        let (read_half, mut write_half) = stream.into_split();
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<(
            Option<MailboxId>,
            IpcCommand,
            tokio::sync::oneshot::Sender<anyhow::Result<IpcResponseData>>,
        )>();
        let (events_tx, events_rx) = mpsc::unbounded_channel::<IpcEvent>();

        let pending: std::sync::Arc<
            tokio::sync::Mutex<
                std::collections::HashMap<
                    u64,
                    tokio::sync::oneshot::Sender<anyhow::Result<IpcResponseData>>,
                >,
            >,
        > = std::sync::Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));

        let pending_writer = std::sync::Arc::clone(&pending);
        let writer_task = tokio::spawn(async move {
            let mut next_id = 1u64;
            while let Some((mailbox_id, command, reply_tx)) = cmd_rx.recv().await {
                let id = next_id;
                next_id += 1;
                pending_writer.lock().await.insert(id, reply_tx);
                let req = IpcRequest::for_mailbox(id, mailbox_id, command);
                let Ok(mut line) = serde_json::to_string(&req) else {
                    pending_writer.lock().await.remove(&id);
                    continue;
                };
                line.push('\n');
                if write_half.write_all(line.as_bytes()).await.is_err()
                    || write_half.flush().await.is_err()
                {
                    pending_writer.lock().await.clear();
                    break;
                }
            }
        });
        let writer_abort = writer_task.abort_handle();

        let pending_reader = std::sync::Arc::clone(&pending);
        let reader_task = tokio::spawn(async move {
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(resp) = serde_json::from_str::<IpcResponse>(trimmed) {
                    if let Some(reply_tx) = pending_reader.lock().await.remove(&resp.id) {
                        let outcome = if resp.ok {
                            Ok(resp.data.unwrap_or(IpcResponseData::Ok))
                        } else {
                            Err(anyhow::anyhow!(
                                "{}",
                                resp.error.unwrap_or_else(|| "daemon error".into())
                            ))
                        };
                        let _ = reply_tx.send(outcome);
                    }
                } else if let Ok(ev) = serde_json::from_str::<IpcEvent>(trimmed) {
                    let _ = events_tx.send(ev);
                }
            }
            // Fail all in-flight callers immediately if `ocd` disconnects or restarts.
            pending_reader.lock().await.clear();
            writer_abort.abort();
        });

        let session = Self {
            cmd_tx,
            events_rx,
            writer_task,
            reader_task,
        };
        let _ = session.request(IpcCommand::Subscribe).await?;
        Ok(session)
    }

    pub async fn request(&self, command: IpcCommand) -> anyhow::Result<IpcResponseData> {
        self.request_for_mailbox(None, command).await
    }

    pub async fn request_for_mailbox(
        &self,
        mailbox_id: Option<MailboxId>,
        command: IpcCommand,
    ) -> anyhow::Result<IpcResponseData> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send((mailbox_id, command, tx))
            .map_err(|_| anyhow::anyhow!("IPC writer closed"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("IPC connection closed before reply"))?
    }
}
