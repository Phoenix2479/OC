use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use oc_proto::{
    IPC_MAX_LINE_BYTES, IpcCommand, IpcRequest, IpcResponse, IpcResponseData,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};

use crate::engine::DaemonEngine;

fn current_process_uid() -> anyhow::Result<u32> {
    Ok(std::fs::metadata("/proc/self")?.uid())
}

/// Runs the local same-user Unix domain socket IPC server (`0600`, `SO_PEERCRED` UID verified,
/// 1 MiB NDJSON line cap) until `shutdown_rx` resolves.
pub async fn serve_ipc_socket(
    socket_path: &Path,
    engine: Arc<DaemonEngine>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    let expected_uid = current_process_uid()?;

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => break,
            accept_res = listener.accept() => {
                let (stream, _addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "IPC accept error");
                        continue;
                    }
                };
                let cred = match stream.peer_cred() {
                    Ok(c) => c,
                    Err(err) => {
                        tracing::warn!(error = %err, "SO_PEERCRED failed; rejecting IPC peer");
                        continue;
                    }
                };
                if cred.uid() != expected_uid {
                    tracing::warn!(
                        peer_uid = cred.uid(),
                        expected_uid,
                        "rejected IPC client with mismatched UID"
                    );
                    continue;
                }
                let engine_clone = Arc::clone(&engine);
                tokio::spawn(async move {
                    handle_connection(stream, engine_clone).await;
                });
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

async fn handle_connection(stream: UnixStream, engine: Arc<DaemonEngine>) {
    let (read_half, mut write_half) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();

    // Single writer task guarantees NDJSON lines never interleave.
    let writer = tokio::spawn(async move {
        while let Some(mut line) = rx.recv().await {
            line.push('\n');
            if write_half.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
    });

    let mut reader = BufReader::new(read_half);
    let mut subscribed_handle: Option<tokio::task::JoinHandle<()>> = None;

    loop {
        let mut buf = Vec::new();
        let mut limited = (&mut reader).take((IPC_MAX_LINE_BYTES + 1) as u64);
        match limited.read_until(b'\n', &mut buf).await {
            Ok(0) => break,
            Ok(n) if n > IPC_MAX_LINE_BYTES => {
                let err = IpcResponse {
                    id: 0,
                    ok: false,
                    data: None,
                    error: Some("IPC line exceeds 1 MiB limit".into()),
                };
                if let Ok(line) = serde_json::to_string(&err) {
                    let _ = tx.send(line);
                }
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }

        let trimmed = String::from_utf8_lossy(&buf).trim().to_owned();
        if trimmed.is_empty() {
            continue;
        }

        let req: IpcRequest = match serde_json::from_str(&trimmed) {
            Ok(r) => r,
            Err(err) => {
                let resp = IpcResponse {
                    id: 0,
                    ok: false,
                    data: None,
                    error: Some(format!("invalid JSON command: {err}")),
                };
                if let Ok(line) = serde_json::to_string(&resp) {
                    let _ = tx.send(line);
                }
                continue;
            }
        };

        let req_id = req.id;
        let is_subscribe = matches!(req.command, IpcCommand::Subscribe);
        let resp = dispatch_command(&engine, req).await;
        if let Ok(line) = serde_json::to_string(&resp) {
            if tx.send(line).is_err() {
                break;
            }
        }

        if is_subscribe && resp.ok && subscribed_handle.is_none() {
            let mut ev_rx = engine.subscribe_events();
            let ev_tx = tx.clone();
            subscribed_handle = Some(tokio::spawn(async move {
                loop {
                    match ev_rx.recv().await {
                        Ok(ev) => {
                            if let Ok(line) = serde_json::to_string(&ev)
                                && ev_tx.send(line).is_err()
                            {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }));
        }

        let _ = req_id;
    }

    if let Some(h) = subscribed_handle {
        h.abort();
    }
    drop(tx);
    let _ = writer.await;
}

async fn dispatch_command(engine: &Arc<DaemonEngine>, req: IpcRequest) -> IpcResponse {
    let id = req.id;
    let res: anyhow::Result<IpcResponseData> = match req.command {
        IpcCommand::Status => engine.status_snapshot().await.map(IpcResponseData::Status),
        IpcCommand::ListConversations => engine
            .store()
            .list_conversation_views()
            .map(|conversations| IpcResponseData::Conversations { conversations }),
        IpcCommand::GetMessages {
            conversation_id,
            before_seq,
            limit,
        } => engine
            .store()
            .get_messages(conversation_id, before_seq, limit)
            .map(|messages| IpcResponseData::Messages { messages }),
        IpcCommand::SendText {
            conversation_id,
            text,
            reply_to,
        } => engine
            .send_text(conversation_id, text, reply_to)
            .await
            .map(|mid| IpcResponseData::Queued { id: mid }),
        IpcCommand::MarkRead { conversation_id } => engine
            .store()
            .mark_read(conversation_id)
            .map(|()| IpcResponseData::Ok),
        IpcCommand::CreateGroup { name, members } => engine
            .create_group(name, members)
            .await
            .map(|_| IpcResponseData::Ok),
        IpcCommand::ApproveContact { peer } => engine
            .approve_contact(&peer)
            .await
            .map(|()| IpcResponseData::Ok),
        IpcCommand::RemoveContact { peer } => engine
            .remove_contact(&peer)
            .await
            .map(|()| IpcResponseData::Ok),
        IpcCommand::InviteEmail { email } => engine
            .invite_email(email)
            .await
            .map(|()| IpcResponseData::Ok),
        IpcCommand::AcceptInvite { token } => engine
            .accept_invite(token)
            .await
            .map(|_| IpcResponseData::Ok),
        IpcCommand::SetContactEmail { peer, email } => engine
            .set_contact_email(&peer, &email)
            .map(|()| IpcResponseData::Ok),
        IpcCommand::VerifyDevice { peer, device_id } => engine
            .verify_device(&peer, device_id)
            .await
            .map(|(fingerprint, trusted)| IpcResponseData::DeviceFingerprint {
                peer,
                device_id,
                fingerprint,
                trusted,
            }),
        IpcCommand::Subscribe => Ok(IpcResponseData::Ok),
    };

    match res {
        Ok(data) => IpcResponse {
            id,
            ok: true,
            data: Some(data),
            error: None,
        },
        Err(err) => IpcResponse {
            id,
            ok: false,
            data: None,
            error: Some(err.to_string()),
        },
    }
}
