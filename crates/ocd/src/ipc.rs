use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use oc_proto::{IPC_MAX_LINE_BYTES, IpcCommand, IpcEvent, IpcRequest, IpcResponse, IpcResponseData};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};

use crate::engine::DaemonEngine;
use crate::hub::DaemonHub;

const IPC_QUEUE_CAPACITY: usize = 256;

fn current_process_uid() -> anyhow::Result<u32> {
    Ok(std::fs::metadata("/proc/self")?.uid())
}

/// Runs the local same-user Unix domain socket IPC server for a single `DaemonEngine`.
pub async fn serve_ipc_socket(
    socket_path: &Path,
    engine: Arc<DaemonEngine>,
    shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    serve_ipc_hub(socket_path, DaemonHub::from_single(engine), shutdown_rx).await
}

/// Runs the local same-user Unix domain socket IPC server (`0600`, `SO_PEERCRED` UID verified,
/// 1 MiB NDJSON line cap, bounded per-client queue) backed by a multi-mailbox `DaemonHub`
/// until `shutdown_rx` resolves.
pub async fn serve_ipc_hub(
    socket_path: &Path,
    hub: Arc<DaemonHub>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    if socket_path.exists() {
        // Probe whether another live ocd owns this socket before unlinking it!
        if UnixStream::connect(socket_path).await.is_ok() {
            anyhow::bail!(
                "another ocd instance is already listening on {}",
                socket_path.display()
            );
        }
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    let expected_uid = current_process_uid()?;
    let mut hub_shutdown_rx = hub.subscribe_shutdown();

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => break,
            res = hub_shutdown_rx.wait_for(|v| *v) => {
                if res.is_ok() {
                    break;
                }
            }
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
                let hub_clone = Arc::clone(&hub);
                tokio::spawn(async move {
                    handle_connection(stream, hub_clone).await;
                });
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

async fn handle_connection(stream: UnixStream, hub: Arc<DaemonHub>) {
    let (read_half, mut write_half) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<String>(IPC_QUEUE_CAPACITY);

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
                    let _ = tx.try_send(line);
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
                    let _ = tx.send(line).await;
                }
                continue;
            }
        };

        let is_subscribe = matches!(req.command, IpcCommand::Subscribe);
        let resp = dispatch_command(&hub, req).await;
        if let Ok(line) = serde_json::to_string(&resp)
            && tx.send(line).await.is_err()
        {
            break;
        }

        if is_subscribe && resp.ok && subscribed_handle.is_none() {
            let mut ev_rx = hub.subscribe_events();
            let ev_tx = tx.clone();
            subscribed_handle = Some(tokio::spawn(async move {
                loop {
                    match ev_rx.recv().await {
                        Ok(ev) => {
                            if let Ok(line) = serde_json::to_string(&ev)
                                && ev_tx.try_send(line).is_err()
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
    }

    if let Some(h) = subscribed_handle {
        h.abort();
    }
    drop(tx);
    let _ = writer.await;
}

async fn dispatch_command(hub: &Arc<DaemonHub>, req: IpcRequest) -> IpcResponse {
    let id = req.id;
    let target_mailbox = req.mailbox_id;
    let res: anyhow::Result<IpcResponseData> = async {
        match req.command {
            IpcCommand::Status => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine.status_snapshot().await.map(IpcResponseData::Status)
            }
            IpcCommand::ListMailboxes => hub
                .list_mailboxes()
                .await
                .map(|mailboxes| IpcResponseData::Mailboxes { mailboxes }),
            IpcCommand::ReloadMailboxes => hub
                .reload_mailboxes()
                .await
                .map(|mailboxes| IpcResponseData::Mailboxes { mailboxes }),
            IpcCommand::ListConversations => hub
                .store()
                .list_conversation_views()
                .map(|conversations| IpcResponseData::Conversations { conversations }),
            IpcCommand::GetMessages {
                conversation_id,
                before_seq,
                limit,
            } => {
                let resolved_mb = match target_mailbox {
                    Some(mb) => Some(mb),
                    None => {
                        let matches = hub.store().find_conversations_by_id(conversation_id)?;
                        if matches.len() > 1 {
                            let ids: Vec<String> =
                                matches.iter().map(|c| c.mailbox_id.to_string()).collect();
                            anyhow::bail!(
                                "ambiguous conversation {conversation_id} exists in multiple mailboxes ({}) — specify mailbox_id",
                                ids.join(", ")
                            );
                        }
                        matches.into_iter().next().map(|c| c.mailbox_id)
                    }
                };
                hub.store()
                    .get_messages_in(resolved_mb.as_ref(), conversation_id, before_seq, limit)
                    .map(|messages| IpcResponseData::Messages { messages })
            }
            IpcCommand::SendText {
                conversation_id,
                text,
                reply_to,
            } => {
                let engine = hub
                    .engine_for_conversation(target_mailbox.as_ref(), conversation_id)
                    .await?;
                engine
                    .queue_text_and_notify(conversation_id, text, reply_to)
                    .await
                    .map(|mid| IpcResponseData::Queued { id: mid })
            }
            IpcCommand::MarkRead { conversation_id } => {
                let resolved_mb = match target_mailbox {
                    Some(mb) => Some(mb),
                    None => {
                        let matches = hub.store().find_conversations_by_id(conversation_id)?;
                        if matches.len() > 1 {
                            let ids: Vec<String> =
                                matches.iter().map(|c| c.mailbox_id.to_string()).collect();
                            anyhow::bail!(
                                "ambiguous conversation {conversation_id} exists in multiple mailboxes ({}) — specify mailbox_id",
                                ids.join(", ")
                            );
                        }
                        matches.into_iter().next().map(|c| c.mailbox_id)
                    }
                };
                hub.store()
                    .mark_read_in(resolved_mb.as_ref(), conversation_id)?;
                if let Ok(views) = hub.store().list_conversation_views()
                    && let Some(updated) = views.into_iter().find(|c| {
                        c.conversation_id == conversation_id
                            && resolved_mb
                                .as_ref()
                                .map(|mb| &c.mailbox_id == mb)
                                .unwrap_or(true)
                    })
                {
                    hub.emit_event(IpcEvent::ContactUpdated {
                        conversation: updated,
                    });
                }
                Ok(IpcResponseData::Ok)
            }
            IpcCommand::CreateGroup { name, members } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .create_group(name, members)
                    .await
                    .map(|_| IpcResponseData::Ok)
            }
            IpcCommand::AddGroupMember { group_id, member } => {
                let engine = hub
                    .engine_for_conversation(target_mailbox.as_ref(), group_id)
                    .await?;
                engine
                    .add_group_member(group_id, member)
                    .await
                    .map(|()| IpcResponseData::Ok)
            }
            IpcCommand::RemoveGroupMember { group_id, member } => {
                let engine = hub
                    .engine_for_conversation(target_mailbox.as_ref(), group_id)
                    .await?;
                engine
                    .remove_group_member(group_id, member)
                    .await
                    .map(|()| IpcResponseData::Ok)
            }
            IpcCommand::ApproveContact { peer } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .approve_contact(&peer)
                    .await
                    .map(|()| IpcResponseData::Ok)
            }
            IpcCommand::RemoveContact { peer } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .remove_contact(&peer)
                    .await
                    .map(|()| IpcResponseData::Ok)
            }
            IpcCommand::InviteEmail { email } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine.invite_email(email).await.map(|()| IpcResponseData::Ok)
            }
            IpcCommand::IssueInviteCode => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .issue_invite_code()
                    .await
                    .map(|res| IpcResponseData::InviteCode {
                        token: res.token,
                        expires_at: res.expires_at,
                    })
            }
            IpcCommand::AcceptInvite { token } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .accept_invite(token)
                    .await
                    .map(|_| IpcResponseData::Ok)
            }
            IpcCommand::SetContactEmail { peer, email } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .set_contact_email(&peer, &email)
                    .map(|()| IpcResponseData::Ok)
            }
            IpcCommand::VerifyDevice {
                peer,
                device_id,
                expected_fingerprint,
            } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .verify_device(&peer, device_id, expected_fingerprint)
                    .await
                    .map(|(fingerprint, trusted)| IpcResponseData::DeviceFingerprint {
                        peer,
                        device_id,
                        fingerprint,
                        trusted,
                    })
            }
            IpcCommand::ListPeerDevices { peer } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .list_peer_devices(&peer)
                    .await
                    .map(|(roster_seq, devices)| IpcResponseData::PeerDevices {
                        peer,
                        roster_seq,
                        devices,
                    })
            }
            IpcCommand::PinDevice { peer, entry } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                let device_id = entry.device_id;
                let fingerprint = oc_crypto::safety_fingerprint(
                    &peer,
                    entry.device_id,
                    &entry.ik_sign_pub,
                    &entry.ik_dh_pub,
                );
                engine
                    .pin_trusted_device(&peer, entry)
                    .await
                    .map(|()| IpcResponseData::DeviceFingerprint {
                        peer,
                        device_id,
                        fingerprint,
                        trusted: true,
                    })
            }
            IpcCommand::AuthorizeOwnDevice { entry } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .publish_own_device_roster(vec![entry], vec![])
                    .await
                    .map(|()| IpcResponseData::Ok)
            }
            IpcCommand::RevokeOwnDevice { device_id } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .revoke_own_device(device_id)
                    .await
                    .map(|()| IpcResponseData::Ok)
            }
            IpcCommand::GrantMediaPermit {
                sender,
                allow_file,
                allow_voice,
                online_only,
                max_bytes,
            } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .grant_media_permit(&sender, allow_file, allow_voice, online_only, max_bytes)
                    .await
                    .map(IpcResponseData::Permit)
            }
            IpcCommand::RevokeMediaPermit { sender } => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .revoke_media_permit(&sender)
                    .await
                    .map(|()| IpcResponseData::Ok)
            }
            IpcCommand::ListMediaPermits => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                engine
                    .list_media_permits()
                    .await
                    .map(IpcResponseData::Permits)
            }
            IpcCommand::SendMedia {
                conversation_id,
                kind,
                path,
                duration_ms,
                caption,
                reply_to,
            } => {
                let engine = hub
                    .engine_for_conversation(target_mailbox.as_ref(), conversation_id)
                    .await?;
                engine
                    .send_media(
                        conversation_id,
                        kind,
                        Path::new(&path),
                        duration_ms,
                        caption,
                        reply_to,
                    )
                    .await
                    .map(|id| IpcResponseData::Queued { id })
            }
            IpcCommand::DownloadMedia {
                message_id,
                output_dir,
            } => {
                let row = if let Some(ref mb) = target_mailbox {
                    hub.store()
                        .get_media_attachment_in(mb, message_id)?
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "no media attachment found for {message_id} in mailbox '{mb}'"
                            )
                        })?
                } else {
                    let matches = hub.store().find_media_attachments_by_id(message_id)?;
                    match matches.len() {
                        0 => anyhow::bail!("no media attachment found for {message_id}"),
                        1 => matches.into_iter().next().expect("one match"),
                        _ => {
                            let ids: Vec<String> =
                                matches.iter().map(|r| r.mailbox_id.to_string()).collect();
                            anyhow::bail!(
                                "ambiguous media attachment {message_id} exists in multiple mailboxes ({}) — specify mailbox_id",
                                ids.join(", ")
                            )
                        }
                    }
                };
                let engine = hub.engine_for(Some(&row.mailbox_id)).await?;
                let out_path = output_dir.as_deref().map(Path::new);
                let (saved, meta) = engine.download_media(message_id, out_path).await?;
                Ok(IpcResponseData::MediaSaved {
                    message_id,
                    path: saved.display().to_string(),
                    filename: meta.filename,
                    mime_type: meta.mime_type,
                    size_bytes: meta.size_bytes,
                })
            }
            IpcCommand::RotateCert => {
                let engine = hub.engine_for(target_mailbox.as_ref()).await?;
                let device_id = engine.own_device_id().await;
                let (new_tls_cert_fp, spk_id, cert_days_remaining) =
                    engine.rotate_device_credentials().await?;
                Ok(IpcResponseData::CertRotated {
                    device_id,
                    new_tls_cert_fp,
                    spk_id,
                    cert_days_remaining,
                })
            }
            IpcCommand::EraseConversation { conversation_id } => {
                let engine = hub
                    .engine_for_conversation(target_mailbox.as_ref(), conversation_id)
                    .await?;
                let mb = engine.mailbox_id().clone();
                let (messages_deleted, files_shredded) =
                    hub.store().erase_conversation(&mb, conversation_id)?;
                hub.emit_event(IpcEvent::ConversationErased {
                    mailbox_id: Some(mb),
                    conversation_id,
                });
                Ok(IpcResponseData::Erased {
                    messages_deleted,
                    files_shredded,
                })
            }
            IpcCommand::EraseAll => {
                let (messages_deleted, files_shredded) =
                    hub.store().erase_all_history(target_mailbox.as_ref())?;
                hub.emit_event(IpcEvent::AllHistoryErased {
                    mailbox_id: target_mailbox,
                });
                Ok(IpcResponseData::Erased {
                    messages_deleted,
                    files_shredded,
                })
            }
            IpcCommand::SyncNow => {
                if let Some(mb) = target_mailbox.as_ref() {
                    let engine = hub.engine_for(Some(mb)).await?;
                    engine.trigger_wakeup();
                    engine.sync_once().await?;
                } else {
                    hub.trigger_wakeup_all().await;
                    hub.sync_all_once().await?;
                }
                Ok(IpcResponseData::Ok)
            }
            IpcCommand::Shutdown => {
                hub.request_shutdown().await;
                Ok(IpcResponseData::Ok)
            }
            IpcCommand::Subscribe => Ok(IpcResponseData::Ok),
        }
    }
    .await;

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
