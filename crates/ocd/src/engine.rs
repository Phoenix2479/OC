use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use oc_crypto::{
    DeviceSecrets, WrapContext, accept_session_and_decrypt, decrypt_inbox_envelope,
    encrypt_shared_body, initiate_session, safety_fingerprint, sign_device_roster,
    sign_group_roster, verify_device_roster_update, verify_group_roster_update,
    verify_prekey_bundle, wrap_content_key,
};
use oc_proto::{
    Address, BodyAadContext, ClaimId, ConnectionState, ConversationId, ConversationKind,
    DeliveryStatus, DeviceId, EmailAddress, EnrollClaimRequest, EnrollUri, EpochId, InboxEnvelope,
    IpcEvent, MailboxId, MessageId, PlaintextFrame, PrekeyBundle, ProfileName, RosterDeviceEntry,
    SendMessageRequest, ServerStreamEvent, Sha256Hex, StatusSnapshot, SuiteId,
};
use tokio::sync::{Mutex, RwLock, broadcast, oneshot};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::net::{MailboxClient, SendOutcome};
use crate::notify::notify_new_message;
use crate::secrets::{AccountSecretBundle, KeyStore, KeyStoreMode};
use crate::store::{AccountRow, DeviceAlertRow, LocalStore, now_millis};
use crate::tls::generate_client_tls_cert;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub keystore_mode: KeyStoreMode,
    pub notifications_enabled: bool,
    pub mailbox_id: MailboxId,
}

impl DaemonConfig {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            keystore_mode: KeyStoreMode::AutoKeyring,
            notifications_enabled: true,
            mailbox_id: MailboxId::primary(),
        }
    }
}

/// Core local messaging engine owned by `ocd`.
///
/// Manages key material, locally verified `DeviceRoster` / `GroupRoster` state, atomic
/// Hybrid PQC Double Ratchet + SQLite outbox/inbox commits, WebSocket live sync, and
/// live IPC event broadcasting.
pub struct DaemonEngine {
    cfg: DaemonConfig,
    store: Arc<LocalStore>,
    keystore: KeyStore,
    secrets: Mutex<AccountSecretBundle>,
    client: MailboxClient,
    /// Serializes ratchet/outbox/inbox mutations cleanly inside this process.
    sync_lock: Mutex<()>,
    connection: RwLock<ConnectionState>,
    events_tx: broadcast::Sender<IpcEvent>,
}

impl DaemonEngine {
    /// Bootstraps a brand-new device onto an `oc-server` using an `oc-enroll://v1?...` URI,
    /// persists keys into `KeyStore` + account metadata into `LocalStore`, and returns the
    /// ready-to-run `DaemonEngine`.
    pub async fn enroll_with_uri(
        cfg: DaemonConfig,
        profile: ProfileName,
        enroll_uri: &EnrollUri,
    ) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(&cfg.state_dir)?;
        let device_secrets = DeviceSecrets::generate(profile.clone(), 16)?;
        let (cert_pem, key_pem) = generate_client_tls_cert(device_secrets.device_id)?;
        let bundle = device_secrets.prekey_bundle(Some(cert_pem.clone()));

        let claim_req = EnrollClaimRequest {
            code: enroll_uri.code.clone(),
            claim_id: ClaimId::new_v4(),
            device_id: device_secrets.device_id,
            tls_cert_pem: cert_pem.clone(),
            prekey_bundle: bundle,
        };
        let claimed = MailboxClient::claim_enrollment(
            enroll_uri.url.as_str(),
            &enroll_uri.server_cert_pin,
            &claim_req,
        )
        .await?;

        let secret_bundle = AccountSecretBundle {
            mailbox_id: cfg.mailbox_id.clone(),
            mailbox_url: enroll_uri.url.as_str().trim_end_matches('/').to_owned(),
            server_cert_pin: enroll_uri.server_cert_pin.clone(),
            server_cert_pem: claimed.server_cert_pem,
            device_secrets,
            client_tls_cert_pem: cert_pem,
            client_tls_key_pem: key_pem,
            bearer_token: claimed.token,
        };

        let store = LocalStore::open(cfg.state_dir.join("client.db"))?;
        let keystore = KeyStore::new(&cfg.state_dir, cfg.keystore_mode);
        keystore.save(&secret_bundle).await?;
        store.upsert_account(&AccountRow {
            mailbox_id: cfg.mailbox_id.clone(),
            profile: secret_bundle.device_secrets.profile.clone(),
            device_id: secret_bundle.device_secrets.device_id,
            mailbox_url: secret_bundle.mailbox_url.clone(),
            server_cert_pin: secret_bundle.server_cert_pin.clone(),
            own_email: None,
        })?;
        // Pin own device into own trusted roster immediately.
        store.pin_trusted_device(
            &cfg.mailbox_id,
            &secret_bundle.device_secrets.profile,
            secret_bundle.device_secrets.roster_entry(),
        )?;

        Self::open(cfg).await
    }

    /// Opens an already-enrolled `DaemonEngine` from `<state_dir>/client.db` + `KeyStore`.
    pub async fn open(cfg: DaemonConfig) -> anyhow::Result<Arc<Self>> {
        let store = Arc::new(LocalStore::open(cfg.state_dir.join("client.db"))?);
        let keystore = KeyStore::new(&cfg.state_dir, cfg.keystore_mode);
        let bundle = keystore
            .load(&cfg.mailbox_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("no enrolled account found for mailbox '{}'", cfg.mailbox_id))?;

        let client = MailboxClient::new(
            bundle.mailbox_url.clone(),
            bundle.server_cert_pin.clone(),
            bundle.client_tls_cert_pem.clone(),
            bundle.client_tls_key_pem.clone(),
            bundle.bearer_token.clone(),
        )?;

        let (events_tx, _) = broadcast::channel(256);

        Ok(Arc::new(Self {
            cfg,
            store,
            keystore,
            secrets: Mutex::new(bundle),
            client,
            sync_lock: Mutex::new(()),
            connection: RwLock::new(ConnectionState::Offline),
            events_tx,
        }))
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<IpcEvent> {
        self.events_tx.subscribe()
    }

    pub fn store(&self) -> &LocalStore {
        &self.store
    }

    pub fn mailbox_id(&self) -> &MailboxId {
        &self.cfg.mailbox_id
    }

    pub async fn own_profile(&self) -> ProfileName {
        self.secrets.lock().await.device_secrets.profile.clone()
    }

    pub async fn own_device_id(&self) -> DeviceId {
        self.secrets.lock().await.device_secrets.device_id
    }

    pub async fn own_roster_entry(&self) -> RosterDeviceEntry {
        self.secrets.lock().await.device_secrets.roster_entry()
    }

    pub async fn status_snapshot(&self) -> anyhow::Result<StatusSnapshot> {
        let bundle = self.secrets.lock().await;
        let conn = *self.connection.read().await;
        Ok(StatusSnapshot {
            mailbox_id: self.cfg.mailbox_id.clone(),
            profile: bundle.device_secrets.profile.clone(),
            device_id: bundle.device_secrets.device_id,
            mailbox_url: bundle.mailbox_url.clone(),
            connection: conn,
            total_unread: self.store.total_unread()?,
        })
    }

    /// Explicitly pins a peer's (or own additional) device after out-of-band Safety Fingerprint check.
    pub fn pin_trusted_device(
        &self,
        profile: &ProfileName,
        entry: RosterDeviceEntry,
    ) -> anyhow::Result<()> {
        self.store
            .pin_trusted_device(&self.cfg.mailbox_id, profile, entry)
    }

    /// Publishes an initial or updated signed `DeviceRoster` for our own profile (e.g., when
    /// linking a second device or revoking a lost device).
    pub async fn publish_own_device_roster(
        &self,
        add_devices: Vec<RosterDeviceEntry>,
        revoke_devices: Vec<DeviceId>,
    ) -> anyhow::Result<()> {
        let _guard = self.sync_lock.lock().await;
        let bundle = self.secrets.lock().await;
        let profile = bundle.device_secrets.profile.clone();

        let mut rec = self.store.get_trusted_roster(&self.cfg.mailbox_id, &profile)?;
        rec.active_devices
            .entry(bundle.device_secrets.device_id)
            .or_insert_with(|| bundle.device_secrets.roster_entry());
        for d in add_devices {
            rec.active_devices.insert(d.device_id, d);
        }
        for r in &revoke_devices {
            rec.active_devices.remove(r);
        }

        let next_seq = rec.roster_seq + 1;
        let active_vec: Vec<RosterDeviceEntry> = rec.active_devices.values().cloned().collect();
        let roster = sign_device_roster(
            &bundle.device_secrets,
            next_seq,
            active_vec,
            revoke_devices,
        )?;
        drop(bundle);

        self.client.put_device_roster(&roster).await?;
        self.store.save_trusted_roster(
            &self.cfg.mailbox_id,
            &profile,
            next_seq,
            &rec.active_devices,
        )?;
        Ok(())
    }

    /// Fetches `profile`'s server device roster & prekey bundles, strictly verifying any roster
    /// update against locally trusted devices (NEVER silently trusting server-injected devices!).
    /// Returns verified `PrekeyBundle`s ONLY for locally trusted devices.
    pub async fn sync_profile_devices(
        &self,
        profile: &ProfileName,
    ) -> anyhow::Result<BTreeMap<DeviceId, PrekeyBundle>> {
        let resp = self.client.fetch_profile_devices(profile).await?;
        let mut trusted = self.store.get_trusted_roster(&self.cfg.mailbox_id, profile)?;

        if let Some(ref candidate_roster) = resp.roster {
            if candidate_roster.roster_seq > trusted.roster_seq {
                match verify_device_roster_update(
                    profile,
                    trusted.roster_seq,
                    &trusted.active_devices,
                    candidate_roster,
                ) {
                    Ok(()) => {
                        let mut new_map = BTreeMap::new();
                        for entry in &candidate_roster.active_devices {
                            new_map.insert(entry.device_id, entry.clone());
                        }
                        self.store.save_trusted_roster(
                            &self.cfg.mailbox_id,
                            profile,
                            candidate_roster.roster_seq,
                            &new_map,
                        )?;
                        trusted.roster_seq = candidate_roster.roster_seq;
                        trusted.active_devices = new_map;
                    }
                    Err(err) => {
                        tracing::warn!(%profile, error = %err, "rejected unverified DeviceRoster from server");
                        for entry in &candidate_roster.active_devices {
                            if !trusted.active_devices.contains_key(&entry.device_id) {
                                self.emit_unverified_device_alert(
                                    profile,
                                    entry.device_id,
                                    &entry.ik_sign_pub,
                                    &entry.ik_dh_pub,
                                    "unverified_new_device",
                                )?;
                            }
                        }
                    }
                }
            }
        }

        // Only return PrekeyBundles matching locally trusted active devices; alert on any rogue bundle.
        let mut verified_bundles = BTreeMap::new();
        for b in resp.bundles {
            if let Some(trusted_entry) = trusted.active_devices.get(&b.device_id) {
                if verify_prekey_bundle(&b, Some(&trusted_entry.ik_sign_pub)).is_ok()
                    && b.ik_dh_pub == trusted_entry.ik_dh_pub
                {
                    verified_bundles.insert(b.device_id, b);
                } else {
                    self.emit_unverified_device_alert(
                        profile,
                        b.device_id,
                        &b.ik_sign_pub,
                        &b.ik_dh_pub,
                        "key_mismatch_for_trusted_device",
                    )?;
                }
            } else {
                self.emit_unverified_device_alert(
                    profile,
                    b.device_id,
                    &b.ik_sign_pub,
                    &b.ik_dh_pub,
                    "unverified_new_device",
                )?;
            }
        }

        Ok(verified_bundles)
    }

    fn emit_unverified_device_alert(
        &self,
        profile: &ProfileName,
        device_id: DeviceId,
        ik_sign_pub: &str,
        ik_dh_pub: &str,
        reason: &str,
    ) -> anyhow::Result<()> {
        let fp = safety_fingerprint(profile, device_id, ik_sign_pub, ik_dh_pub);
        self.store.record_device_alert(
            &self.cfg.mailbox_id,
            &DeviceAlertRow {
                profile: profile.clone(),
                device_id,
                ik_sign_pub: ik_sign_pub.to_owned(),
                ik_dh_pub: ik_dh_pub.to_owned(),
                fingerprint: fp.clone(),
                reason: reason.to_owned(),
            },
        )?;
        let _ = self.events_tx.send(IpcEvent::DeviceAlert {
            peer: profile.clone(),
            reason: reason.to_owned(),
            device_id,
            fingerprint: fp,
        });
        Ok(())
    }

    pub async fn approve_contact(&self, peer: &ProfileName) -> anyhow::Result<()> {
        self.client.approve_contact(peer).await?;
        self.sync_conversations().await?;
        Ok(())
    }

    pub async fn remove_contact(&self, peer: &ProfileName) -> anyhow::Result<()> {
        self.client.remove_contact(peer).await?;
        self.sync_conversations().await?;
        Ok(())
    }

    pub async fn invite_email(&self, email: EmailAddress) -> anyhow::Result<()> {
        self.client.send_invite(email).await
    }

    pub async fn accept_invite(&self, token: String) -> anyhow::Result<ProfileName> {
        let res = self.client.accept_invite(token).await?;
        self.sync_conversations().await?;
        Ok(res.peer)
    }

    pub fn set_contact_email(
        &self,
        peer: &ProfileName,
        email: &EmailAddress,
    ) -> anyhow::Result<()> {
        self.store
            .set_contact_email(&self.cfg.mailbox_id, peer, email)
    }

    pub async fn verify_device(
        &self,
        peer: &ProfileName,
        device_id: DeviceId,
    ) -> anyhow::Result<(Sha256Hex, bool)> {
        // If there's a pending alert for this device, promote it into trusted_rosters!
        let alerts = self.store.list_device_alerts(&self.cfg.mailbox_id)?;
        if let Some(alert) = alerts
            .into_iter()
            .find(|a| &a.profile == peer && a.device_id == device_id)
        {
            self.store.pin_trusted_device(
                &self.cfg.mailbox_id,
                peer,
                RosterDeviceEntry {
                    device_id: alert.device_id,
                    ik_sign_pub: alert.ik_sign_pub,
                    ik_dh_pub: alert.ik_dh_pub,
                },
            )?;
            return Ok((alert.fingerprint, true));
        }
        let rec = self.store.get_trusted_roster(&self.cfg.mailbox_id, peer)?;
        if let Some(entry) = rec.active_devices.get(&device_id) {
            let fp = safety_fingerprint(peer, entry.device_id, &entry.ik_sign_pub, &entry.ik_dh_pub);
            return Ok((fp, true));
        }
        anyhow::bail!("no known device {device_id} for '{peer}'")
    }

    /// Creates a new encrypted small group conversation (Phase 1G), signing its initial `GroupRoster`.
    pub async fn create_group(
        &self,
        name: String,
        mut members: Vec<ProfileName>,
    ) -> anyhow::Result<ConversationId> {
        let bundle = self.secrets.lock().await;
        let own = bundle.device_secrets.profile.clone();
        if !members.contains(&own) {
            members.push(own.clone());
        }
        let group_id = ConversationId::new_v4();
        let roster = sign_group_roster(
            &bundle.device_secrets,
            group_id,
            name,
            1,
            vec![own],
            members,
        )?;
        drop(bundle);

        self.client.create_group(&roster).await?;
        self.sync_conversations().await?;
        Ok(group_id)
    }

    /// Syncs active conversations from `oc-server`, validating any `GroupRoster` signatures
    /// against locally trusted admin device keys before adopting them!
    pub async fn sync_conversations(&self) -> anyhow::Result<()> {
        let own_profile = self.own_profile().await;
        let server_convs = self.client.list_conversations().await?;
        let mut accepted_convs = Vec::with_capacity(server_convs.len());

        for conv in server_convs {
            if conv.kind == ConversationKind::Group {
                if let Some(ref candidate) = conv.group_roster {
                    let prev_group = self
                        .store
                        .get_conversation(conv.conversation_id)?
                        .and_then(|c| c.group_roster);
                    let lookup = |p: &ProfileName, d: DeviceId| -> Option<String> {
                        self.store
                            .get_trusted_roster(&self.cfg.mailbox_id, p)
                            .ok()?
                            .active_devices
                            .get(&d)
                            .map(|e| e.ik_sign_pub.clone())
                    };
                    if let Err(err) =
                        verify_group_roster_update(prev_group.as_ref(), candidate, lookup)
                    {
                        tracing::warn!(
                            group_id = %conv.conversation_id,
                            error = %err,
                            "rejected unverified GroupRoster from server"
                        );
                        continue;
                    }
                } else {
                    continue;
                }
            }
            accepted_convs.push(conv);
        }

        self.store
            .sync_conversations(&self.cfg.mailbox_id, &own_profile, &accepted_convs)?;

        for view in self.store.list_conversation_views()? {
            let _ = self
                .events_tx
                .send(IpcEvent::ContactUpdated { conversation: view });
        }
        Ok(())
    }

    /// Encrypts a text message for all locally trusted devices of the conversation's members
    /// (plus own other trusted devices for self-sync) and commits BOTH the updated Double Ratchet
    /// states AND the `outbox` row inside ONE atomic SQLite transaction — without sending over
    /// the network yet.
    ///
    /// Keeping `queue_text` atomic and separate from `flush_outbox` makes offline queueing and
    /// crash recovery completely deterministic.
    pub async fn queue_text(
        &self,
        conversation_id: ConversationId,
        text: String,
        reply_to: Option<MessageId>,
    ) -> anyhow::Result<MessageId> {
        let _guard = self.sync_lock.lock().await;
        let conv = self
            .store
            .get_conversation(conversation_id)?
            .ok_or_else(|| anyhow::anyhow!("unknown conversation {conversation_id}"))?;
        if !conv.active {
            anyhow::bail!("conversation is no longer active");
        }

        let timestamp_ms = now_millis();
        let frame = PlaintextFrame::text(timestamp_ms, text.clone(), reply_to)?;
        let msg_id = MessageId::new_v4();
        let own_profile = self.own_profile().await;
        let own_device = self.own_device_id().await;

        let (send_req, updated_sessions) = self
            .build_encrypted_request(
                &conv.members,
                conversation_id,
                conv.epoch,
                msg_id,
                &frame,
                &own_profile,
                own_device,
            )
            .await?;

        self.store.commit_queued_send(
            &self.cfg.mailbox_id,
            conversation_id,
            conv.epoch,
            &own_profile,
            &text,
            reply_to,
            &send_req,
            &updated_sessions,
            timestamp_ms,
        )?;

        let _ = self.events_tx.send(IpcEvent::MessageStatus {
            conversation_id,
            id: msg_id,
            status: DeliveryStatus::Queued,
        });

        Ok(msg_id)
    }

    /// Convenience: queues atomically and immediately attempts to flush to `oc-server`.
    /// If the mailbox is offline, the message safely stays `Queued` in local SQLite.
    pub async fn send_text(
        &self,
        conversation_id: ConversationId,
        text: String,
        reply_to: Option<MessageId>,
    ) -> anyhow::Result<MessageId> {
        let id = self.queue_text(conversation_id, text, reply_to).await?;
        let _ = self.flush_outbox().await;
        Ok(id)
    }

    /// Flushes all `Queued` outbox rows to `oc-server`, handling `409 StaleDevices` by
    /// dropping revoked devices, re-wrapping atomically, and retrying.
    pub async fn flush_outbox(&self) -> anyhow::Result<()> {
        let _guard = self.sync_lock.lock().await;
        let queued = self
            .store
            .list_outbox_by_status(&self.cfg.mailbox_id, DeliveryStatus::Queued)?;
        let own_profile = self.own_profile().await;
        let own_device = self.own_device_id().await;

        for row in queued {
            match self.client.post_message(&row.send_request).await? {
                SendOutcome::Accepted(_) => {
                    self.store.update_outbox_status(row.id, DeliveryStatus::Sent)?;
                    let _ = self.events_tx.send(IpcEvent::MessageStatus {
                        conversation_id: row.conversation_id,
                        id: row.id,
                        status: DeliveryStatus::Sent,
                    });
                }
                SendOutcome::Cancelled => {
                    self.store
                        .update_outbox_status(row.id, DeliveryStatus::Cancelled)?;
                    let _ = self.events_tx.send(IpcEvent::MessageStatus {
                        conversation_id: row.conversation_id,
                        id: row.id,
                        status: DeliveryStatus::Cancelled,
                    });
                }
                SendOutcome::StaleDevices(stale) => {
                    tracing::info!(
                        message_id = %row.id,
                        revoked = ?stale.revoked,
                        "409 StaleDevices: pruning revoked targets and re-wrapping"
                    );
                    let Some(conv) = self.store.get_conversation(row.conversation_id)? else {
                        continue;
                    };
                    // Drop revoked devices from locally cached trusted rosters for all conversation members.
                    for member in &conv.members {
                        let mut rec = self
                            .store
                            .get_trusted_roster(&self.cfg.mailbox_id, member)?;
                        let mut changed = false;
                        for rev in &stale.revoked {
                            if rec.active_devices.remove(rev).is_some() {
                                changed = true;
                            }
                        }
                        if changed {
                            self.store.save_trusted_roster(
                                &self.cfg.mailbox_id,
                                member,
                                rec.roster_seq,
                                &rec.active_devices,
                            )?;
                        }
                    }

                    // Re-wrap for remaining trusted active devices under the SAME message_id!
                    let frame = PlaintextFrame::text(
                        row.created_at_ms,
                        row.plaintext_body.clone(),
                        row.reply_to,
                    )?;
                    let (new_req, updated_sessions) = self
                        .build_encrypted_request(
                            &conv.members,
                            row.conversation_id,
                            row.epoch,
                            row.id,
                            &frame,
                            &own_profile,
                            own_device,
                        )
                        .await?;

                    self.store.commit_rewrapped_outbox(
                        &self.cfg.mailbox_id,
                        row.conversation_id,
                        row.epoch,
                        &stale.revoked,
                        &updated_sessions,
                        &new_req,
                    )?;

                    if let SendOutcome::Accepted(_) = self.client.post_message(&new_req).await? {
                        self.store.update_outbox_status(row.id, DeliveryStatus::Sent)?;
                        let _ = self.events_tx.send(IpcEvent::MessageStatus {
                            conversation_id: row.conversation_id,
                            id: row.id,
                            status: DeliveryStatus::Sent,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_encrypted_request(
        &self,
        members: &[ProfileName],
        conversation_id: ConversationId,
        epoch: EpochId,
        msg_id: MessageId,
        frame: &PlaintextFrame,
        own_profile: &ProfileName,
        own_device: DeviceId,
    ) -> anyhow::Result<(SendMessageRequest, Vec<(DeviceId, oc_crypto::RatchetSession)>)> {
        // Collect locally trusted targets for all conversation members (including own other devices).
        let mut targets: Vec<(ProfileName, RosterDeviceEntry, bool)> = Vec::new();
        for member in members {
            let rec = self
                .store
                .get_trusted_roster(&self.cfg.mailbox_id, member)?;
            for entry in rec.active_devices.values() {
                if entry.device_id == own_device {
                    continue;
                }
                targets.push((member.clone(), entry.clone(), member == own_profile));
            }
        }

        if targets.is_empty() {
            anyhow::bail!("no locally trusted target devices for this conversation (verify peer first)");
        }

        let sender_addr = Address::local(own_profile.clone());
        let body_aad = BodyAadContext::new(
            SuiteId::HybridPqxdhDoubleRatchetV1,
            conversation_id,
            &sender_addr,
            own_device,
            msg_id,
            epoch,
            frame.kind,
            None,
        );
        let encrypted_body = encrypt_shared_body(frame, &body_aad)?;

        // Lazily fetch prekey bundles only for profiles that have a target lacking an active session.
        let mut fetched_bundles: BTreeMap<ProfileName, BTreeMap<DeviceId, PrekeyBundle>> =
            BTreeMap::new();
        let mut wrapped_keys = Vec::with_capacity(targets.len());
        let mut updated_sessions = Vec::with_capacity(targets.len());

        for (target_profile, entry, self_sync) in targets {
            let existing = self.store.load_session(
                &self.cfg.mailbox_id,
                entry.device_id,
                conversation_id,
                epoch,
            )?;

            let (mut session, pqxdh_init) = if let Some(sess) = existing {
                (sess, None)
            } else {
                if !fetched_bundles.contains_key(&target_profile) {
                    let map = self.sync_profile_devices(&target_profile).await?;
                    fetched_bundles.insert(target_profile.clone(), map);
                }
                let bundle = fetched_bundles
                    .get(&target_profile)
                    .and_then(|m| m.get(&entry.device_id))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "no verified prekey bundle available on server for device {}",
                            entry.device_id
                        )
                    })?;
                let own_secrets = self.secrets.lock().await;
                let (sess, init) = initiate_session(
                    &own_secrets.device_secrets,
                    bundle,
                    &entry.ik_sign_pub,
                    conversation_id,
                    epoch,
                )?;
                (sess, Some(init))
            };

            let wrap_ctx = WrapContext {
                suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
                conversation_id,
                sender_address: &sender_addr,
                sender_device: own_device,
                target_device: entry.device_id,
                self_sync,
                message_id: msg_id,
                epoch,
                kind: frame.kind,
                permit: None,
            };
            let wrapped = wrap_content_key(&mut session, &encrypted_body, &wrap_ctx, pqxdh_init)?;
            wrapped_keys.push(wrapped);
            updated_sessions.push((entry.device_id, session));
        }

        let send_req = SendMessageRequest {
            id: msg_id,
            suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
            conversation_id,
            epoch,
            kind: frame.kind,
            permit: None,
            encrypted_body: encrypted_body.encrypted_body_b64.clone(),
            body_hash: encrypted_body.body_hash.clone(),
            wrapped_keys,
        };
        Ok((send_req, updated_sessions))
    }

    /// Processes one incoming `InboxEnvelope` (from `/v1/inbox` or live `/v1/stream`),
    /// committing the updated ratchet + decrypted message atomically before calling `/ack`,
    /// or rejecting & quarantining permanently invalid/tampered envelopes so they never loop.
    pub async fn process_incoming_envelope(&self, env: InboxEnvelope) -> anyhow::Result<()> {
        let _guard = self.sync_lock.lock().await;
        if self
            .store
            .is_quarantined(&self.cfg.mailbox_id, env.sender_device, env.message_id)?
        {
            let _ = self
                .client
                .reject_delivery(env.sender_device, env.message_id)
                .await;
            return Ok(());
        }

        // Ensure conversation exists locally (if this arrived via live WS before list refresh).
        if self.store.get_conversation(env.conversation_id)?.is_none() {
            let _ = self.sync_conversations().await;
        }

        let sender_profile = env.sender_address.local_part().clone();
        let mut trusted = self
            .store
            .get_trusted_roster(&self.cfg.mailbox_id, &sender_profile)?;
        if !trusted.active_devices.contains_key(&env.sender_device) {
            let _ = self.sync_profile_devices(&sender_profile).await;
            trusted = self
                .store
                .get_trusted_roster(&self.cfg.mailbox_id, &sender_profile)?;
        }

        let Some(sender_entry) = trusted.active_devices.get(&env.sender_device).cloned() else {
            tracing::warn!(
                sender = %sender_profile,
                device = %env.sender_device,
                "rejecting envelope from unverified sender device"
            );
            self.quarantine_and_reject(env.sender_device, env.message_id, "untrusted_sender_device")
                .await;
            return Ok(());
        };

        let own_device = self.own_device_id().await;
        let existing_sess = self.store.load_session(
            &self.cfg.mailbox_id,
            env.sender_device,
            env.conversation_id,
            env.epoch,
        )?;

        let decrypted = if let Some(mut sess) = existing_sess {
            match decrypt_inbox_envelope(&mut sess, &env, own_device) {
                Ok(frame) => Ok((sess, frame, false)),
                Err(err) => Err(err),
            }
        } else if env.wrapped_key.pqxdh_init.is_some() {
            let mut bundle = self.secrets.lock().await;
            match accept_session_and_decrypt(
                &mut bundle.device_secrets,
                &env,
                &sender_entry.ik_sign_pub,
                &sender_entry.ik_dh_pub,
            ) {
                Ok((sess, frame)) => {
                    // Persist updated secrets (OPK consumed) right away.
                    let snapshot = bundle.clone();
                    drop(bundle);
                    self.keystore.save(&snapshot).await?;
                    Ok((sess, frame, true))
                }
                Err(err) => Err(err),
            }
        } else {
            Err(oc_crypto::CryptoError::DecryptFailed)
        };

        let (updated_sess, frame, _used_pqxdh) = match decrypted {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(
                    message_id = %env.message_id,
                    error = %err,
                    "malformed or tampered envelope rejected and quarantined"
                );
                self.quarantine_and_reject(env.sender_device, env.message_id, &err.to_string())
                    .await;
                return Ok(());
            }
        };

        let maybe_view = self.store.commit_decrypted_message(
            &self.cfg.mailbox_id,
            env.sender_device,
            env.conversation_id,
            env.epoch,
            &updated_sess,
            env.message_id,
            &env.sender_address,
            env.wrapped_key.self_sync,
            frame.kind,
            &frame.body,
            frame.sent_at_ms,
            frame.reply_to,
        )?;

        self.client
            .ack_delivery(env.sender_device, env.message_id)
            .await?;

        if let Some(view) = maybe_view {
            let is_incoming = !view.outgoing;
            let _ = self.events_tx.send(IpcEvent::MessageReceived {
                conversation_id: env.conversation_id,
                message: view,
            });
            if is_incoming {
                notify_new_message(self.cfg.notifications_enabled);
            }
        }
        Ok(())
    }

    async fn quarantine_and_reject(&self, sender: DeviceId, message_id: MessageId, reason: &str) {
        let _ = self
            .store
            .mark_quarantined(&self.cfg.mailbox_id, sender, message_id, reason);
        let _ = self.client.reject_delivery(sender, message_id).await;
    }

    /// Runs a complete HTTP catch-up cycle: sync conversations, flush queued outbox,
    /// drain paginated `/v1/inbox`, and refresh receipts for `Sent` messages.
    pub async fn sync_once(&self) -> anyhow::Result<()> {
        self.sync_conversations().await?;
        self.flush_outbox().await?;

        let mut after = 0i64;
        loop {
            let batch = self.client.fetch_inbox(after, 50).await?;
            let count = batch.len();
            for env in batch {
                after = env.seq;
                self.process_incoming_envelope(env).await?;
            }
            if count < 50 {
                break;
            }
        }

        let sent = self
            .store
            .list_outbox_by_status(&self.cfg.mailbox_id, DeliveryStatus::Sent)?;
        if !sent.is_empty() {
            let ids: Vec<MessageId> = sent.iter().map(|r| r.id).collect();
            let receipts = self.client.post_receipts(ids).await?;
            for item in receipts.receipts {
                if item.status != DeliveryStatus::Sent
                    && let Some(conv_id) =
                        self.store.update_outbox_status(item.id, item.status)?
                {
                    let _ = self.events_tx.send(IpcEvent::MessageStatus {
                        conversation_id: conv_id,
                        id: item.id,
                        status: item.status,
                    });
                }
            }
        }
        Ok(())
    }

    /// Runs the persistent WebSocket `/v1/stream` sync loop with exponential backoff until shutdown.
    pub async fn run_sync_loop(self: Arc<Self>, mut shutdown_rx: oneshot::Receiver<()>) {
        let mut backoff = Duration::from_secs(1);

        loop {
            self.set_connection(ConnectionState::Reconnecting, None).await;
            let connect_res = tokio::select! {
                _ = &mut shutdown_rx => return,
                res = self.client.connect_stream() => res,
            };

            let ws = match connect_res {
                Ok(ws) => ws,
                Err(err) => {
                    self.set_connection(ConnectionState::Offline, Some(err.to_string()))
                        .await;
                    tokio::select! {
                        _ = &mut shutdown_rx => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };

            backoff = Duration::from_secs(1);
            self.set_connection(ConnectionState::Connected, None).await;

            // Catch up any offline mail immediately upon connecting.
            if let Err(err) = self.sync_once().await {
                tracing::warn!(error = %err, "catch-up sync after WS connect failed");
            }

            let (mut sink, mut stream) = ws.split();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        let _ = sink.send(WsMessage::Close(None)).await;
                        return;
                    }
                    next_msg = stream.next() => {
                        match next_msg {
                            Some(Ok(WsMessage::Text(text))) => {
                                if let Ok(ev) = serde_json::from_str::<ServerStreamEvent>(&text) {
                                    self.handle_stream_event(ev).await;
                                }
                            }
                            Some(Ok(WsMessage::Ping(p))) => {
                                if sink.send(WsMessage::Pong(p)).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    async fn handle_stream_event(&self, ev: ServerStreamEvent) {
        match ev {
            ServerStreamEvent::Envelope { envelope } => {
                if let Err(err) = self.process_incoming_envelope(*envelope).await {
                    tracing::warn!(error = %err, "failed to process live envelope");
                }
            }
            ServerStreamEvent::Receipt { id, status } => {
                if let Ok(Some(conv_id)) = self.store.update_outbox_status(id, status) {
                    let _ = self.events_tx.send(IpcEvent::MessageStatus {
                        conversation_id: conv_id,
                        id,
                        status,
                    });
                }
            }
            ServerStreamEvent::ContactUpdated { .. } => {
                let _ = self.sync_conversations().await;
            }
            ServerStreamEvent::RosterUpdated { profile, .. } => {
                let _ = self.sync_profile_devices(&profile).await;
            }
        }
    }

    async fn set_connection(&self, state: ConnectionState, detail: Option<String>) {
        *self.connection.write().await = state;
        let _ = self
            .events_tx
            .send(IpcEvent::ConnectionChanged { state, detail });
    }
}
