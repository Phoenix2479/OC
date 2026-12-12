use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use oc_crypto::{
    DeviceRequestSigner, DeviceSecrets, WrapContext, accept_session_and_decrypt_staged,
    decrypt_inbox_envelope, decrypt_media_blob, encrypt_media_blob, encrypt_shared_body,
    initiate_session, safety_fingerprint, sign_device_roster, sign_group_roster,
    validate_roster_entry_keys, verify_device_roster_update, verify_group_roster_update,
    verify_prekey_bundle, wrap_content_key,
};
use oc_proto::{
    Address, BlobId, BodyAadContext, CERT_EXPIRY_WARN_DAYS, ClaimId, ConnectionState,
    ConversationId, ConversationKind, DeliveryStatus, DeviceId, EmailAddress, EnrollClaimRequest,
    EnrollUri, EpochId, GrantPermitRequest, InboxEnvelope, IpcEvent, IssueInviteCodeResponse,
    MAX_MEDIA_BLOB_BYTES, MailboxId, MediaAttachmentMeta, MediaPermitWire, MessageId, MessageKind,
    PeerDeviceStatus, PermitId, PermitsResponse, PlaintextFrame, PrekeyBundle, ProfileName,
    RevokePermitRequest, RosterDeviceEntry, RotateCertRequest, SendMessageRequest,
    ServerStreamEvent, Sha256Hex, StatusSnapshot, SuiteId, canonical_media_permit_bytes,
    canonical_media_permit_revocation_bytes, canonical_rotate_cert_bytes,
    sanitize_media_filename, validate_ogg_opus_bytes,
};
use rustls_pki_types::pem::PemObject as _;
use tokio::sync::{Mutex, Notify, RwLock, broadcast, oneshot};
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::net::{MailboxClient, SendOutcome};
use crate::notify::notify_new_message;
use crate::secrets::{
    AccountSecretBundle, KeyStore, KeyStoreMode, PendingCertRotation, PendingEnrollment,
    write_file_0600_atomic,
};
use crate::store::{AccountRow, DeviceAlertRow, LocalStore, now_millis};
use crate::tls::generate_client_tls_cert;

/// WebSocket read watchdog: `oc-server` sends a Ping every 30s; if 90s pass with zero frames,
/// treat the TCP socket as half-open (e.g., laptop sleep/wake) and force a clean reconnect.
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Replenish server-side OPKs whenever local unconsumed OPKs fall below this threshold.
const OPK_REPLENISH_THRESHOLD: usize = 8;
const OPK_REPLENISH_BATCH: u32 = 16;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub keystore_mode: KeyStoreMode,
    pub notifications_enabled: bool,
    pub mailbox_id: MailboxId,
    /// Mobile / battery-friendly mode: stretches idle flush and reconnect backoff timers and
    /// relies on explicit wakeup signals (`SIGUSR1` / `SyncNow` / UnifiedPush) to resume sync.
    pub low_power: bool,
}

impl DaemonConfig {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            keystore_mode: KeyStoreMode::AutoKeyring,
            notifications_enabled: true,
            mailbox_id: MailboxId::primary(),
            low_power: false,
        }
    }
}

/// Core local messaging engine owned by `ocd`.
pub struct DaemonEngine {
    cfg: DaemonConfig,
    store: Arc<LocalStore>,
    keystore: KeyStore,
    secrets: Mutex<AccountSecretBundle>,
    client: MailboxClient,
    /// Protects short local ratchet/outbox/inbox critical sections (never held across slow HTTP).
    sync_lock: Mutex<()>,
    connection: RwLock<ConnectionState>,
    events_tx: broadcast::Sender<IpcEvent>,
    flush_wake: Arc<Notify>,
    sync_wake: Arc<Notify>,
}

impl DaemonEngine {
    /// Bootstraps a brand-new device onto an `oc-server` using an `oc-enroll://v1?...` URI.
    ///
    /// Persists `PendingEnrollment` (`claim_id` + keys) to disk (`0600`) BEFORE touching the
    /// network so any drop right after server commit can be resumed cleanly via [`resume_enrollment`].
    pub async fn enroll_with_uri(
        cfg: DaemonConfig,
        profile: ProfileName,
        enroll_uri: &EnrollUri,
    ) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(&cfg.state_dir)?;
        std::fs::set_permissions(&cfg.state_dir, std::fs::Permissions::from_mode(0o700))?;
        let keystore = KeyStore::new(&cfg.state_dir, cfg.keystore_mode);

        let device_secrets = DeviceSecrets::generate(profile.clone(), OPK_REPLENISH_BATCH)?;
        let (cert_pem, key_pem) = generate_client_tls_cert(device_secrets.device_id)?;
        let pending = PendingEnrollment {
            mailbox_id: cfg.mailbox_id.clone(),
            profile,
            enroll_uri: enroll_uri.to_uri_string(),
            claim_id: ClaimId::new_v4(),
            device_secrets,
            client_tls_cert_pem: cert_pem,
            client_tls_key_pem: key_pem,
        };
        keystore.save_pending_enrollment(&pending)?;
        Self::finish_enrollment(cfg, &keystore, pending).await
    }

    /// Resumes an interrupted enrollment claim using the saved `PendingEnrollment` state
    /// (`ochat setup --resume`), re-sending the exact same `(code, claim_id, device_id, tls_cert)`.
    pub async fn resume_enrollment(cfg: DaemonConfig) -> anyhow::Result<Arc<Self>> {
        let keystore = KeyStore::new(&cfg.state_dir, cfg.keystore_mode);
        let pending = keystore
            .load_pending_enrollment(&cfg.mailbox_id)?
            .ok_or_else(|| anyhow::anyhow!("no pending enrollment found to resume"))?;
        Self::finish_enrollment(cfg, &keystore, pending).await
    }

    async fn finish_enrollment(
        cfg: DaemonConfig,
        keystore: &KeyStore,
        mut pending: PendingEnrollment,
    ) -> anyhow::Result<Arc<Self>> {
        let enroll_uri = EnrollUri::parse(&pending.enroll_uri)?;
        let (bundle, max_opk_id) = pending
            .device_secrets
            .prekey_bundle_new_opks(Some(pending.client_tls_cert_pem.clone()));

        let claim_req = EnrollClaimRequest {
            code: enroll_uri.code.clone(),
            claim_id: pending.claim_id,
            device_id: pending.device_secrets.device_id,
            tls_cert_pem: pending.client_tls_cert_pem.clone(),
            prekey_bundle: bundle,
        };
        let claimed = MailboxClient::claim_enrollment(
            enroll_uri.url.as_str(),
            enroll_uri.server_cert_pin.as_ref(),
            &claim_req,
        )
        .await?;

        pending.device_secrets.uploaded_up_to_opk_id = max_opk_id;
        let secret_bundle = AccountSecretBundle {
            mailbox_id: cfg.mailbox_id.clone(),
            mailbox_url: enroll_uri.url.as_str().trim_end_matches('/').to_owned(),
            server_cert_pin: enroll_uri.server_cert_pin.clone(),
            server_cert_pem: claimed.server_cert_pem,
            device_secrets: pending.device_secrets,
            client_tls_cert_pem: pending.client_tls_cert_pem,
            client_tls_key_pem: pending.client_tls_key_pem,
            bearer_token: claimed.token,
        };

        let store = LocalStore::open(cfg.state_dir.join("client.db"))?;
        keystore.save(&secret_bundle).await?;
        keystore.clear_pending_enrollment(&cfg.mailbox_id);
        store.upsert_account(&AccountRow {
            mailbox_id: cfg.mailbox_id.clone(),
            profile: secret_bundle.device_secrets.profile.clone(),
            device_id: secret_bundle.device_secrets.device_id,
            mailbox_url: secret_bundle.mailbox_url.clone(),
            server_cert_pin: secret_bundle.server_cert_pin.clone(),
            own_email: None,
        })?;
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
        let bundle = keystore.load(&cfg.mailbox_id).await?.ok_or_else(|| {
            anyhow::anyhow!("no enrolled account found for mailbox '{}'", cfg.mailbox_id)
        })?;
        if let Some(acct) = store.get_account(&cfg.mailbox_id)?
            && (acct.profile != bundle.device_secrets.profile
                || acct.device_id != bundle.device_secrets.device_id)
        {
            anyhow::bail!(
                "keystore identity mismatch for mailbox '{}': local DB expects '{}' (device {}), but keystore returned '{}' (device {})",
                cfg.mailbox_id,
                acct.profile,
                acct.device_id,
                bundle.device_secrets.profile,
                bundle.device_secrets.device_id
            );
        }

        let signer = DeviceRequestSigner::new(
            bundle.device_secrets.device_id,
            bundle.device_secrets.ik_sign_seed,
        );
        let client = MailboxClient::new(
            bundle.mailbox_url.clone(),
            bundle.server_cert_pin.clone(),
            bundle.client_tls_cert_pem.clone(),
            bundle.client_tls_key_pem.clone(),
            bundle.bearer_token.clone(),
            signer,
        )?;

        let (events_tx, _) = broadcast::channel(256);

        let engine = Arc::new(Self {
            cfg,
            store,
            keystore,
            secrets: Mutex::new(bundle),
            client,
            sync_lock: Mutex::new(()),
            connection: RwLock::new(ConnectionState::Offline),
            events_tx,
            flush_wake: Arc::new(Notify::new()),
            sync_wake: Arc::new(Notify::new()),
        });
        let _ = engine.recover_pending_cert_rotation().await;
        Ok(engine)
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<IpcEvent> {
        self.events_tx.subscribe()
    }

    pub fn store(&self) -> &LocalStore {
        &self.store
    }

    pub fn store_arc(&self) -> Arc<LocalStore> {
        Arc::clone(&self.store)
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
        let now_secs = now_millis() / 1000;
        let client_days = oc_crypto::cert_days_remaining(&bundle.client_tls_cert_pem, now_secs);
        let server_days = if bundle.server_cert_pin.is_some() && !bundle.server_cert_pem.is_empty()
        {
            oc_crypto::cert_days_remaining(&bundle.server_cert_pem, now_secs)
        } else {
            None
        };
        let mut warnings = Vec::new();
        if let Some(d) = client_days
            && d <= CERT_EXPIRY_WARN_DAYS
        {
            warnings.push(format!(
                "client TLS cert expires in {d} days — run `ochat device rotate-cert`"
            ));
        }
        if let Some(d) = server_days
            && d <= CERT_EXPIRY_WARN_DAYS
        {
            warnings.push(format!(
                "pinned server TLS cert expires in {d} days — coordinate server cert renewal"
            ));
        }
        let cert_warning = (!warnings.is_empty()).then(|| warnings.join("; "));
        let canonical_state = std::fs::canonicalize(&self.cfg.state_dir)
            .unwrap_or_else(|_| self.cfg.state_dir.clone())
            .display()
            .to_string();
        Ok(StatusSnapshot {
            mailbox_id: self.cfg.mailbox_id.clone(),
            profile: bundle.device_secrets.profile.clone(),
            device_id: bundle.device_secrets.device_id,
            mailbox_url: bundle.mailbox_url.clone(),
            connection: conn,
            total_unread: self.store.total_unread_for_mailbox(&self.cfg.mailbox_id)?,
            cert_days_remaining: client_days,
            cert_warning,
            state_dir: Some(canonical_state),
        })
    }

    /// Recovers cleanly if `ocd` crashed between `POST /v1/devices/rotate-cert` and updating
    /// `KeyStore`, even after the server's 10-minute old-cert grace window has expired!
    pub async fn recover_pending_cert_rotation(&self) -> anyhow::Result<bool> {
        let Some(pending) = self
            .keystore
            .load_pending_cert_rotation(&self.cfg.mailbox_id)?
        else {
            return Ok(false);
        };
        let (base_url, server_pin, bearer, signer) = {
            let guard = self.secrets.lock().await;
            if pending.device_id != guard.device_secrets.device_id {
                self.keystore
                    .clear_pending_cert_rotation(&self.cfg.mailbox_id);
                return Ok(false);
            }
            (
                guard.mailbox_url.clone(),
                guard.server_cert_pin.clone(),
                guard.bearer_token.clone(),
                DeviceRequestSigner::new(
                    guard.device_secrets.device_id,
                    guard.device_secrets.ik_sign_seed,
                ),
            )
        };

        let probe_client = MailboxClient::new(
            base_url,
            server_pin,
            pending.new_tls_cert_pem.clone(),
            pending.new_tls_key_pem.clone(),
            bearer,
            signer,
        )?;
        match probe_client.get_contacts().await {
            Ok(_) => {
                // Server already committed the new cert before the crash: promote it permanently!
                let (updated_bundle, prekey_bundle) = {
                    let mut guard = self.secrets.lock().await;
                    guard.client_tls_cert_pem = pending.new_tls_cert_pem.clone();
                    guard.client_tls_key_pem = pending.new_tls_key_pem.clone();
                    guard.device_secrets.rotate_signed_prekey()?;
                    let (pb, max_opk) = guard
                        .device_secrets
                        .prekey_bundle_new_opks(Some(pending.new_tls_cert_pem.clone()));
                    guard.device_secrets.uploaded_up_to_opk_id = max_opk;
                    (guard.clone(), pb)
                };
                self.keystore.save(&updated_bundle).await?;
                self.keystore
                    .clear_pending_cert_rotation(&self.cfg.mailbox_id);
                self.client.swap_client_tls_cert(
                    pending.new_tls_cert_pem,
                    pending.new_tls_key_pem,
                )?;
                let _ = self.client.put_prekey_bundle(&prekey_bundle).await;
                tracing::info!(
                    mailbox = %self.cfg.mailbox_id,
                    new_fp = %pending.new_tls_cert_fp,
                    "recovered interrupted certificate rotation onto new client TLS cert"
                );
                Ok(true)
            }
            Err(err) => {
                // If server explicitly rejected the new cert (403) and old cert still works,
                // the crash occurred BEFORE server commit -> safely drop pending state.
                if err.to_string().contains("HTTP 403")
                    && self.client.get_contacts().await.is_ok()
                {
                    self.keystore
                        .clear_pending_cert_rotation(&self.cfg.mailbox_id);
                }
                Ok(false)
            }
        }
    }

    /// Crash-safe, zero-downtime rotation of this device's client mTLS certificate AND signed
    /// prekeys (`SPK_dh` + `SPK_pq`, keeping prior SPKs for in-flight offline handshakes).
    ///
    /// 1. Generates new cert/key and writes `PendingCertRotation` (`0600`, fsync'd) **BEFORE**
    ///    touching the network so a mid-rotation crash can never lock out the device.
    /// 2. Signs `canonical_rotate_cert_bytes(device_id, new_fp)` with `IK_sign` and calls
    ///    `POST /v1/devices/rotate-cert` (server keeps old cert accepted for 10 min grace).
    /// 3. Persists updated `AccountSecretBundle` to `KeyStore`, clears `PendingCertRotation`,
    ///    hot-swaps `MailboxClient` in-place, and uploads the rotated `PrekeyBundle` over the
    ///    new mTLS cert.
    pub async fn rotate_device_credentials(
        &self,
    ) -> anyhow::Result<(Sha256Hex, u32, Option<i64>)> {
        let (device_id, new_cert_pem, new_key_pem, new_fp, sig) = {
            let bundle = self.secrets.lock().await;
            let device_id = bundle.device_secrets.device_id;
            let (new_cert_pem, new_key_pem) = generate_client_tls_cert(device_id)?;
            let new_der = rustls_pki_types::CertificateDer::from_pem_slice(new_cert_pem.as_bytes())
                .map_err(|e| anyhow::anyhow!("generated invalid cert PEM: {e}"))?;
            let new_fp = oc_crypto::sha256_digest_hex(new_der.as_ref());
            let signable = canonical_rotate_cert_bytes(device_id, &new_fp);
            let sig = bundle.device_secrets.sign(&signable);
            (device_id, new_cert_pem, new_key_pem, new_fp, sig)
        };

        // Write-ahead persistence BEFORE contacting oc-server so a crash right after server
        // commit can always recover the new private key on next startup!
        self.keystore
            .save_pending_cert_rotation(&PendingCertRotation {
                mailbox_id: self.cfg.mailbox_id.clone(),
                device_id,
                new_tls_cert_pem: new_cert_pem.clone(),
                new_tls_key_pem: new_key_pem.clone(),
                new_tls_cert_fp: new_fp.clone(),
            })?;

        let rot_res = self
            .client
            .rotate_cert(&RotateCertRequest {
                new_tls_cert_pem: new_cert_pem.clone(),
                signature: sig,
            })
            .await;
        if let Err(err) = rot_res {
            if err.to_string().contains("HTTP 400") || err.to_string().contains("HTTP 403") {
                self.keystore
                    .clear_pending_cert_rotation(&self.cfg.mailbox_id);
            }
            return Err(err);
        }

        let (updated_bundle, prekey_bundle, new_spk_id) = {
            let mut guard = self.secrets.lock().await;
            guard.client_tls_cert_pem = new_cert_pem.clone();
            guard.client_tls_key_pem = new_key_pem.clone();
            guard.device_secrets.rotate_signed_prekey()?;
            let (pb, max_opk) = guard
                .device_secrets
                .prekey_bundle_new_opks(Some(new_cert_pem.clone()));
            guard.device_secrets.uploaded_up_to_opk_id = max_opk;
            let spk_id = guard.device_secrets.spk_id;
            (guard.clone(), pb, spk_id)
        };

        self.keystore.save(&updated_bundle).await?;
        self.keystore
            .clear_pending_cert_rotation(&self.cfg.mailbox_id);
        self.client
            .swap_client_tls_cert(new_cert_pem.clone(), new_key_pem)?;
        // Upload fresh SPK bundle over the NEW mTLS client certificate!
        self.client.put_prekey_bundle(&prekey_bundle).await?;

        let days = oc_crypto::cert_days_remaining(&new_cert_pem, now_millis() / 1000);
        tracing::info!(
            %device_id,
            new_tls_cert_fp = %new_fp,
            spk_id = new_spk_id,
            days_remaining = ?days,
            "completed crash-safe zero-downtime client TLS cert & signed prekey rotation"
        );
        Ok((new_fp, new_spk_id, days))
    }

    /// Explicitly pins a peer's (or own additional) device after validating key encodings,
    /// emits `ContactUpdated`, and immediately drains any held `pending_envelopes` from it.
    pub async fn pin_trusted_device(
        &self,
        profile: &ProfileName,
        entry: RosterDeviceEntry,
    ) -> anyhow::Result<()> {
        validate_roster_entry_keys(&entry)?;
        let dev_id = entry.device_id;
        self.store
            .pin_trusted_device(&self.cfg.mailbox_id, profile, entry)?;
        self.broadcast_conversation_views();
        self.drain_pending_for_device(dev_id).await;
        Ok(())
    }

    /// Synchronous pin helper for setup / test harnesses where no pending envelopes exist yet.
    pub fn pin_trusted_device_sync(
        &self,
        profile: &ProfileName,
        entry: RosterDeviceEntry,
    ) -> anyhow::Result<()> {
        validate_roster_entry_keys(&entry)?;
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
        for d in &add_devices {
            validate_roster_entry_keys(d)?;
        }
        let (profile, next_seq, active_map, roster) = {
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
            (profile, next_seq, rec.active_devices, roster)
        };

        self.client.put_device_roster(&roster).await?;
        self.store
            .save_trusted_roster(&self.cfg.mailbox_id, &profile, next_seq, &active_map)?;
        Ok(())
    }

    /// Cryptographically revokes one of our own other devices: first publishes a newly signed
    /// `DeviceRoster` (`roster_seq + 1`) moving `target_device` into `revoked_devices`, then asks
    /// `oc-server` to disable its credentials & drop its WebSocket, and clears local sessions.
    pub async fn revoke_own_device(&self, target_device: DeviceId) -> anyhow::Result<()> {
        let own_device = self.own_device_id().await;
        if target_device == own_device {
            anyhow::bail!("cannot revoke the currently active device from itself");
        }
        self.publish_own_device_roster(vec![], vec![target_device])
            .await?;
        self.client.revoke_own_device(target_device).await?;
        self.store
            .delete_sessions_for_device(&self.cfg.mailbox_id, target_device)?;
        Ok(())
    }

    /// Fetches `profile`'s server device roster & prekey bundles, strictly verifying any roster
    /// update against locally trusted devices (NEVER silently trusting server-injected devices!).
    /// Pass `pop_opk = false` for roster-only refreshes so OPKs are not burned unnecessarily.
    pub async fn sync_profile_devices(
        &self,
        profile: &ProfileName,
        pop_opk: bool,
    ) -> anyhow::Result<BTreeMap<DeviceId, PrekeyBundle>> {
        let resp = self.client.fetch_profile_devices(profile, pop_opk).await?;
        let mut trusted = self.store.get_trusted_roster(&self.cfg.mailbox_id, profile)?;
        let mut newly_trusted_devices = Vec::new();

        if let Some(ref candidate_roster) = resp.roster
            && candidate_roster.roster_seq > trusted.roster_seq
        {
            match verify_device_roster_update(
                profile,
                trusted.roster_seq,
                &trusted.active_devices,
                candidate_roster,
            ) {
                Ok(()) => {
                    let mut new_map = BTreeMap::new();
                    for entry in &candidate_roster.active_devices {
                        if !trusted.active_devices.contains_key(&entry.device_id) {
                            newly_trusted_devices.push(entry.device_id);
                        }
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

        for dev_id in newly_trusted_devices {
            self.drain_pending_for_device(dev_id).await;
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
        // Persist the user's removal decision locally FIRST so no delayed/replayed envelope from
        // the old epoch can ever slip into local history — even before the HTTP call returns.
        let cancelled = self
            .store
            .mark_peer_removed_locally(&self.cfg.mailbox_id, peer)?;
        for (conversation_id, id) in cancelled {
            let _ = self.events_tx.send(IpcEvent::MessageStatus {
                mailbox_id: Some(self.cfg.mailbox_id.clone()),
                conversation_id,
                id,
                status: DeliveryStatus::Cancelled,
            });
        }
        self.broadcast_conversation_views();

        self.client.remove_contact(peer).await?;
        self.sync_conversations().await?;
        Ok(())
    }

    pub async fn invite_email(&self, email: EmailAddress) -> anyhow::Result<()> {
        self.client.send_invite(email).await
    }

    pub async fn issue_invite_code(&self) -> anyhow::Result<IssueInviteCodeResponse> {
        self.client.issue_invite_code().await
    }

    pub async fn accept_invite(&self, token: String) -> anyhow::Result<ProfileName> {
        let res = self.client.accept_invite(token).await?;
        self.sync_conversations().await?;
        Ok(res.peer)
    }

    /// Grants a directional media permit allowing `sender` to send encrypted `File` and/or `Voice`
    /// messages to us (optionally restricted to `online_only` or `max_bytes`), cryptographically
    /// signed with our `IK_sign` so sibling trusted devices on our profile can also verify and
    /// honor this permit without trusting `oc-server`.
    pub async fn grant_media_permit(
        &self,
        sender: &ProfileName,
        allow_file: bool,
        allow_voice: bool,
        online_only: bool,
        max_bytes: Option<u64>,
    ) -> anyhow::Result<MediaPermitWire> {
        let mut dm_epoch = self
            .store
            .list_conversation_views()?
            .into_iter()
            .find(|c| {
                c.mailbox_id == self.cfg.mailbox_id
                    && c.active
                    && c.kind == ConversationKind::Dm
                    && c.title.eq_ignore_ascii_case(sender.as_str())
            })
            .and_then(|c| {
                self.store
                    .get_conversation_in(&self.cfg.mailbox_id, c.conversation_id)
                    .ok()
                    .flatten()
                    .map(|lc| lc.epoch)
            });
        if dm_epoch.is_none() {
            let _ = self.sync_conversations().await;
            dm_epoch = self
                .store
                .list_conversation_views()?
                .into_iter()
                .find(|c| {
                    c.mailbox_id == self.cfg.mailbox_id
                        && c.active
                        && c.kind == ConversationKind::Dm
                        && c.title.eq_ignore_ascii_case(sender.as_str())
                })
                .and_then(|c| {
                    self.store
                        .get_conversation_in(&self.cfg.mailbox_id, c.conversation_id)
                        .ok()
                        .flatten()
                        .map(|lc| lc.epoch)
                });
        }

        // If an older permit already exists for `sender`, sign & publish its revocation FIRST so
        // offline sibling devices receive a cryptographic revocation of the superseded permit_id
        // even when switching directly (e.g. files -> voice-only) without calling `revoke`.
        let has_prior_local = self
            .store
            .get_local_granted_permit(&self.cfg.mailbox_id, sender)?
            .is_some();
        if has_prior_local {
            let _ = self.revoke_media_permit(sender).await;
        } else if let Ok(permits) = self.client.list_permits().await
            && permits.granted_by_me.iter().any(|p| &p.sender == sender)
        {
            let _ = self.revoke_media_permit(sender).await;
        }

        let (permit_id, signature) = if let Some(epoch) = dm_epoch {
            let pid = PermitId::new_v4();
            let guard = self.secrets.lock().await;
            let signable = canonical_media_permit_bytes(
                pid,
                &guard.device_secrets.profile,
                sender,
                epoch,
                allow_file,
                allow_voice,
                online_only,
                max_bytes,
            );
            let sig = guard.device_secrets.sign(&signable);
            (Some(pid), Some(sig))
        } else {
            (None, None)
        };

        let permit = self
            .client
            .grant_permit(
                sender,
                &GrantPermitRequest {
                    permit_id,
                    allow_file,
                    allow_voice,
                    online_only,
                    max_bytes,
                    signature,
                },
            )
            .await?;
        self.store
            .save_local_granted_permit(&self.cfg.mailbox_id, &permit)?;
        Ok(permit)
    }

    /// Attempts to verify and cache a directional media permit granted by one of our OTHER trusted
    /// devices on the same profile (Ed25519 signature over `canonical_media_permit_bytes`).
    /// Never trusts an unsigned or untrusted-device server permit.
    async fn try_sync_signed_own_permit(
        &self,
        own_profile: &ProfileName,
        sender: &ProfileName,
        permit_id: PermitId,
        expected_epoch: EpochId,
    ) -> anyhow::Result<bool> {
        // Durable local revocation tombstone wins unconditionally over any server response
        // (even if a compromised/stale mailbox replays an old validly-signed permit!).
        if self
            .store
            .is_permit_revoked(&self.cfg.mailbox_id, permit_id)?
        {
            tracing::warn!(
                %permit_id,
                %sender,
                "blocked replay of durably revoked media permit"
            );
            return Ok(false);
        }

        let Ok(permits) = self.client.list_permits().await else {
            return Ok(false);
        };
        let _ = self
            .apply_own_permit_reconciliation(own_profile, &permits)
            .await;

        // Re-check local store after full signed revocation + active permit reconciliation.
        if self
            .store
            .is_permit_revoked(&self.cfg.mailbox_id, permit_id)?
        {
            return Ok(false);
        }
        Ok(self
            .store
            .get_local_granted_permit(&self.cfg.mailbox_id, sender)?
            .map(|g| g.permit_id == permit_id && g.epoch == expected_epoch)
            .unwrap_or(false))
    }

    /// Reconciles locally cached directional media permits against `GET /v1/permits`:
    /// 1. Verifies Ed25519-signed revocations from any trusted own device and tombstones them locally.
    /// 2. Tombstones any locally cached permit that is no longer active on the server.
    /// 3. Verifies and caches any active signed permit granted by a trusted own device (unless
    ///    already tombstoned locally!).
    pub async fn reconcile_own_media_permits(&self) -> anyhow::Result<()> {
        let own_profile = self.own_profile().await;
        let permits = self.client.list_permits().await?;
        self.apply_own_permit_reconciliation(&own_profile, &permits)
            .await
    }

    async fn apply_own_permit_reconciliation(
        &self,
        own_profile: &ProfileName,
        permits: &PermitsResponse,
    ) -> anyhow::Result<()> {
        let mut own_roster = self
            .store
            .get_trusted_roster(&self.cfg.mailbox_id, own_profile)?;

        let mut need_roster_refresh = false;
        for rev in &permits.revocations {
            if &rev.grantor == own_profile
                && !own_roster.active_devices.contains_key(&rev.revoker_device)
            {
                need_roster_refresh = true;
                break;
            }
        }
        if !need_roster_refresh {
            for p in &permits.granted_by_me {
                if &p.grantor == own_profile
                    && let Some(gd) = p.grantor_device
                    && !own_roster.active_devices.contains_key(&gd)
                {
                    need_roster_refresh = true;
                    break;
                }
            }
        }
        if need_roster_refresh {
            let _ = self.sync_profile_devices(own_profile, false).await;
            own_roster = self
                .store
                .get_trusted_roster(&self.cfg.mailbox_id, own_profile)?;
        }

        // 1. Apply all cryptographically verified revocations signed by our trusted devices.
        for rev in &permits.revocations {
            if &rev.grantor != own_profile {
                continue;
            }
            let Some(entry) = own_roster.active_devices.get(&rev.revoker_device) else {
                continue;
            };
            let Ok(vk) = oc_crypto::identity::decode_verifying_key(&entry.ik_sign_pub) else {
                continue;
            };
            let signable = canonical_media_permit_revocation_bytes(
                rev.permit_id,
                &rev.grantor,
                &rev.sender,
                rev.epoch,
                rev.revoked_at,
            );
            if oc_crypto::identity::verify_ed25519(&vk, &signable, &rev.signature).is_ok() {
                self.store.record_revoked_permit(
                    &self.cfg.mailbox_id,
                    rev.permit_id,
                    &rev.sender,
                    rev.revoked_at,
                )?;
            }
        }

        // 2. Prune & tombstone any locally cached permit no longer active on the mailbox
        //    (covers offline sibling devices catching up after a revoke or replacement grant).
        let now_secs = now_millis() / 1000;
        let local_permits = self
            .store
            .list_local_granted_permits(&self.cfg.mailbox_id)?;
        for (sender, local) in local_permits {
            let still_active = permits.granted_by_me.iter().any(|p| {
                &p.grantor == own_profile
                    && p.sender == sender
                    && p.permit_id == local.permit_id
                    && p.epoch == local.epoch
            });
            if !still_active {
                self.store.record_revoked_permit(
                    &self.cfg.mailbox_id,
                    local.permit_id,
                    &sender,
                    now_secs,
                )?;
            }
        }

        // 3. Verify and cache any active signed permits from our trusted devices, strictly
        //    skipping any permit_id already in `revoked_media_permits`.
        for p in &permits.granted_by_me {
            if &p.grantor != own_profile {
                continue;
            }
            if self
                .store
                .is_permit_revoked(&self.cfg.mailbox_id, p.permit_id)?
            {
                tracing::warn!(
                    permit_id = %p.permit_id,
                    sender = %p.sender,
                    "ignoring server replay of durably revoked media permit"
                );
                continue;
            }
            let (Some(grantor_dev), Some(sig)) = (p.grantor_device, p.signature.as_deref()) else {
                continue;
            };
            let Some(entry) = own_roster.active_devices.get(&grantor_dev) else {
                continue;
            };
            let Ok(vk) = oc_crypto::identity::decode_verifying_key(&entry.ik_sign_pub) else {
                continue;
            };
            let signable = canonical_media_permit_bytes(
                p.permit_id,
                &p.grantor,
                &p.sender,
                p.epoch,
                p.allow_file,
                p.allow_voice,
                p.online_only,
                p.max_bytes,
            );
            if oc_crypto::identity::verify_ed25519(&vk, &signable, sig).is_err() {
                tracing::warn!(
                    permit_id = %p.permit_id,
                    %grantor_dev,
                    "rejected media permit with invalid Ed25519 signature"
                );
                continue;
            }
            let _ = self
                .store
                .save_local_granted_permit(&self.cfg.mailbox_id, p);
        }
        Ok(())
    }

    /// Revokes `sender`'s directional media permit locally FIRST (durably tombstoning its
    /// `permit_id` in `revoked_media_permits`), then publishes a signed revocation to `oc-server`
    /// so offline sibling devices also honor the revocation when they reconnect.
    pub async fn revoke_media_permit(&self, sender: &ProfileName) -> anyhow::Result<()> {
        let now_secs = now_millis() / 1000;
        let mut target = self
            .store
            .revoke_local_granted_permit(&self.cfg.mailbox_id, sender, now_secs)?
            .map(|p| (p.permit_id, p.epoch));

        // If this device didn't have the grant cached locally (e.g. granted by a sibling device),
        // fetch the active permit_id from the server so we tombstone AND sign its exact revocation!
        if target.is_none()
            && let Ok(permits) = self.client.list_permits().await
            && let Some(active) = permits.granted_by_me.into_iter().find(|p| &p.sender == sender)
        {
            self.store.record_revoked_permit(
                &self.cfg.mailbox_id,
                active.permit_id,
                sender,
                now_secs,
            )?;
            target = Some((active.permit_id, active.epoch));
        }

        let req = if let Some((pid, epoch)) = target {
            let guard = self.secrets.lock().await;
            let signable = canonical_media_permit_revocation_bytes(
                pid,
                &guard.device_secrets.profile,
                sender,
                epoch,
                now_secs,
            );
            let sig = guard.device_secrets.sign(&signable);
            RevokePermitRequest {
                permit_id: Some(pid),
                epoch: Some(epoch),
                revoked_at: Some(now_secs),
                signature: Some(sig),
            }
        } else {
            RevokePermitRequest::default()
        };

        self.client.revoke_permit(sender, &req).await
    }

    pub async fn list_media_permits(&self) -> anyhow::Result<PermitsResponse> {
        self.client.list_permits().await
    }

    /// Encrypts a local file, original-quality photo, or Opus voice note, uploads the ciphertext
    /// blob to `oc-server` under an active directional permit from the recipient, and dispatches
    /// the E2EE `File`/`Voice` envelope. Never downscales photos.
    pub async fn send_media(
        &self,
        conversation_id: ConversationId,
        kind: MessageKind,
        file_path: &Path,
        duration_ms: Option<u32>,
        caption: Option<String>,
        reply_to: Option<MessageId>,
    ) -> anyhow::Result<MessageId> {
        if kind == MessageKind::Text {
            anyhow::bail!("send_media requires kind File or Voice");
        }
        let conv = self
            .store
            .get_conversation_in(&self.cfg.mailbox_id, conversation_id)?
            .ok_or_else(|| anyhow::anyhow!("unknown conversation {conversation_id}"))?;
        if !conv.active || conv.kind != ConversationKind::Dm {
            anyhow::bail!("directional media transfers require an active 1-on-1 conversation");
        }
        let peer = conv
            .peer
            .clone()
            .ok_or_else(|| anyhow::anyhow!("conversation missing DM peer"))?;

        // 1. Verify we hold an active directional permit from `peer` matching `kind`.
        let own_profile = self.own_profile().await;
        let permits = self.client.list_permits().await?;
        let permit = permits
            .granted_to_me
            .into_iter()
            .find(|p| p.grantor == peer && p.epoch == conv.epoch)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "'{peer}' has not granted you a media permit yet (they can run `ochat permit grant {own_profile}`)"
                )
            })?;
        if kind == MessageKind::File && !permit.allow_file {
            anyhow::bail!("'{peer}' has not enabled file transfers on your media permit");
        }
        if kind == MessageKind::Voice && !permit.allow_voice {
            anyhow::bail!("'{peer}' has not enabled voice notes on your media permit");
        }

        // 2. Read raw file bytes bit-for-bit (zero image downscaling!) and enforce caps + Opus audio check.
        let raw_bytes = std::fs::read(file_path)?;
        if raw_bytes.is_empty() {
            anyhow::bail!("cannot send an empty media file");
        }
        if kind == MessageKind::Voice {
            verify_opus_audio_decodable(&raw_bytes).await?;
        }
        let expected_ct_len = raw_bytes.len() + 16;
        if expected_ct_len > MAX_MEDIA_BLOB_BYTES {
            anyhow::bail!(
                "file size ({} bytes) exceeds maximum encrypted blob limit ({MAX_MEDIA_BLOB_BYTES} bytes)",
                raw_bytes.len()
            );
        }
        if let Some(cap) = permit.max_bytes
            && (expected_ct_len as u64) > cap
        {
            anyhow::bail!(
                "file size ({expected_ct_len} encrypted bytes) exceeds recipient permit max_bytes ({cap})"
            );
        }

        let raw_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin");
        let filename = sanitize_media_filename(raw_name);
        let mime_type = infer_mime_type(&filename, kind).to_owned();

        // 3. Encrypt blob under fresh single-use ChaCha20-Poly1305 key bound to (blob_id, permit_id) & upload!
        let blob_id = BlobId::new_v4();
        let encrypted_blob = encrypt_media_blob(blob_id, permit.permit_id, &raw_bytes)?;
        self.client
            .put_media_blob(blob_id, permit.permit_id, &encrypted_blob.ciphertext)
            .await?;

        let meta = MediaAttachmentMeta {
            blob_id,
            blob_key: encrypted_blob.blob_key_b64,
            blob_sha256: encrypted_blob.sha256,
            filename,
            mime_type,
            size_bytes: raw_bytes.len() as u64,
            duration_ms,
            caption,
        };
        let timestamp_ms = now_millis();
        let frame = PlaintextFrame::media(kind, timestamp_ms, &meta, reply_to)?;
        let display_body = format_media_display(kind, &meta);

        let msg_id = MessageId::new_v4();
        let own_profile = self.own_profile().await;
        let own_device = self.own_device_id().await;

        let mut prefetched: BTreeMap<ProfileName, BTreeMap<DeviceId, PrekeyBundle>> =
            BTreeMap::new();
        for member in &conv.members {
            let rec = self
                .store
                .get_trusted_roster(&self.cfg.mailbox_id, member)?;
            let needs_bundle = rec.active_devices.keys().any(|&dev_id| {
                dev_id != own_device
                    && self
                        .store
                        .load_session(&self.cfg.mailbox_id, dev_id, conversation_id, conv.epoch)
                        .ok()
                        .flatten()
                        .is_none()
            });
            if needs_bundle {
                prefetched.insert(member.clone(), self.sync_profile_devices(member, true).await?);
            }
        }

        let send_req = {
            let _guard = self.sync_lock.lock().await;
            let (send_req, updated_sessions) = self
                .build_encrypted_request(
                    &conv.members,
                    conversation_id,
                    conv.epoch,
                    msg_id,
                    &frame,
                    &own_profile,
                    own_device,
                    &prefetched,
                    Some(permit.permit_id),
                    Some(blob_id),
                )
                .await?;
            let view = self.store.commit_queued_send(
                &self.cfg.mailbox_id,
                conversation_id,
                conv.epoch,
                &own_profile,
                &display_body,
                reply_to,
                &send_req,
                &updated_sessions,
                timestamp_ms,
            )?;
            // Never record the sender's original source file path in `local_path` — OC does NOT
            // own files outside `<state>/downloads/`, so erasing a chat must never touch them!
            self.store.save_media_attachment(
                &self.cfg.mailbox_id,
                conversation_id,
                msg_id,
                permit.permit_id,
                kind,
                &meta,
                None,
            )?;
            let _ = self.events_tx.send(IpcEvent::MessageReceived {
                mailbox_id: Some(self.cfg.mailbox_id.clone()),
                conversation_id,
                message: view,
            });
            let _ = self.events_tx.send(IpcEvent::MessageStatus {
                mailbox_id: Some(self.cfg.mailbox_id.clone()),
                conversation_id,
                id: msg_id,
                status: DeliveryStatus::Queued,
            });
            send_req
        };

        // Immediately transmit so `online_only` / permit rejections surface right away to the sender.
        match self.client.post_message(&send_req).await {
            Ok(SendOutcome::Accepted(_)) => {
                self.store.update_outbox_status(msg_id, DeliveryStatus::Sent)?;
                let _ = self.events_tx.send(IpcEvent::MessageStatus {
                    mailbox_id: Some(self.cfg.mailbox_id.clone()),
                    conversation_id,
                    id: msg_id,
                    status: DeliveryStatus::Sent,
                });
                Ok(msg_id)
            }
            Ok(SendOutcome::Cancelled) => {
                self.store
                    .update_outbox_status(msg_id, DeliveryStatus::Cancelled)?;
                anyhow::bail!("media transfer cancelled by server (epoch or permit changed)");
            }
            Ok(SendOutcome::StaleDevices(_)) => {
                let _ = self.flush_outbox().await;
                Ok(msg_id)
            }
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("recipient_offline") || msg.contains("HTTP 403") {
                    self.store
                        .update_outbox_status(msg_id, DeliveryStatus::Cancelled)?;
                    let _ = self.events_tx.send(IpcEvent::MessageStatus {
                        mailbox_id: Some(self.cfg.mailbox_id.clone()),
                        conversation_id,
                        id: msg_id,
                        status: DeliveryStatus::Cancelled,
                    });
                    return Err(err);
                }
                self.flush_wake.notify_one();
                Ok(msg_id)
            }
        }
    }

    /// Explicitly downloads, verifies (SHA-256 + AEAD + Opus container for Voice), decrypts,
    /// and saves a received media attachment with strict filename sanitization and non-executable
    /// `0600` permissions. Never auto-opens or executes the saved file.
    pub async fn download_media(
        &self,
        message_id: MessageId,
        output_dir: Option<&Path>,
    ) -> anyhow::Result<(PathBuf, MediaAttachmentMeta)> {
        let row = self
            .store
            .get_media_attachment_in(&self.cfg.mailbox_id, message_id)?
            .ok_or_else(|| anyhow::anyhow!("no media attachment found for message {message_id}"))?;

        let ciphertext = self.client.get_media_blob(row.meta.blob_id).await?;
        let plaintext = decrypt_media_blob(
            row.meta.blob_id,
            row.permit_id,
            &row.meta.blob_key,
            &row.meta.blob_sha256,
            &ciphertext,
        )?;
        if row.kind == MessageKind::Voice {
            verify_opus_audio_decodable(&plaintext).await?;
        }

        let dir = output_dir
            .map(PathBuf::from)
            .unwrap_or_else(|| self.cfg.state_dir.join("downloads"));
        let safe_name = sanitize_media_filename(&row.meta.filename);
        let dest = unique_safe_download_path(&dir, &safe_name, message_id);

        // Atomic write with strict 0600 (non-executable!) file permissions.
        // Only enforce `0700` on OC's own `<state>/downloads/` directory; NEVER chmod an
        // existing user-chosen `--out-dir` (e.g. a `0755` shared folder!).
        write_file_0600_atomic(&dir, &dest, &plaintext, output_dir.is_none())?;
        // Only track `local_path` when saved inside OC's managed `<state>/downloads/` directory!
        if output_dir.is_none()
            && let Some(p) = dest.to_str()
        {
            let _ = self
                .store
                .set_media_local_path(&self.cfg.mailbox_id, message_id, p);
        }
        Ok((dest, row.meta))
    }

    pub fn set_contact_email(
        &self,
        peer: &ProfileName,
        email: &EmailAddress,
    ) -> anyhow::Result<()> {
        self.store
            .set_contact_email(&self.cfg.mailbox_id, peer, email)?;
        self.broadcast_conversation_views();
        Ok(())
    }

    /// Lists both locally trusted devices and any unverified alerts for `peer`
    /// (refreshing server bundles with `pop_opk = false` first when online).
    pub async fn list_peer_devices(
        &self,
        peer: &ProfileName,
    ) -> anyhow::Result<(u64, Vec<PeerDeviceStatus>)> {
        let _ = self.sync_profile_devices(peer, false).await;
        let rec = self.store.get_trusted_roster(&self.cfg.mailbox_id, peer)?;
        let mut out = Vec::new();
        for entry in rec.active_devices.values() {
            let fp = safety_fingerprint(peer, entry.device_id, &entry.ik_sign_pub, &entry.ik_dh_pub);
            out.push(PeerDeviceStatus {
                device_id: entry.device_id,
                fingerprint: fp,
                trusted: true,
                alert_reason: None,
            });
        }
        let alerts = self.store.list_device_alerts(&self.cfg.mailbox_id)?;
        for alert in alerts.into_iter().filter(|a| &a.profile == peer) {
            if !rec.active_devices.contains_key(&alert.device_id) {
                out.push(PeerDeviceStatus {
                    device_id: alert.device_id,
                    fingerprint: alert.fingerprint,
                    trusted: false,
                    alert_reason: Some(alert.reason),
                });
            }
        }
        Ok((rec.roster_seq, out))
    }

    /// Verifies and promotes a pending unverified device alert (or confirms an already-trusted
    /// device), optionally asserting an exact `expected_fingerprint` confirmed by the user,
    /// emitting `ContactUpdated` and immediately draining any held pending envelopes!
    pub async fn verify_device(
        &self,
        peer: &ProfileName,
        device_id: DeviceId,
        expected_fingerprint: Option<Sha256Hex>,
    ) -> anyhow::Result<(Sha256Hex, bool)> {
        let _ = self.sync_profile_devices(peer, false).await;
        let alerts = self.store.list_device_alerts(&self.cfg.mailbox_id)?;
        if let Some(alert) = alerts
            .into_iter()
            .find(|a| &a.profile == peer && a.device_id == device_id)
        {
            if let Some(ref exp) = expected_fingerprint
                && exp != &alert.fingerprint
            {
                anyhow::bail!(
                    "fingerprint mismatch for {peer} {device_id}: expected {}, got {}",
                    exp,
                    alert.fingerprint
                );
            }
            let entry = RosterDeviceEntry {
                device_id: alert.device_id,
                ik_sign_pub: alert.ik_sign_pub,
                ik_dh_pub: alert.ik_dh_pub,
            };
            self.pin_trusted_device(peer, entry).await?;
            return Ok((alert.fingerprint, true));
        }
        let rec = self.store.get_trusted_roster(&self.cfg.mailbox_id, peer)?;
        if let Some(entry) = rec.active_devices.get(&device_id) {
            let fp = safety_fingerprint(peer, entry.device_id, &entry.ik_sign_pub, &entry.ik_dh_pub);
            if let Some(ref exp) = expected_fingerprint
                && exp != &fp
            {
                anyhow::bail!(
                    "fingerprint mismatch for {peer} {device_id}: expected {}, got {}",
                    exp,
                    fp
                );
            }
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

    /// Adds a mutually approved contact to an existing group (admin-signed `group_epoch + 1`).
    pub async fn add_group_member(
        &self,
        group_id: ConversationId,
        member: ProfileName,
    ) -> anyhow::Result<()> {
        let conv = self
            .store
            .get_conversation_in(&self.cfg.mailbox_id, group_id)?
            .ok_or_else(|| anyhow::anyhow!("unknown group {group_id}"))?;
        if conv.kind != ConversationKind::Group || !conv.active {
            anyhow::bail!("conversation {group_id} is not an active group");
        }
        let prev = conv
            .group_roster
            .ok_or_else(|| anyhow::anyhow!("group {group_id} missing stored GroupRoster"))?;

        let roster = {
            let bundle = self.secrets.lock().await;
            let own = &bundle.device_secrets.profile;
            if !prev.admins.contains(own) {
                anyhow::bail!("only a group admin can add members");
            }
            if prev.members.contains(&member) {
                anyhow::bail!("'{member}' is already a member of '{}'", prev.name);
            }
            let mut members = prev.members.clone();
            members.push(member);
            sign_group_roster(
                &bundle.device_secrets,
                group_id,
                prev.name,
                prev.group_epoch + 1,
                prev.admins,
                members,
            )?
        };

        self.client.update_group_roster(group_id, &roster).await?;
        self.sync_conversations().await?;
        Ok(())
    }

    /// Removes a member from an existing group (admin-signed `group_epoch + 1`, rotating the
    /// group's `EpochId` so the removed member cannot decrypt or send any future messages).
    pub async fn remove_group_member(
        &self,
        group_id: ConversationId,
        member: ProfileName,
    ) -> anyhow::Result<()> {
        let conv = self
            .store
            .get_conversation_in(&self.cfg.mailbox_id, group_id)?
            .ok_or_else(|| anyhow::anyhow!("unknown group {group_id}"))?;
        if conv.kind != ConversationKind::Group || !conv.active {
            anyhow::bail!("conversation {group_id} is not an active group");
        }
        let prev = conv
            .group_roster
            .ok_or_else(|| anyhow::anyhow!("group {group_id} missing stored GroupRoster"))?;

        let roster = {
            let bundle = self.secrets.lock().await;
            let own = &bundle.device_secrets.profile;
            if !prev.admins.contains(own) {
                anyhow::bail!("only a group admin can remove members");
            }
            if !prev.members.contains(&member) {
                anyhow::bail!("'{member}' is not a member of '{}'", prev.name);
            }
            let members: Vec<ProfileName> = prev
                .members
                .into_iter()
                .filter(|m| m != &member)
                .collect();
            let admins: Vec<ProfileName> = prev
                .admins
                .into_iter()
                .filter(|a| a != &member)
                .collect();
            if admins.is_empty() {
                anyhow::bail!("cannot remove the last remaining group admin");
            }
            sign_group_roster(
                &bundle.device_secrets,
                group_id,
                prev.name,
                prev.group_epoch + 1,
                admins,
                members,
            )?
        };

        self.client.update_group_roster(group_id, &roster).await?;
        self.sync_conversations().await?;
        Ok(())
    }

    /// Syncs active conversations from `oc-server`, validating any *changed* `GroupRoster`
    /// signatures against locally trusted admin device keys while preserving unchanged groups
    /// (and never letting a forged update deactivate a previously trusted group!).
    pub async fn sync_conversations(&self) -> anyhow::Result<()> {
        let own_profile = self.own_profile().await;
        let server_convs = self.client.list_conversations().await?;
        let mut accepted_convs = Vec::with_capacity(server_convs.len());

        for mut conv in server_convs {
            if conv.kind == ConversationKind::Group {
                let prev_conv = self
                    .store
                    .get_conversation_in(&self.cfg.mailbox_id, conv.conversation_id)?;
                let prev_group = prev_conv.as_ref().and_then(|c| c.group_roster.clone());

                if let Some(ref candidate) = conv.group_roster {
                    if prev_group.as_ref() == Some(candidate)
                        && prev_conv.as_ref().map(|c| c.epoch) == Some(conv.epoch)
                    {
                        // Unchanged group roster and epoch: keep active cleanly!
                        accepted_convs.push(conv);
                        continue;
                    }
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
                            "rejected unverified GroupRoster update from server"
                        );
                        // Preserve previously trusted group rather than letting a rogue update deactivate it!
                        if let Some(prev_valid) = prev_conv
                            && prev_valid.active
                            && prev_valid.group_roster.is_some()
                        {
                            conv.epoch = prev_valid.epoch;
                            conv.group_roster = prev_valid.group_roster;
                            accepted_convs.push(conv);
                        }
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
        self.broadcast_conversation_views();
        Ok(())
    }

    fn broadcast_conversation_views(&self) {
        if let Ok(views) = self.store.list_conversation_views() {
            for view in views {
                let _ = self
                    .events_tx
                    .send(IpcEvent::ContactUpdated { conversation: view });
            }
        }
    }

    /// Replenishes one-time prekeys on `oc-server` if local unconsumed OPKs drop below
    /// `OPK_REPLENISH_THRESHOLD`, uploading ONLY newly generated OPKs (`uploaded_up_to_opk_id`).
    pub async fn maybe_replenish_opks(&self) -> anyhow::Result<()> {
        let (bundle_to_upload, new_watermark, snapshot_after) = {
            let mut guard = self.secrets.lock().await;
            if guard.device_secrets.one_time_prekeys.len() >= OPK_REPLENISH_THRESHOLD {
                return Ok(());
            }
            guard.device_secrets.replenish_opks(OPK_REPLENISH_BATCH)?;
            let cert_pem = guard.client_tls_cert_pem.clone();
            let (bundle, max_id) = guard.device_secrets.prekey_bundle_new_opks(Some(cert_pem));
            guard.device_secrets.uploaded_up_to_opk_id = max_id;
            (bundle, max_id, guard.clone())
        };

        self.keystore.save(&snapshot_after).await?;
        let remaining = self.client.put_prekey_bundle(&bundle_to_upload).await?;
        tracing::debug!(
            new_watermark,
            remaining_opks = remaining,
            "replenished one-time prekeys"
        );
        Ok(())
    }

    /// Encrypts a text message for all locally trusted devices of the conversation's members
    /// (plus own other trusted devices for self-sync) and commits BOTH the updated Double Ratchet
    /// states AND the `outbox` row inside ONE atomic SQLite transaction — without sending over
    /// the network yet.
    pub async fn queue_text(
        &self,
        conversation_id: ConversationId,
        text: String,
        reply_to: Option<MessageId>,
    ) -> anyhow::Result<MessageId> {
        let conv = self
            .store
            .get_conversation_in(&self.cfg.mailbox_id, conversation_id)?
            .ok_or_else(|| anyhow::anyhow!("unknown conversation {conversation_id}"))?;
        if !conv.active {
            anyhow::bail!("conversation is no longer active");
        }

        let timestamp_ms = now_millis();
        let frame = PlaintextFrame::text(timestamp_ms, text.clone(), reply_to)?;
        let msg_id = MessageId::new_v4();
        let own_profile = self.own_profile().await;
        let own_device = self.own_device_id().await;

        // Ensure at least one locally trusted recipient device exists before accepting the message.
        let mut has_trusted_recipient = false;
        for member in &conv.members {
            if member == &own_profile {
                continue;
            }
            let rec = self
                .store
                .get_trusted_roster(&self.cfg.mailbox_id, member)?;
            if !rec.active_devices.is_empty() {
                has_trusted_recipient = true;
                break;
            }
        }
        if !has_trusted_recipient {
            anyhow::bail!(
                "no locally trusted recipient devices for this conversation (verify peer first)"
            );
        }

        // Pre-fetch bundles (pop_opk = true) BEFORE acquiring sync_lock so HTTP I/O never
        // blocks other daemon operations. If the mailbox is offline (or missing a bundle for a
        // trusted device), persist the message durably in `pending_drafts` instead of failing so
        // Alice never loses offline typing!
        let mut prefetched: BTreeMap<ProfileName, BTreeMap<DeviceId, PrekeyBundle>> =
            BTreeMap::new();
        let mut defer_as_draft = false;
        for member in &conv.members {
            let rec = self
                .store
                .get_trusted_roster(&self.cfg.mailbox_id, member)?;
            let needs_bundle = rec.active_devices.keys().any(|&dev_id| {
                dev_id != own_device
                    && self
                        .store
                        .load_session(&self.cfg.mailbox_id, dev_id, conversation_id, conv.epoch)
                        .ok()
                        .flatten()
                        .is_none()
            });
            if needs_bundle {
                match self.sync_profile_devices(member, true).await {
                    Ok(map) => {
                        prefetched.insert(member.clone(), map);
                    }
                    Err(err) => {
                        tracing::info!(
                            member = %member,
                            error = %err,
                            "mailbox unreachable while fetching prekey bundles; persisting offline draft"
                        );
                        defer_as_draft = true;
                        break;
                    }
                }
            }
        }

        let _guard = self.sync_lock.lock().await;
        if !defer_as_draft {
            match self
                .build_encrypted_request(
                    &conv.members,
                    conversation_id,
                    conv.epoch,
                    msg_id,
                    &frame,
                    &own_profile,
                    own_device,
                    &prefetched,
                    None,
                    None,
                )
                .await
            {
                Ok((send_req, updated_sessions)) => {
                    let view = self.store.commit_queued_send(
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
                    let _ = self.events_tx.send(IpcEvent::MessageReceived {
                        mailbox_id: Some(self.cfg.mailbox_id.clone()),
                        conversation_id,
                        message: view,
                    });
                    let _ = self.events_tx.send(IpcEvent::MessageStatus {
                        mailbox_id: Some(self.cfg.mailbox_id.clone()),
                        conversation_id,
                        id: msg_id,
                        status: DeliveryStatus::Queued,
                    });
                    return Ok(msg_id);
                }
                Err(err) => {
                    // Trusted device had no active bundle on server (e.g., unverified server
                    // omission or pending signed roster update) — keep message safe as a draft.
                    tracing::warn!(
                        message_id = %msg_id,
                        error = %err,
                        "holding message as pending draft waiting for verified device keys"
                    );
                }
            }
        }

        let view = self.store.commit_pending_draft(
            &self.cfg.mailbox_id,
            conversation_id,
            conv.epoch,
            &own_profile,
            msg_id,
            frame.kind,
            &text,
            reply_to,
            timestamp_ms,
        )?;
        let _ = self.events_tx.send(IpcEvent::MessageReceived {
            mailbox_id: Some(self.cfg.mailbox_id.clone()),
            conversation_id,
            message: view,
        });
        let _ = self.events_tx.send(IpcEvent::MessageStatus {
            mailbox_id: Some(self.cfg.mailbox_id.clone()),
            conversation_id,
            id: msg_id,
            status: DeliveryStatus::Queued,
        });

        Ok(msg_id)
    }

    /// Queues a message atomically and signals background flush immediately (non-blocking:
    /// returns `Queued` in milliseconds even if the mailbox is unreachable, preventing TUI freezes).
    pub async fn queue_text_and_notify(
        &self,
        conversation_id: ConversationId,
        text: String,
        reply_to: Option<MessageId>,
    ) -> anyhow::Result<MessageId> {
        let id = self.queue_text(conversation_id, text, reply_to).await?;
        self.flush_wake.notify_one();
        Ok(id)
    }

    /// Convenience helper (used in tests and synchronous callers): queues atomically and
    /// immediately attempts to flush to `oc-server`.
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

    /// Promotes any offline `pending_drafts` waiting for verified device keys into encrypted
    /// `outbox` rows, then flushes all `Queued` outbox rows to `oc-server` without holding
    /// `sync_lock` across HTTP.
    ///
    /// **Signed-only device revocation rule on `409 StaleDevices`:**
    /// `ocd` NEVER mutates `trusted_rosters` based on an unsigned `409 StaleDevices` response from
    /// the mailbox. Instead it fetches each member's latest signed `DeviceRoster`, verifies its
    /// Ed25519 signature, and prunes a device from `wrapped_keys` ONLY if the verified signed
    /// roster actually revoked it. If the server claims a still-trusted device is revoked without
    /// a valid owner signature, delivery pauses and a `DeviceAlert` is emitted.
    pub async fn flush_outbox(&self) -> anyhow::Result<()> {
        self.promote_pending_drafts().await?;

        let queued = self
            .store
            .list_outbox_by_status(&self.cfg.mailbox_id, DeliveryStatus::Queued)?;

        for mut row in queued {
            let mut attempts = 0usize;
            while attempts < 4 {
                attempts += 1;
                match self.client.post_message(&row.send_request).await {
                    Ok(SendOutcome::Accepted(_)) => {
                        self.store.update_outbox_status(row.id, DeliveryStatus::Sent)?;
                        let _ = self.events_tx.send(IpcEvent::MessageStatus {
                            mailbox_id: Some(self.cfg.mailbox_id.clone()),
                            conversation_id: row.conversation_id,
                            id: row.id,
                            status: DeliveryStatus::Sent,
                        });
                        break;
                    }
                    Ok(SendOutcome::Cancelled) => {
                        self.store
                            .update_outbox_status(row.id, DeliveryStatus::Cancelled)?;
                        let _ = self.events_tx.send(IpcEvent::MessageStatus {
                            mailbox_id: Some(self.cfg.mailbox_id.clone()),
                            conversation_id: row.conversation_id,
                            id: row.id,
                            status: DeliveryStatus::Cancelled,
                        });
                        break;
                    }
                    Ok(SendOutcome::StaleDevices(stale)) => {
                        tracing::info!(
                            message_id = %row.id,
                            revoked = ?stale.revoked,
                            "409 StaleDevices: fetching signed DeviceRosters to verify revocations"
                        );
                        let Some(conv) = self
                            .store
                            .get_conversation_in(&self.cfg.mailbox_id, row.conversation_id)?
                        else {
                            break;
                        };
                        // 1. Refresh signed DeviceRosters for every member (pop_opk = false).
                        for member in &conv.members {
                            let _ = self.sync_profile_devices(member, false).await;
                        }

                        // 2. Check whether EVERY device the server claims revoked is actually
                        //    absent from the cryptographically verified `trusted_rosters`.
                        let mut unverified_claims: Vec<(ProfileName, RosterDeviceEntry)> =
                            Vec::new();
                        {
                            let _guard = self.sync_lock.lock().await;
                            for member in &conv.members {
                                let rec = self
                                    .store
                                    .get_trusted_roster(&self.cfg.mailbox_id, member)?;
                                for rev in &stale.revoked {
                                    if let Some(entry) = rec.active_devices.get(rev) {
                                        unverified_claims.push((member.clone(), entry.clone()));
                                    }
                                }
                            }

                            if !unverified_claims.is_empty() {
                                tracing::warn!(
                                    message_id = %row.id,
                                    count = unverified_claims.len(),
                                    "pausing delivery: server reported 409 StaleDevices without a signed DeviceRoster revocation"
                                );
                                for (member, entry) in unverified_claims {
                                    let _ = self.emit_unverified_device_alert(
                                        &member,
                                        entry.device_id,
                                        &entry.ik_sign_pub,
                                        &entry.ik_dh_pub,
                                        "server_revoked_without_signed_roster",
                                    );
                                }
                                // Keep trusted_rosters untouched and pause this outbox row!
                                break;
                            }

                            // 3. Every device in `stale.revoked` was cryptographically confirmed
                            //    revoked by its owner's signed DeviceRoster: surgically prune its
                            //    wrapper while preserving surviving ratchets and `pqxdh_init`.
                            row.send_request
                                .wrapped_keys
                                .retain(|w| !stale.revoked.contains(&w.target_device));

                            let has_recipient_target =
                                row.send_request.wrapped_keys.iter().any(|w| !w.self_sync);
                            if !has_recipient_target {
                                self.store
                                    .update_outbox_status(row.id, DeliveryStatus::Cancelled)?;
                                let _ = self.events_tx.send(IpcEvent::MessageStatus {
                                    mailbox_id: Some(self.cfg.mailbox_id.clone()),
                                    conversation_id: row.conversation_id,
                                    id: row.id,
                                    status: DeliveryStatus::Cancelled,
                                });
                                break;
                            }

                            self.store.prune_stale_outbox_targets(
                                &self.cfg.mailbox_id,
                                &stale.revoked,
                                &row.send_request,
                            )?;
                        }
                        // Retry immediately in the next loop iteration with pruned wrapped_keys.
                    }
                    Err(err) => {
                        tracing::warn!(message_id = %row.id, error = %err, "outbox send failed; isolating row");
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    async fn promote_pending_drafts(&self) -> anyhow::Result<()> {
        let drafts = self.store.list_pending_drafts(&self.cfg.mailbox_id)?;
        if drafts.is_empty() {
            return Ok(());
        }
        let own_profile = self.own_profile().await;
        let own_device = self.own_device_id().await;

        for draft in drafts {
            let Some(conv) = self
                .store
                .get_conversation_in(&self.cfg.mailbox_id, draft.conversation_id)?
            else {
                self.store.cancel_pending_draft(draft.id)?;
                continue;
            };
            if !conv.active || conv.epoch != draft.epoch {
                self.store.cancel_pending_draft(draft.id)?;
                let _ = self.events_tx.send(IpcEvent::MessageStatus {
                    mailbox_id: Some(self.cfg.mailbox_id.clone()),
                    conversation_id: draft.conversation_id,
                    id: draft.id,
                    status: DeliveryStatus::Cancelled,
                });
                continue;
            }

            let mut prefetched: BTreeMap<ProfileName, BTreeMap<DeviceId, PrekeyBundle>> =
                BTreeMap::new();
            let mut network_unavailable = false;
            for member in &conv.members {
                // Always refresh signed roster & bundles when promoting an offline draft so any
                // signed device revocations that occurred while offline are verified BEFORE wrap!
                match self.sync_profile_devices(member, true).await {
                    Ok(map) => {
                        prefetched.insert(member.clone(), map);
                    }
                    Err(err) => {
                        tracing::debug!(
                            draft_id = %draft.id,
                            member = %member,
                            error = %err,
                            "still unable to fetch prekey bundles for pending draft"
                        );
                        network_unavailable = true;
                        break;
                    }
                }
            }
            if network_unavailable {
                break;
            }

            let frame = PlaintextFrame::text(
                draft.created_at_ms,
                draft.plaintext_body.clone(),
                draft.reply_to,
            )?;
            let _guard = self.sync_lock.lock().await;
            match self
                .build_encrypted_request(
                    &conv.members,
                    draft.conversation_id,
                    draft.epoch,
                    draft.id,
                    &frame,
                    &own_profile,
                    own_device,
                    &prefetched,
                    None,
                    None,
                )
                .await
            {
                Ok((send_req, updated_sessions)) => {
                    self.store.promote_draft_to_outbox(
                        &self.cfg.mailbox_id,
                        &draft,
                        &send_req,
                        &updated_sessions,
                    )?;
                }
                Err(err) => {
                    tracing::warn!(
                        draft_id = %draft.id,
                        error = %err,
                        "could not promote pending draft yet (waiting for verified device keys)"
                    );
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
        prefetched: &BTreeMap<ProfileName, BTreeMap<DeviceId, PrekeyBundle>>,
        permit: Option<PermitId>,
        blob_id: Option<BlobId>,
    ) -> anyhow::Result<(SendMessageRequest, Vec<(DeviceId, oc_crypto::RatchetSession)>)> {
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

        if !targets.iter().any(|(_, _, is_self)| !is_self) {
            anyhow::bail!(
                "no locally trusted recipient devices for this conversation (verify peer first)"
            );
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
            permit,
        );
        let encrypted_body = encrypt_shared_body(frame, &body_aad)?;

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
            } else if let Some(bundle) = prefetched
                .get(&target_profile)
                .and_then(|m| m.get(&entry.device_id))
            {
                let own_secrets = self.secrets.lock().await;
                let (sess, init) = initiate_session(
                    &own_secrets.device_secrets,
                    bundle,
                    &entry.ik_sign_pub,
                    conversation_id,
                    epoch,
                )?;
                (sess, Some(init))
            } else {
                // Never silently drop a locally trusted device when the server omits its bundle
                // without a verified signed DeviceRoster revoking it!
                let _ = self.emit_unverified_device_alert(
                    &target_profile,
                    entry.device_id,
                    &entry.ik_sign_pub,
                    &entry.ik_dh_pub,
                    "missing_bundle_for_trusted_device",
                );
                anyhow::bail!(
                    "no verified prekey bundle available on server for trusted device {} of '{}'",
                    entry.device_id,
                    target_profile
                );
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
                permit,
            };
            let wrapped = wrap_content_key(&mut session, &encrypted_body, &wrap_ctx, pqxdh_init)?;
            wrapped_keys.push(wrapped);
            updated_sessions.push((entry.device_id, session));
        }

        if !wrapped_keys.iter().any(|w| !w.self_sync) {
            anyhow::bail!(
                "no active verified recipient devices with available sessions or server prekey bundles"
            );
        }

        let send_req = SendMessageRequest {
            id: msg_id,
            suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
            conversation_id,
            epoch,
            kind: frame.kind,
            permit,
            blob_id,
            encrypted_body: encrypted_body.encrypted_body_b64.clone(),
            body_hash: encrypted_body.body_hash.clone(),
            wrapped_keys,
        };
        Ok((send_req, updated_sessions))
    }

    /// Processes one incoming `InboxEnvelope` (from `/v1/inbox`, live `/v1/stream`, or
    /// `pending_envelopes` after verification).
    ///
    /// Guarantees:
    /// 1. Already-committed duplicate messages (crash-before-`/ack` or WS+inbox race) are
    ///    immediately `/ack`'d without touching the Double Ratchet or quarantining.
    /// 2. Envelopes from unverified sender devices are held in `pending_envelopes` with a
    ///    `DeviceAlert` (NEVER rejected/destroyed before the user can `/verify`).
    /// 3. Simultaneous first-message races fall back cleanly to PQXDH responder.
    /// 4. SQLite `commit_decrypted_message` runs BEFORE OPK removal & `keystore.save`,
    ///    which runs BEFORE `/ack`.
    /// 5. `outgoing_self_sync` is derived from authenticated `sender_address == own_profile`.
    pub async fn process_incoming_envelope(&self, env: InboxEnvelope) -> anyhow::Result<()> {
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

        // 1. Duplicate delivery / crash-before-ack idempotency check BEFORE touching ratchet!
        if self
            .store
            .has_message(&self.cfg.mailbox_id, env.conversation_id, env.message_id)?
        {
            let _ = self
                .client
                .ack_delivery(env.sender_device, env.message_id)
                .await;
            return Ok(());
        }

        // 2. Enforce local contact removal & active-epoch match BEFORE touching any ratchet!
        if self
            .store
            .is_epoch_revoked(&self.cfg.mailbox_id, env.conversation_id, env.epoch)?
        {
            tracing::info!(
                conversation_id = %env.conversation_id,
                epoch = %env.epoch,
                message_id = %env.message_id,
                "rejecting envelope for locally revoked contact/conversation epoch"
            );
            let _ = self
                .client
                .reject_delivery(env.sender_device, env.message_id)
                .await;
            return Ok(());
        }
        if !self.store.is_epoch_active_for_inbox(
            &self.cfg.mailbox_id,
            env.conversation_id,
            env.epoch,
        )? {
            let _ = self.sync_conversations().await;
            if !self.store.is_epoch_active_for_inbox(
                &self.cfg.mailbox_id,
                env.conversation_id,
                env.epoch,
            )? {
                tracing::info!(
                    conversation_id = %env.conversation_id,
                    epoch = %env.epoch,
                    message_id = %env.message_id,
                    "rejecting envelope for inactive conversation or mismatched epoch"
                );
                let _ = self
                    .client
                    .reject_delivery(env.sender_device, env.message_id)
                    .await;
                return Ok(());
            }
        }

        let sender_profile = env.sender_address.local_part().clone();
        let mut trusted = self
            .store
            .get_trusted_roster(&self.cfg.mailbox_id, &sender_profile)?;
        if !trusted.active_devices.contains_key(&env.sender_device) {
            // Non-popping roster refresh so OPKs aren't wasted.
            let _ = self.sync_profile_devices(&sender_profile, false).await;
            trusted = self
                .store
                .get_trusted_roster(&self.cfg.mailbox_id, &sender_profile)?;
        }

        // 2. Unverified sender device: hold in pending_envelopes until /verify pins it!
        let Some(sender_entry) = trusted.active_devices.get(&env.sender_device).cloned() else {
            tracing::info!(
                sender = %sender_profile,
                device = %env.sender_device,
                "holding envelope from unverified sender device until verified"
            );
            self.store
                .save_pending_envelope(&self.cfg.mailbox_id, &env)?;
            if let Some(ref init) = env.wrapped_key.pqxdh_init {
                let _ = self.emit_unverified_device_alert(
                    &sender_profile,
                    env.sender_device,
                    &init.sender_ik_sign_pub,
                    &init.sender_ik_dh_pub,
                    "unverified_sender_device",
                );
            }
            return Ok(());
        };

        let own_profile = self.own_profile().await;
        let own_device = self.own_device_id().await;

        // Multi-device consent sync (outside `sync_lock`): if an incoming media envelope cites a
        // permit not yet cached locally on THIS device, verify whether another trusted device on
        // our own profile signed and granted it!
        if env.kind != MessageKind::Text
            && sender_profile != own_profile
            && let Some(pid) = env.permit
        {
            let local_matches = self
                .store
                .get_local_granted_permit(&self.cfg.mailbox_id, &sender_profile)?
                .map(|g| g.permit_id == pid && g.epoch == env.epoch)
                .unwrap_or(false);
            if !local_matches {
                let _ = self
                    .try_sync_signed_own_permit(&own_profile, &sender_profile, pid, env.epoch)
                    .await;
            }
        }

        let (maybe_view, consumed_opk) = {
            let _guard = self.sync_lock.lock().await;
            // Re-check has_message under sync_lock to close the live-WS + sync_once race completely!
            if self.store.has_message(
                &self.cfg.mailbox_id,
                env.conversation_id,
                env.message_id,
            )? {
                drop(_guard);
                let _ = self
                    .client
                    .ack_delivery(env.sender_device, env.message_id)
                    .await;
                return Ok(());
            }

            // Re-check active epoch under sync_lock right before decrypting (and again inside
            // commit_decrypted_message's SQLite transaction) so concurrent remove_contact wins!
            if !self.store.is_epoch_active_for_inbox(
                &self.cfg.mailbox_id,
                env.conversation_id,
                env.epoch,
            )? {
                drop(_guard);
                let _ = self
                    .client
                    .reject_delivery(env.sender_device, env.message_id)
                    .await;
                return Ok(());
            }

            let existing_sess = self.store.load_session(
                &self.cfg.mailbox_id,
                env.sender_device,
                env.conversation_id,
                env.epoch,
            )?;

            let decrypted: Result<(oc_crypto::RatchetSession, PlaintextFrame, Option<u32>), oc_crypto::CryptoError> =
                if let Some(mut sess) = existing_sess {
                    match decrypt_inbox_envelope(&mut sess, &env, own_device) {
                        Ok(frame) => Ok((sess, frame, None)),
                        // Simultaneous first-message race fallback: if our initiated session has
                        // never received a reply yet and the peer sent a PQXDH init, accept it!
                        Err(_) if env.wrapped_key.pqxdh_init.is_some() && !sess.has_received_message() => {
                            let bundle = self.secrets.lock().await;
                            accept_session_and_decrypt_staged(
                                &bundle.device_secrets,
                                &env,
                                &sender_entry.ik_sign_pub,
                                &sender_entry.ik_dh_pub,
                            )
                        }
                        Err(err) => Err(err),
                    }
                } else if env.wrapped_key.pqxdh_init.is_some() {
                    let bundle = self.secrets.lock().await;
                    accept_session_and_decrypt_staged(
                        &bundle.device_secrets,
                        &env,
                        &sender_entry.ik_sign_pub,
                        &sender_entry.ik_dh_pub,
                    )
                } else {
                    Err(oc_crypto::CryptoError::DecryptFailed)
                };

            let (updated_sess, frame, consumed_opk) = match decrypted {
                Ok(v) => v,
                Err(err) => {
                    tracing::warn!(
                        message_id = %env.message_id,
                        error = %err,
                        "malformed or tampered envelope rejected and quarantined"
                    );
                    drop(_guard);
                    self.quarantine_and_reject(env.sender_device, env.message_id, &err.to_string())
                        .await;
                    return Ok(());
                }
            };

            // Derive self_sync strictly from cryptographically authenticated sender_address!
            let outgoing_self_sync = sender_profile == own_profile;

            let (display_body, parsed_media) = if frame.kind != MessageKind::Text {
                match (frame.parse_media(), env.permit) {
                    (Ok(Some(meta)), Some(pid)) => {
                        // Zero-server-trust consent check: for incoming media from a peer, verify
                        // THIS device actually granted `pid` for this epoch, kind, and size cap!
                        if !outgoing_self_sync {
                            let revoked = self
                                .store
                                .is_permit_revoked(&self.cfg.mailbox_id, pid)?;
                            let local_grant = self
                                .store
                                .get_local_granted_permit(&self.cfg.mailbox_id, &sender_profile)?;
                            let allowed = if revoked {
                                false
                            } else {
                                match local_grant {
                                    Some(ref g) => {
                                        g.permit_id == pid
                                            && g.epoch == env.epoch
                                            && ((frame.kind == MessageKind::File && g.allow_file)
                                                || (frame.kind == MessageKind::Voice
                                                    && g.allow_voice))
                                            && g.max_bytes
                                                .map(|cap| meta.size_bytes + 16 <= cap)
                                                .unwrap_or(true)
                                    }
                                    None => false,
                                }
                            };
                            if !allowed {
                                drop(_guard);
                                self.quarantine_and_reject(
                                    env.sender_device,
                                    env.message_id,
                                    "media rejected: does not match a locally granted directional permit",
                                )
                                .await;
                                return Ok(());
                            }
                        }
                        let summary = format_media_display(frame.kind, &meta);
                        (summary, Some((pid, meta)))
                    }
                    _ => {
                        drop(_guard);
                        self.quarantine_and_reject(
                            env.sender_device,
                            env.message_id,
                            "invalid media attachment metadata or missing permit",
                        )
                        .await;
                        return Ok(());
                    }
                }
            } else {
                (frame.body.clone(), None)
            };

            // Commit ratchet + decrypted message to SQLite FIRST (before consuming OPK in keystore)!
            let maybe_view = self.store.commit_decrypted_message(
                &self.cfg.mailbox_id,
                env.sender_device,
                env.conversation_id,
                env.epoch,
                &updated_sess,
                env.message_id,
                &env.sender_address,
                outgoing_self_sync,
                frame.kind,
                &display_body,
                frame.sent_at_ms,
                frame.reply_to,
            )?;
            if let Some((pid, meta)) = parsed_media {
                let _ = self.store.save_media_attachment(
                    &self.cfg.mailbox_id,
                    env.conversation_id,
                    env.message_id,
                    pid,
                    frame.kind,
                    &meta,
                    None,
                );
            }

            (maybe_view, consumed_opk)
        };

        // Only AFTER SQLite commit succeeded, remove the single-use OPK and persist KeyStore!
        if let Some(opk_id) = consumed_opk {
            let snapshot = {
                let mut bundle = self.secrets.lock().await;
                let _ = bundle.device_secrets.consume_opk(opk_id);
                bundle.clone()
            };
            self.keystore.save(&snapshot).await?;
            let _ = self.maybe_replenish_opks().await;
        }

        self.client
            .ack_delivery(env.sender_device, env.message_id)
            .await?;

        if let Some(view) = maybe_view {
            let is_incoming = !view.outgoing;
            let _ = self.events_tx.send(IpcEvent::MessageReceived {
                mailbox_id: Some(self.cfg.mailbox_id.clone()),
                conversation_id: env.conversation_id,
                message: view,
            });
            if is_incoming {
                notify_new_message(self.cfg.notifications_enabled);
            }
        }
        Ok(())
    }

    async fn drain_pending_for_device(&self, sender_device: DeviceId) {
        if let Ok(envelopes) = self
            .store
            .take_pending_envelopes_for_device(&self.cfg.mailbox_id, sender_device)
        {
            for env in envelopes {
                let _ = Box::pin(self.process_incoming_envelope(env)).await;
            }
        }
    }

    async fn quarantine_and_reject(&self, sender: DeviceId, message_id: MessageId, reason: &str) {
        let _ = self
            .store
            .mark_quarantined(&self.cfg.mailbox_id, sender, message_id, reason);
        let _ = self.client.reject_delivery(sender, message_id).await;
    }

    /// Runs a complete HTTP catch-up cycle, isolating each phase so one failing operation
    /// never blocks inbox catch-up or receipt polling.
    pub async fn sync_once(&self) -> anyhow::Result<()> {
        let _ = self.recover_pending_cert_rotation().await;
        if let Err(err) = self.sync_conversations().await {
            tracing::warn!(error = %err, "sync_conversations failed");
        }

        // Refresh rosters (non-popping) for own profile & active DM peers so devices added
        // while we were offline are discovered cleanly.
        let own_profile = self.own_profile().await;
        let _ = self.sync_profile_devices(&own_profile, false).await;
        if let Ok(views) = self.store.list_conversation_views() {
            for v in views
                .into_iter()
                .filter(|c| c.active && c.mailbox_id == self.cfg.mailbox_id)
            {
                for m in v.members {
                    let p = m.local_part();
                    if p != &own_profile {
                        let _ = self.sync_profile_devices(p, false).await;
                    }
                }
            }
        }

        // Reconcile signed media permit revocations & grants BEFORE pulling inbox envelopes so
        // an offline sibling device never accepts a revoked permit upon reconnect.
        if let Err(err) = self.reconcile_own_media_permits().await {
            tracing::warn!(error = %err, "reconcile_own_media_permits failed");
        }

        if let Err(err) = self.flush_outbox().await {
            tracing::warn!(error = %err, "flush_outbox failed");
        }

        let mut after = 0i64;
        loop {
            let batch = self.client.fetch_inbox(after, 50).await?;
            let count = batch.len();
            for env in batch {
                after = env.seq;
                if let Err(err) = self.process_incoming_envelope(env).await {
                    tracing::warn!(error = %err, "process_incoming_envelope failed");
                }
            }
            if count < 50 {
                break;
            }
        }

        let sent = self
            .store
            .list_outbox_by_status(&self.cfg.mailbox_id, DeliveryStatus::Sent)?;
        for chunk in sent.chunks(oc_proto::MAX_RECEIPT_BATCH) {
            let ids: Vec<MessageId> = chunk.iter().map(|r| r.id).collect();
            if let Ok(receipts) = self.client.post_receipts(ids).await {
                for item in receipts.receipts {
                    if item.status != DeliveryStatus::Sent
                        && let Some(conv_id) =
                            self.store.update_outbox_status(item.id, item.status)?
                    {
                        let _ = self.events_tx.send(IpcEvent::MessageStatus {
                            mailbox_id: Some(self.cfg.mailbox_id.clone()),
                            conversation_id: conv_id,
                            id: item.id,
                            status: item.status,
                        });
                    }
                }
            }
        }

        let _ = self.maybe_replenish_opks().await;
        Ok(())
    }

    /// Wakes a sleeping or low-power sync loop immediately (cancels reconnect backoff or triggers
    /// an instant catch-up sync + outbox flush).
    pub fn trigger_wakeup(&self) {
        self.flush_wake.notify_one();
        self.sync_wake.notify_one();
    }

    /// Runs the persistent WebSocket `/v1/stream` sync loop with exponential backoff,
    /// 90s read watchdog (detects half-open Tailscale sleep sockets), and background outbox flushing.
    pub async fn run_sync_loop(self: Arc<Self>, mut shutdown_rx: oneshot::Receiver<()>) {
        let mut backoff = Duration::from_secs(1);
        let max_backoff = if self.cfg.low_power {
            Duration::from_secs(120)
        } else {
            Duration::from_secs(30)
        };
        let flush_period = if self.cfg.low_power {
            Duration::from_secs(120)
        } else {
            Duration::from_secs(15)
        };

        loop {
            self.set_connection(ConnectionState::Reconnecting, None).await;
            let _ = self.recover_pending_cert_rotation().await;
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
                        _ = self.sync_wake.notified() => {
                            backoff = Duration::from_secs(1);
                            continue;
                        }
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(max_backoff);
                    continue;
                }
            };

            backoff = Duration::from_secs(1);
            self.set_connection(ConnectionState::Connected, None).await;

            if let Err(err) = self.sync_once().await {
                tracing::warn!(error = %err, "catch-up sync after WS connect failed");
            }

            let (mut sink, mut stream) = ws.split();
            let mut flush_tick = tokio::time::interval(flush_period);
            let mut last_activity = tokio::time::Instant::now();

            loop {
                let deadline = last_activity + WS_IDLE_TIMEOUT;
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        let _ = sink.send(WsMessage::Close(None)).await;
                        return;
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        tracing::warn!("WebSocket idle >90s (possible sleep/half-open socket); reconnecting");
                        break;
                    }
                    _ = self.sync_wake.notified() => {
                        if let Err(err) = self.sync_once().await {
                            tracing::warn!(error = %err, "wakeup catch-up sync failed; reconnecting");
                            break;
                        }
                        last_activity = tokio::time::Instant::now();
                    }
                    _ = self.flush_wake.notified() => {
                        let _ = self.flush_outbox().await;
                    }
                    _ = flush_tick.tick() => {
                        let _ = self.flush_outbox().await;
                    }
                    next_msg = stream.next() => {
                        last_activity = tokio::time::Instant::now();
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
                            Some(Ok(WsMessage::Pong(_))) => {}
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
                        mailbox_id: Some(self.cfg.mailbox_id.clone()),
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
                let _ = self.sync_profile_devices(&profile, false).await;
            }
            ServerStreamEvent::PermitUpdated { .. } => {
                let _ = self.reconcile_own_media_permits().await;
                let _ = self.sync_conversations().await;
            }
        }
    }

    async fn set_connection(&self, state: ConnectionState, detail: Option<String>) {
        *self.connection.write().await = state;
        let _ = self.events_tx.send(IpcEvent::ConnectionChanged {
            mailbox_id: Some(self.cfg.mailbox_id.clone()),
            state,
            detail,
        });
    }
}

fn infer_mime_type(filename: &str, kind: MessageKind) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "avif" => "image/avif",
        "opus" | "ogg" | "oga" => "audio/ogg",
        "wav" => "audio/wav",
        "mp3" => "audio/mpeg",
        "pdf" => "application/pdf",
        "txt" | "md" => "text/plain",
        _ if kind == MessageKind::Voice => "audio/ogg",
        _ => "application/octet-stream",
    }
}

fn format_media_display(kind: MessageKind, meta: &MediaAttachmentMeta) -> String {
    let size_label = if meta.size_bytes >= 1024 * 1024 {
        format!("{:.1} MB", meta.size_bytes as f64 / (1024.0 * 1024.0))
    } else if meta.size_bytes >= 1024 {
        format!("{:.1} KB", meta.size_bytes as f64 / 1024.0)
    } else {
        format!("{} B", meta.size_bytes)
    };
    let tag = match kind {
        MessageKind::Voice => {
            if let Some(ms) = meta.duration_ms {
                format!("[Voice: {} ({:.1}s, {size_label})]", meta.filename, ms as f64 / 1000.0)
            } else {
                format!("[Voice: {} ({size_label})]", meta.filename)
            }
        }
        MessageKind::File if meta.mime_type.starts_with("image/") => {
            format!("[Photo: {} ({size_label})]", meta.filename)
        }
        _ => format!("[File: {} ({size_label})]", meta.filename),
    };
    match &meta.caption {
        Some(cap) if !cap.is_empty() => format!("{tag} {cap}"),
        _ => tag,
    }
}

fn unique_safe_download_path(dir: &Path, safe_name: &str, message_id: MessageId) -> PathBuf {
    let candidate = dir.join(safe_name);
    if !candidate.exists() {
        return candidate;
    }
    let short_id = &message_id.to_string()[..8];
    if let Some((stem, ext)) = safe_name.rsplit_once('.') {
        dir.join(format!("{stem}-{short_id}.{ext}"))
    } else {
        dir.join(format!("{safe_name}-{short_id}"))
    }
}

/// Two-layer voice-note verification:
/// 1. Pure-Rust strict RFC 3533 / RFC 7845 / RFC 6716 §3.2 Ogg + Opus container/packet framing.
/// 2. Full `libopus` audio packet decoding via `ffmpeg` (piped strictly in memory, zero disk
///    writes, `-xerror` fails on any corrupt Opus packet) whenever `ffmpeg` is installed.
async fn verify_opus_audio_decodable(bytes: &[u8]) -> anyhow::Result<()> {
    validate_ogg_opus_bytes(bytes)?;

    let mut cmd = tokio::process::Command::new("ffmpeg");
    cmd.args([
        "-v", "error", "-xerror", "-f", "ogg", "-c:a", "libopus", "-i", "pipe:0", "-f", "null", "-",
    ])
    .stdin(std::process::Stdio::piped())
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::piped())
    .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            tracing::warn!(
                "ffmpeg not installed; voice validation fell back to RFC 7845/6716 container + packet framing only"
            );
            return Ok(());
        }
        Err(err) => {
            anyhow::bail!("failed to launch ffmpeg for Opus verification: {err}");
        }
    };

    let data = bytes.to_vec();
    let writer = if let Some(mut stdin) = child.stdin.take() {
        Some(tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(&data).await;
            let _ = stdin.shutdown().await;
        }))
    } else {
        None
    };

    let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .map_err(|_| anyhow::anyhow!("voice Opus decode verification timed out"))??;
    if let Some(w) = writer {
        let _ = w.await;
    }

    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(
            "voice attachment failed real libopus audio decode verification: {}",
            detail.trim()
        );
    }
    Ok(())
}
