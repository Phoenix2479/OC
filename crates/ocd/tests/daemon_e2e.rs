use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oc_proto::*;
use oc_server::{
    AppState, MailboxStore, RateLimiter, StreamHub, bind_tcp_listener, build_router,
    build_server_tls_config, generate_server_cert, serve_tls,
};
use ocd::{DaemonConfig, DaemonEngine, DaemonHub, KeyStoreMode, serve_ipc_hub, serve_ipc_socket};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{Notify, oneshot};
use url::Url;

struct HarnessServer {
    tmp_dir: PathBuf,
    db_path: PathBuf,
    cert_pem: String,
    key_pem: String,
    pin: Sha256Hex,
    addr: SocketAddr,
    store: Arc<MailboxStore>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl HarnessServer {
    async fn start() -> Self {
        let tmp_dir = std::env::temp_dir().join(format!("oc-e2e-srv-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("mailbox.db");

        let cert = generate_server_cert(
            "127.0.0.1",
            &["localhost".into()],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();

        let listener = bind_tcp_listener(SocketAddr::from(([127, 0, 0, 1], 0)), None).unwrap();
        let addr = listener.local_addr().unwrap();

        let mut srv = Self {
            tmp_dir,
            db_path: db_path.clone(),
            cert_pem: cert.cert_pem,
            key_pem: cert.key_pem,
            pin: cert.fingerprint,
            addr,
            store: Arc::new(MailboxStore::open(&db_path).unwrap()),
            shutdown_tx: None,
        };
        srv.spawn_with_listener(listener);
        srv
    }

    fn spawn_with_listener(&mut self, listener: tokio::net::TcpListener) {
        let tls_cfg = build_server_tls_config(&self.cert_pem, &self.key_pem).unwrap();
        let router = build_router(AppState {
            store: Arc::clone(&self.store),
            hub: Arc::new(StreamHub::new()),
            mail_wake: Arc::new(Notify::new()),
            server_cert_pem: self.cert_pem.clone(),
            proxy_mode: false,
            rate_limiter: Arc::new(RateLimiter::default()),
        });
        let (tx, rx) = oneshot::channel();
        self.shutdown_tx = Some(tx);
        tokio::spawn(async move {
            let _ = serve_tls(listener, tls_cfg, router, rx).await;
        });
    }

    /// Simulates a full mailbox host reboot (stops server, reopens SQLite DB, binds same port).
    async fn reboot(&mut self) {
        self.stop().await;
        self.start_again().await;
    }

    async fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    async fn start_again(&mut self) {
        self.store = Arc::new(MailboxStore::open(&self.db_path).unwrap());
        let listener = bind_tcp_listener(self.addr, None).unwrap();
        self.spawn_with_listener(listener);
    }

    fn base_url(&self) -> Url {
        Url::parse(&format!("https://127.0.0.1:{}", self.addr.port())).unwrap()
    }

    fn enroll_uri(&self, profile: &str) -> EnrollUri {
        let p = ProfileName::parse(profile).unwrap();
        let code = self.store.create_enroll_code(&p).unwrap();
        EnrollUri::new(self.base_url(), self.pin.clone(), code).unwrap()
    }
}

impl Drop for HarnessServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}

fn daemon_cfg(dir: &Path) -> DaemonConfig {
    let mut cfg = DaemonConfig::new(dir);
    cfg.keystore_mode = KeyStoreMode::FileOnly;
    cfg.notifications_enabled = false;
    cfg
}

async fn enroll_daemon(srv: &HarnessServer, root: &Path, name: &str, profile: &str) -> Arc<DaemonEngine> {
    let dir = root.join(name);
    let uri = srv.enroll_uri(profile);
    DaemonEngine::enroll_with_uri(daemon_cfg(&dir), ProfileName::parse(profile).unwrap(), &uri)
        .await
        .unwrap()
}

#[tokio::test]
async fn five_daemon_e2e_self_sync_reboot_revocation_isolation_and_ipc() {
    let mut srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-5d-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    // 5 real ocd daemon instances: alice×2, bob×2, charlie×1.
    let alice1 = enroll_daemon(&srv, &work_dir, "alice1", "alice").await;
    let alice2 = enroll_daemon(&srv, &work_dir, "alice2", "alice").await;
    let bob1 = enroll_daemon(&srv, &work_dir, "bob1", "bob").await;
    let bob2 = enroll_daemon(&srv, &work_dir, "bob2", "bob").await;
    let charlie = enroll_daemon(&srv, &work_dir, "charlie", "charlie").await;

    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();
    let p_charlie = ProfileName::parse("charlie").unwrap();

    // Device linking via signed DeviceRoster:
    // alice1 endorses [alice1, alice2], bob1 endorses [bob1, bob2], charlie endorses [charlie].
    alice1
        .publish_own_device_roster(vec![alice2.own_roster_entry().await], vec![])
        .await
        .unwrap();
    alice2
        .pin_trusted_device_sync(&p_alice, alice1.own_roster_entry().await)
        .unwrap();

    bob1.publish_own_device_roster(vec![bob2.own_roster_entry().await], vec![])
        .await
        .unwrap();
    bob2.pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();

    charlie
        .publish_own_device_roster(vec![], vec![])
        .await
        .unwrap();

    // Initial out-of-band Safety Fingerprint pinning of each peer's first device:
    // Note: alice1 ONLY pins bob1 (NOT bob2) — alice1 will verify bob2 automatically via bob1's signed DeviceRoster!
    alice1
        .pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();
    alice2
        .pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();
    bob1.pin_trusted_device_sync(&p_alice, alice1.own_roster_entry().await)
        .unwrap();
    bob2.pin_trusted_device_sync(&p_alice, alice1.own_roster_entry().await)
        .unwrap();
    bob1.pin_trusted_device_sync(&p_charlie, charlie.own_roster_entry().await)
        .unwrap();
    charlie
        .pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();

    // Mutual approvals: alice <-> bob, and bob <-> charlie.
    alice1.approve_contact(&p_bob).await.unwrap();
    bob1.approve_contact(&p_alice).await.unwrap();
    bob1.approve_contact(&p_charlie).await.unwrap();
    charlie.approve_contact(&p_bob).await.unwrap();

    for d in [&alice1, &alice2, &bob1, &bob2, &charlie] {
        d.sync_once().await.unwrap();
    }

    // Sync signed rosters so alice1 learns about bob2 cryptographically (and bob1/bob2 learn alice2).
    alice1.sync_profile_devices(&p_bob, false).await.unwrap();
    assert_eq!(
        alice1
            .store()
            .get_trusted_roster(alice1.mailbox_id(), &p_bob)
            .unwrap()
            .active_devices
            .len(),
        2,
        "alice1 must automatically trust bob2 via bob1's signed DeviceRoster"
    );

    let dm_ab = alice1.store().list_conversation_views().unwrap()[0].conversation_id;
    let dm_bc = charlie.store().list_conversation_views().unwrap()[0].conversation_id;

    // 1. Offline send + mailbox reboot + self-sync across alice's 2 devices + delivery to bob's 2 devices!
    let msg1_id = alice1
        .send_text(dm_ab, "hello before mailbox reboot".into(), None)
        .await
        .unwrap();

    // Reboot the mailbox server while bob1, bob2, and alice2 are offline!
    srv.reboot().await;

    // After reboot: alice2 (self-sync), bob1, and bob2 all sync and receive exactly 1 copy!
    alice2.sync_once().await.unwrap();
    bob1.sync_once().await.unwrap();
    bob2.sync_once().await.unwrap();

    let a2_msgs = alice2.store().get_messages(dm_ab, None, 20).unwrap();
    assert_eq!(a2_msgs.len(), 1);
    assert!(a2_msgs[0].outgoing, "alice2 self-sync copy must be marked outgoing");
    assert_eq!(a2_msgs[0].body, "hello before mailbox reboot");

    let b1_msgs = bob1.store().get_messages(dm_ab, None, 20).unwrap();
    assert_eq!(b1_msgs.len(), 1);
    assert_eq!(b1_msgs[0].body, "hello before mailbox reboot");

    let b2_msgs = bob2.store().get_messages(dm_ab, None, 20).unwrap();
    assert_eq!(b2_msgs.len(), 1);
    assert_eq!(b2_msgs[0].body, "hello before mailbox reboot");

    // Alice1 syncs receipts and sees Delivered!
    alice1.sync_once().await.unwrap();
    let a1_msgs = alice1.store().get_messages(dm_ab, None, 20).unwrap();
    assert_eq!(a1_msgs[0].id, msg1_id);
    assert_eq!(a1_msgs[0].status, DeliveryStatus::Delivered);

    // 2. Bob1 cryptographically revokes bob2 (signs DeviceRoster seq+1 AND revokes on server) ->
    //    alice1 sends next message -> automatic 409 StaleDevices fetches signed roster, verifies
    //    bob1's signature, prunes bob2, and delivers cleanly to bob1!
    bob1.revoke_own_device(bob2.own_device_id().await)
        .await
        .unwrap();
    alice1
        .send_text(dm_ab, "after bob2 revoked".into(), None)
        .await
        .unwrap();

    bob1.sync_once().await.unwrap();
    let b1_msgs2 = bob1.store().get_messages(dm_ab, None, 20).unwrap();
    assert_eq!(b1_msgs2.len(), 2);
    assert_eq!(b1_msgs2[1].body, "after bob2 revoked");

    // 3. Verify live SO_PEERCRED Unix socket NDJSON IPC on bob1 and charlie!
    let sock_path = work_dir.join("bob1.sock");
    let (ipc_stop_tx, ipc_stop_rx) = oneshot::channel();
    let bob1_for_ipc = Arc::clone(&bob1);
    let sock_clone = sock_path.clone();
    let ipc_task =
        tokio::spawn(async move { serve_ipc_socket(&sock_clone, bob1_for_ipc, ipc_stop_rx).await });
    tokio::time::sleep(Duration::from_millis(40)).await;

    let stream = UnixStream::connect(&sock_path).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut lines = BufReader::new(r).lines();

    // Set contact email for charlie via IPC & list_conversations to verify email exposure!
    let set_email_req = serde_json::to_string(&IpcRequest::new(
        1,
        IpcCommand::SetContactEmail {
            peer: p_charlie.clone(),
            email: EmailAddress::parse("charlie@example.test").unwrap(),
        },
    ))
    .unwrap();
    w.write_all(format!("{set_email_req}\n").as_bytes()).await.unwrap();
    let resp1: IpcResponse = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(resp1.ok);

    let list_req =
        serde_json::to_string(&IpcRequest::new(2, IpcCommand::ListConversations)).unwrap();
    w.write_all(format!("{list_req}\n").as_bytes()).await.unwrap();
    let resp2: IpcResponse = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(resp2.ok);
    let Some(IpcResponseData::Conversations { conversations }) = resp2.data else {
        panic!("expected Conversations data");
    };
    let charlie_view = conversations.iter().find(|c| c.conversation_id == dm_bc).unwrap();
    assert_eq!(
        charlie_view.email.as_ref().map(|e| e.as_str()),
        Some("charlie@example.test")
    );

    // Subscribe to live IPC events on bob1, remove alice, and prove bob <-> charlie is isolated & live!
    let sub_req = serde_json::to_string(&IpcRequest::new(3, IpcCommand::Subscribe)).unwrap();
    w.write_all(format!("{sub_req}\n").as_bytes()).await.unwrap();
    let resp3: IpcResponse = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(resp3.ok);

    bob1.remove_contact(&p_alice).await.unwrap();
    charlie
        .send_text(dm_bc, "charlie unaffected by alice removal".into(), None)
        .await
        .unwrap();
    bob1.sync_once().await.unwrap();

    // Confirm bob1's IPC subscriber received MessageReceived for charlie!
    let mut saw_charlie = false;
    for _ in 0..10 {
        if let Ok(Ok(Some(line))) =
            tokio::time::timeout(Duration::from_millis(400), lines.next_line()).await
        {
            if let Ok(IpcEvent::MessageReceived {
                conversation_id,
                message,
                ..
            }) = serde_json::from_str(&line)
                && conversation_id == dm_bc
                && message.body == "charlie unaffected by alice removal"
            {
                saw_charlie = true;
                break;
            }
        } else {
            break;
        }
    }
    assert!(saw_charlie, "expected live IPC MessageReceived event for charlie");

    let _ = ipc_stop_tx.send(());
    let _ = ipc_task.await;
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn crash_between_ratchet_commit_and_network_send_recovers_cleanly() {
    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-crash-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice_dir = work_dir.join("alice");
    let bob_dir = work_dir.join("bob");

    let alice = DaemonEngine::enroll_with_uri(
        daemon_cfg(&alice_dir),
        ProfileName::parse("alice").unwrap(),
        &srv.enroll_uri("alice"),
    )
    .await
    .unwrap();
    let bob = DaemonEngine::enroll_with_uri(
        daemon_cfg(&bob_dir),
        ProfileName::parse("bob").unwrap(),
        &srv.enroll_uri("bob"),
    )
    .await
    .unwrap();

    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();
    alice.pin_trusted_device_sync(&p_bob, bob.own_roster_entry().await).unwrap();
    bob.pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await).unwrap();
    alice.approve_contact(&p_bob).await.unwrap();
    bob.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob.sync_once().await.unwrap();

    let dm = alice.store().list_conversation_views().unwrap()[0].conversation_id;

    // 1. Alice atomically commits ratchet + outbox to SQLite WITHOUT sending over network,
    //    then SIMULATES A HARD CRASH by dropping the entire DaemonEngine instance!
    let msg_id = alice
        .queue_text(dm, "survived crash before HTTP POST".into(), None)
        .await
        .unwrap();
    drop(alice);

    // 2. Restart a brand-new DaemonEngine from the exact same SQLite + keystore!
    let alice_restarted = DaemonEngine::open(daemon_cfg(&alice_dir)).await.unwrap();
    alice_restarted.sync_once().await.unwrap();

    // Also send a second message after restart to prove the ratchet stayed 100% in sync!
    alice_restarted
        .send_text(dm, "second message after restart".into(), None)
        .await
        .unwrap();

    bob.sync_once().await.unwrap();
    let bob_msgs = bob.store().get_messages(dm, None, 20).unwrap();
    assert_eq!(bob_msgs.len(), 2);
    assert_eq!(bob_msgs[0].id, msg_id);
    assert_eq!(bob_msgs[0].body, "survived crash before HTTP POST");
    assert_eq!(bob_msgs[1].body, "second message after restart");

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn rogue_server_device_injection_and_malformed_envelope_quarantine() {
    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-rogue-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob = enroll_daemon(&srv, &work_dir, "bob", "bob").await;

    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();
    alice.pin_trusted_device_sync(&p_bob, bob.own_roster_entry().await).unwrap();
    bob.pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await).unwrap();
    alice.approve_contact(&p_bob).await.unwrap();
    bob.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob.sync_once().await.unwrap();

    // 1. Rogue server enrolls an UNENDORSED fake device claiming profile = "bob"!
    let rogue_bob = enroll_daemon(&srv, &work_dir, "rogue_bob", "bob").await;
    let rogue_id = rogue_bob.own_device_id().await;

    // Alice subscribes to her own events and syncs Bob's devices from the compromised server.
    let mut ev_rx = alice.subscribe_events();
    let verified_bundles = alice.sync_profile_devices(&p_bob, false).await.unwrap();

    // Alice MUST trust ONLY bob's real pinned device and MUST NOT trust rogue_bob!
    assert_eq!(verified_bundles.len(), 1);
    assert!(verified_bundles.contains_key(&bob.own_device_id().await));
    assert!(!verified_bundles.contains_key(&rogue_id));

    // Confirm a DeviceAlert was recorded & broadcast for rogue_bob!
    let alerts = alice
        .store()
        .list_device_alerts(alice.mailbox_id())
        .unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].device_id, rogue_id);
    assert_eq!(alerts[0].reason, "unverified_new_device");

    let ev = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ev, IpcEvent::DeviceAlert { device_id, .. } if device_id == rogue_id));

    // 2. Malformed/tampered envelope delivered to Bob is rejected ONCE and quarantined (never loops!).
    let dm = alice.store().list_conversation_views().unwrap()[0].conversation_id;
    let dm_epoch = alice.store().get_conversation(dm).unwrap().unwrap().epoch;
    let bad_mid = MessageId::new_v4();
    let garbage = b"not-valid-aead-ciphertext";
    let bad_req = SendMessageRequest {
        id: bad_mid,
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: dm,
        epoch: dm_epoch,
        kind: MessageKind::Text,
        permit: None,
        blob_id: None,
        encrypted_body: oc_crypto::encoding::b64std_encode(garbage),
        body_hash: oc_crypto::sha256_digest_hex(garbage),
        wrapped_keys: vec![WrappedKeyEntry {
            target_device: bob.own_device_id().await,
            self_sync: false,
            ratchet_header: RatchetHeader {
                dh_pub: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                prev_chain_len: 0,
                msg_num: 0,
            },
            pqxdh_init: None,
            ciphertext: oc_crypto::encoding::b64std_encode(&[0x99u8; WRAPPED_KEY_CT_BYTES]),
        }],
    };
    srv.store
        .accept_message(
            &oc_server::AuthenticatedDevice {
                device_id: alice.own_device_id().await,
                profile: p_alice,
            },
            &bad_req,
        )
        .unwrap();

    // First sync: Bob rejects & quarantines bad_mid cleanly!
    bob.sync_once().await.unwrap();
    assert!(
        bob.store()
            .is_quarantined(bob.mailbox_id(), alice.own_device_id().await, bad_mid)
            .unwrap()
    );
    // Server has purged bad_mid (marked rejected -> terminal state) so subsequent syncs see 0 items!
    assert_eq!(
        srv.store
            .is_message_purged(alice.own_device_id().await, bad_mid)
            .unwrap(),
        Some(true)
    );

    // Genuine next message from Alice STILL arrives cleanly on Bob!
    alice
        .send_text(dm, "valid message after quarantine".into(), None)
        .await
        .unwrap();
    bob.sync_once().await.unwrap();
    let bob_msgs = bob.store().get_messages(dm, None, 20).unwrap();
    assert_eq!(bob_msgs.len(), 1);
    assert_eq!(bob_msgs[0].body, "valid message after quarantine");

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn pre_1f_daemon_hardening_pqxdh_stale_prune_asymmetric_pin_race_groups_and_resume() {
    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-hard-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob1 = enroll_daemon(&srv, &work_dir, "bob1", "bob").await;
    let bob2 = enroll_daemon(&srv, &work_dir, "bob2", "bob").await;
    let charlie = enroll_daemon(&srv, &work_dir, "charlie", "charlie").await;

    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();
    let p_charlie = ProfileName::parse("charlie").unwrap();

    bob1.publish_own_device_roster(vec![bob2.own_roster_entry().await], vec![])
        .await
        .unwrap();
    bob2.pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();

    // 1. Asymmetric pinning + first-message PQXDH 409 StaleDevices surgical prune:
    // Alice pins bob1 (learning bob2 via bob1's roster), while bob1 has NOT pinned Alice yet!
    alice
        .pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();
    alice.approve_contact(&p_bob).await.unwrap();
    bob1.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob1.sync_once().await.unwrap();
    alice.sync_profile_devices(&p_bob, false).await.unwrap();

    let dm_ab = alice.store().list_conversation_views().unwrap()[0].conversation_id;

    // Alice queues a FIRST PQXDH message to [bob1, bob2] while bob1 signs roster revoking bob2 before HTTP POST!
    let msg1_id = alice
        .queue_text(dm_ab, "first PQXDH survives 409 prune & asymmetric pin".into(), None)
        .await
        .unwrap();
    bob1.revoke_own_device(bob2.own_device_id().await)
        .await
        .unwrap();
    // Flush outbox -> hits 409 StaleDevices, verifies bob1's signed roster_seq+1, and surgically
    // strips bob2 WITHOUT losing bob1's pqxdh_init!
    alice.flush_outbox().await.unwrap();

    // Bob1 syncs BEFORE pinning Alice -> must hold envelope in pending_envelopes (NOT reject/quarantine!).
    bob1.sync_once().await.unwrap();
    assert!(bob1.store().get_messages(dm_ab, None, 20).unwrap().is_empty());
    assert!(
        !bob1
            .store()
            .is_quarantined(bob1.mailbox_id(), alice.own_device_id().await, msg1_id)
            .unwrap()
    );

    // Bob1 now pins Alice -> held pending PQXDH envelope automatically decrypts and delivers!
    bob1.pin_trusted_device(&p_alice, alice.own_roster_entry().await)
        .await
        .unwrap();
    let bob1_msgs = bob1.store().get_messages(dm_ab, None, 20).unwrap();
    assert_eq!(bob1_msgs.len(), 1);
    assert_eq!(bob1_msgs[0].id, msg1_id);
    assert_eq!(
        bob1_msgs[0].body,
        "first PQXDH survives 409 prune & asymmetric pin"
    );

    // 2. Duplicate envelope delivery (simulating crash before /ack) MUST NOT quarantine or break ratchet!
    let dup_env = InboxEnvelope {
        seq: 999,
        sender_device: alice.own_device_id().await,
        sender_address: Address::local(p_alice.clone()),
        message_id: msg1_id,
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: dm_ab,
        epoch: bob1.store().get_conversation(dm_ab).unwrap().unwrap().epoch,
        kind: MessageKind::Text,
        permit: None,
        encrypted_body: oc_crypto::encoding::b64std_encode(b"already-saved"),
        body_hash: oc_crypto::sha256_digest_hex(b"already-saved"),
        wrapped_key: WrappedKeyEntry {
            target_device: bob1.own_device_id().await,
            self_sync: false,
            ratchet_header: RatchetHeader {
                dh_pub: oc_crypto::encoding::b64url_encode(&[0x11u8; 32]),
                prev_chain_len: 0,
                msg_num: 0,
            },
            pqxdh_init: None,
            ciphertext: oc_crypto::encoding::b64std_encode(&[0x22u8; WRAPPED_KEY_CT_BYTES]),
        },
    };
    bob1.process_incoming_envelope(dup_env).await.unwrap();
    assert!(
        !bob1
            .store()
            .is_quarantined(bob1.mailbox_id(), alice.own_device_id().await, msg1_id)
            .unwrap()
    );
    // Subsequent message from Alice still decrypts cleanly!
    alice
        .send_text(dm_ab, "after duplicate ack check".into(), None)
        .await
        .unwrap();
    bob1.sync_once().await.unwrap();
    assert_eq!(bob1.store().get_messages(dm_ab, None, 20).unwrap().len(), 2);

    // 3. Simultaneous first-message race between Alice and Charlie (neither has a session yet!).
    alice
        .pin_trusted_device_sync(&p_charlie, charlie.own_roster_entry().await)
        .unwrap();
    charlie
        .pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await)
        .unwrap();
    alice.approve_contact(&p_charlie).await.unwrap();
    charlie.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    charlie.sync_once().await.unwrap();

    let dm_ac = alice
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.title == "charlie")
        .unwrap()
        .conversation_id;

    // Both initiate PQXDH independently before either receives the other's message!
    alice
        .send_text(dm_ac, "alice simultaneous hi".into(), None)
        .await
        .unwrap();
    charlie
        .send_text(dm_ac, "charlie simultaneous hi".into(), None)
        .await
        .unwrap();
    alice.sync_once().await.unwrap();
    charlie.sync_once().await.unwrap();

    let a_ac_msgs = alice.store().get_messages(dm_ac, None, 20).unwrap();
    let c_ac_msgs = charlie.store().get_messages(dm_ac, None, 20).unwrap();
    assert_eq!(a_ac_msgs.len(), 2, "alice must see both simultaneous first messages");
    assert_eq!(c_ac_msgs.len(), 2, "charlie must see both simultaneous first messages");

    // 4. Group survives 2nd+ sync_conversations() without deactivating!
    bob1.pin_trusted_device_sync(&p_charlie, charlie.own_roster_entry().await)
        .unwrap();
    charlie
        .pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();
    bob1.approve_contact(&p_charlie).await.unwrap();
    charlie.approve_contact(&p_bob).await.unwrap();
    let gid = alice
        .create_group("CoreTeam".into(), vec![p_bob.clone(), p_charlie.clone()])
        .await
        .unwrap();
    for _ in 0..3 {
        alice.sync_once().await.unwrap();
        bob1.sync_once().await.unwrap();
        charlie.sync_once().await.unwrap();
    }
    for d in [&alice, &bob1, &charlie] {
        let grp = d.store().get_conversation(gid).unwrap().unwrap();
        assert!(grp.active, "group must stay active across repeated syncs");
    }

    // 5. Drop-after-redemption recovery via DaemonEngine::resume_enrollment!
    let resume_dir = work_dir.join("resume_dave");
    let dave_uri = srv.enroll_uri("dave");
    let p_dave = ProfileName::parse("dave").unwrap();
    let dave_secrets = oc_crypto::DeviceSecrets::generate(p_dave.clone(), 4).unwrap();
    let (dave_cert, dave_key) = ocd::generate_client_tls_cert(dave_secrets.device_id).unwrap();
    let pending = ocd::PendingEnrollment {
        mailbox_id: MailboxId::primary(),
        profile: p_dave.clone(),
        enroll_uri: dave_uri.to_uri_string(),
        claim_id: ClaimId::new_v4(),
        device_secrets: dave_secrets,
        client_tls_cert_pem: dave_cert,
        client_tls_key_pem: dave_key,
    };
    let ks = ocd::KeyStore::new(&resume_dir, KeyStoreMode::FileOnly);
    ks.save_pending_enrollment(&pending).unwrap();

    // First resume redeems the code on the server.
    let dave_engine = DaemonEngine::resume_enrollment(daemon_cfg(&resume_dir))
        .await
        .unwrap();
    assert_eq!(dave_engine.status_snapshot().await.unwrap().profile, p_dave);
    assert!(ks.load_pending_enrollment(&MailboxId::primary()).unwrap().is_none());

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn trust_boundary_regressions_unsigned_409_removed_epoch_and_offline_draft_revoke_reconnect() {
    let mut srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-trust-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob1 = enroll_daemon(&srv, &work_dir, "bob1", "bob").await;
    let bob2 = enroll_daemon(&srv, &work_dir, "bob2", "bob").await;

    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();

    // Bob1 endorses [bob1, bob2]; Alice pins bob1, Bob1 pins Alice.
    bob1.publish_own_device_roster(vec![bob2.own_roster_entry().await], vec![])
        .await
        .unwrap();
    bob2.pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();
    alice
        .pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();
    bob1.pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await)
        .unwrap();
    bob2.pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await)
        .unwrap();

    alice.approve_contact(&p_bob).await.unwrap();
    bob1.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob1.sync_once().await.unwrap();
    bob2.sync_once().await.unwrap();
    alice.sync_profile_devices(&p_bob, false).await.unwrap();

    let dm_epoch1_conv = alice.store().list_conversation_views().unwrap()[0].conversation_id;
    let dm_epoch1 = alice.store().get_conversation(dm_epoch1_conv).unwrap().unwrap().epoch;

    // -------------------------------------------------------------------------
    // TEST 1 (Phase 1F scenario): Alice is OFFLINE with NO session yet, types a
    // message, Bob revokes bob2 with a signed DeviceRoster, Alice reconnects ->
    // Alice's offline draft survives, verifies Bob's signed roster, and bob1
    // receives EXACTLY ONE copy!
    // -------------------------------------------------------------------------
    srv.stop().await;
    let offline_id = alice
        .queue_text(
            dm_epoch1_conv,
            "typed while mailbox completely offline".into(),
            None,
        )
        .await
        .unwrap();
    // Draft is already persisted locally as Queued even though server was down!
    assert_eq!(
        alice
            .store()
            .list_pending_drafts(alice.mailbox_id())
            .unwrap()
            .len(),
        1
    );

    srv.start_again().await;
    bob1.revoke_own_device(bob2.own_device_id().await)
        .await
        .unwrap();

    // Alice reconnects and syncs -> promotes draft with verified signed roster [bob1]!
    alice.sync_once().await.unwrap();
    assert!(
        alice
            .store()
            .list_pending_drafts(alice.mailbox_id())
            .unwrap()
            .is_empty()
    );

    bob1.sync_once().await.unwrap();
    let b1_msgs = bob1.store().get_messages(dm_epoch1_conv, None, 20).unwrap();
    assert_eq!(b1_msgs.len(), 1);
    assert_eq!(b1_msgs[0].id, offline_id);
    assert_eq!(b1_msgs[0].body, "typed while mailbox completely offline");

    // -------------------------------------------------------------------------
    // TEST 2 (Contact Removal + Re-Approval Epoch Enforcement):
    // Alice sends a valid message in epoch_1 -> Bob captures the raw envelope
    // before removal -> Bob removes Alice -> Bob & Alice re-approve (epoch_2) ->
    // Delayed authentic epoch_1 envelope MUST be rejected & never saved, while
    // a new epoch_2 message arrives cleanly!
    // -------------------------------------------------------------------------
    let old_msg_id = alice
        .send_text(dm_epoch1_conv, "delayed from removed epoch 1".into(), None)
        .await
        .unwrap();

    // Capture the raw authentic envelope from the server inbox BEFORE Bob removes Alice!
    let delayed_inbox = srv
        .store
        .fetch_inbox(
            &oc_server::AuthenticatedDevice {
                device_id: bob1.own_device_id().await,
                profile: p_bob.clone(),
            },
            0,
            50,
        )
        .unwrap();
    let delayed_old_env = delayed_inbox
        .into_iter()
        .find(|e| e.message_id == old_msg_id)
        .expect("old epoch envelope must exist on server before removal");
    assert_eq!(delayed_old_env.epoch, dm_epoch1);

    // Bob removes Alice locally & on server, then both re-approve creating epoch_2!
    bob1.remove_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();

    alice.approve_contact(&p_bob).await.unwrap();
    bob1.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob1.sync_once().await.unwrap();

    let dm_epoch2_view = bob1
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.active && c.title == "alice")
        .unwrap();
    let dm_epoch2 = bob1
        .store()
        .get_conversation(dm_epoch2_view.conversation_id)
        .unwrap()
        .unwrap()
        .epoch;
    assert_ne!(dm_epoch2, dm_epoch1);

    // Replay / delayed delivery of the authentic epoch_1 envelope -> MUST stay closed!
    bob1.process_incoming_envelope(delayed_old_env)
        .await
        .unwrap();
    assert!(
        !bob1
            .store()
            .has_message(bob1.mailbox_id(), dm_epoch1_conv, old_msg_id)
            .unwrap(),
        "delayed message from removed epoch_1 must NEVER be committed after removal/re-approval"
    );

    // New message in epoch_2 arrives cleanly!
    alice
        .send_text(
            dm_epoch2_view.conversation_id,
            "fresh message in epoch 2".into(),
            None,
        )
        .await
        .unwrap();
    bob1.sync_once().await.unwrap();
    let epoch2_msgs = bob1
        .store()
        .get_messages(dm_epoch2_view.conversation_id, None, 20)
        .unwrap();
    assert_eq!(epoch2_msgs.len(), 1);
    assert_eq!(epoch2_msgs[0].body, "fresh message in epoch 2");

    // -------------------------------------------------------------------------
    // TEST 3 (Signed-Only 409 StaleDevices):
    // Rogue server revokes bob1 WITHOUT Bob signing a DeviceRoster update ->
    // Alice's flush_outbox MUST NOT remove bob1 from trusted_rosters, MUST NOT
    // strip bob1, and MUST emit a DeviceAlert("server_revoked_without_signed_roster")!
    // -------------------------------------------------------------------------
    let paused_id = alice
        .queue_text(
            dm_epoch2_view.conversation_id,
            "must pause if server lies about revoking bob1".into(),
            None,
        )
        .await
        .unwrap();
    // Server unilaterally revokes bob1 with NO signed roster update from Bob!
    srv.store.revoke_device(bob1.own_device_id().await).unwrap();

    let mut ev_rx = alice.subscribe_events();
    alice.flush_outbox().await.unwrap();

    // bob1 MUST STILL be in Alice's locally trusted roster!
    let alice_trusted_bob = alice
        .store()
        .get_trusted_roster(alice.mailbox_id(), &p_bob)
        .unwrap();
    assert!(
        alice_trusted_bob
            .active_devices
            .contains_key(&bob1.own_device_id().await),
        "unsigned 409 StaleDevices must NEVER mutate trusted_rosters"
    );

    // Outbox row stays Queued (paused, NOT silently cancelled or stripped)!
    let queued = alice
        .store()
        .list_outbox_by_status(alice.mailbox_id(), DeliveryStatus::Queued)
        .unwrap();
    assert!(queued.iter().any(|r| r.id == paused_id));

    // DeviceAlert was emitted explaining why delivery paused!
    let ev = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(ev, IpcEvent::DeviceAlert { ref reason, .. } if reason == "server_revoked_without_signed_roster"),
        "expected server_revoked_without_signed_roster alert, got {ev:?}"
    );

    // -------------------------------------------------------------------------
    // TEST 4 (verify_device exact fingerprint mismatch rejection):
    // -------------------------------------------------------------------------
    let wrong_fp = Sha256Hex::from_bytes(&[0x00u8; 32]);
    assert!(
        alice
            .verify_device(&p_bob, bob1.own_device_id().await, Some(wrong_fp))
            .await
            .is_err(),
        "verify_device must refuse mismatched expected_fingerprint"
    );

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn phase_1g_five_member_encrypted_group_lifecycle_and_rogue_injection_rejection() {
    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-1g-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    // 6 real ocd daemons: initial 5-member group (alice, bob, charlie, dave, eve) + frank added later!
    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob = enroll_daemon(&srv, &work_dir, "bob", "bob").await;
    let charlie = enroll_daemon(&srv, &work_dir, "charlie", "charlie").await;
    let dave = enroll_daemon(&srv, &work_dir, "dave", "dave").await;
    let eve = enroll_daemon(&srv, &work_dir, "eve", "eve").await;
    let frank = enroll_daemon(&srv, &work_dir, "frank", "frank").await;
    let mallory = enroll_daemon(&srv, &work_dir, "mallory", "mallory").await;

    let names = ["alice", "bob", "charlie", "dave", "eve", "frank"];
    let daemons = [&alice, &bob, &charlie, &dave, &eve, &frank];
    let profiles: Vec<ProfileName> = names.iter().map(|n| ProfileName::parse(*n).unwrap()).collect();

    // Pin everyone's verified first devices across the household.
    let mut entries = Vec::new();
    for d in &daemons {
        entries.push(d.own_roster_entry().await);
    }
    for (i, d) in daemons.iter().enumerate() {
        for (j, p) in profiles.iter().enumerate() {
            if i != j {
                d.pin_trusted_device_sync(p, entries[j].clone()).unwrap();
            }
        }
    }

    // Mutual contact approval between admin Alice and every household member (bob..frank).
    for j in 1..daemons.len() {
        alice.approve_contact(&profiles[j]).await.unwrap();
        daemons[j].approve_contact(&profiles[0]).await.unwrap();
    }
    for d in &daemons {
        d.sync_once().await.unwrap();
    }

    // 1. Admin Alice creates 5-member group "Family" (group_epoch = 1).
    let gid = alice
        .create_group(
            "Family".into(),
            vec![
                profiles[1].clone(),
                profiles[2].clone(),
                profiles[3].clone(),
                profiles[4].clone(),
            ],
        )
        .await
        .unwrap();

    // Sync bob, charlie, eve (leave dave offline during message 1 to test offline catch-up!).
    for d in [&alice, &bob, &charlie, &eve] {
        d.sync_once().await.unwrap();
    }

    // 2. Live group chat + offline catch-up for dave!
    alice
        .send_text(gid, "welcome to the 5-member Family group!".into(), None)
        .await
        .unwrap();
    for d in [&bob, &charlie, &eve] {
        d.sync_once().await.unwrap();
        let msgs = d.store().get_messages(gid, None, 20).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].body, "welcome to the 5-member Family group!");
    }

    // Dave comes online later and catches up cleanly!
    dave.sync_once().await.unwrap();
    let dave_msgs = dave.store().get_messages(gid, None, 20).unwrap();
    assert_eq!(dave_msgs.len(), 1);
    assert_eq!(dave_msgs[0].body, "welcome to the 5-member Family group!");

    // Bob replies to the entire 5-member group (even without DMs to charlie/dave/eve!).
    bob.send_text(gid, "bob replying to everyone!".into(), None)
        .await
        .unwrap();
    for d in [&alice, &charlie, &dave, &eve] {
        d.sync_once().await.unwrap();
        let msgs = d.store().get_messages(gid, None, 20).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[1].body, "bob replying to everyone!");
    }

    // 3. Non-admin Bob cannot add or remove members!
    assert!(bob.add_group_member(gid, profiles[5].clone()).await.is_err());
    assert!(bob.remove_group_member(gid, profiles[4].clone()).await.is_err());

    // 4. Rogue server tries to inject unauthorized `mallory` via unsigned/non-admin GroupRoster ->
    //    must be rejected by every member while preserving their active group!
    let p_mallory = ProfileName::parse("mallory").unwrap();
    let rogue_roster = oc_crypto::sign_group_roster(
        &oc_crypto::DeviceSecrets::generate(p_mallory.clone(), 0).unwrap(),
        gid,
        "Family".into(),
        2,
        vec![p_mallory.clone()],
        vec![
            profiles[0].clone(),
            profiles[1].clone(),
            profiles[2].clone(),
            profiles[3].clone(),
            profiles[4].clone(),
            p_mallory.clone(),
        ],
    )
    .unwrap();
    // Server itself rejects non-admin / wrong-signer update!
    assert!(
        srv.store
            .update_group_roster(
                &oc_server::AuthenticatedDevice {
                    device_id: mallory.own_device_id().await,
                    profile: p_mallory.clone(),
                },
                &rogue_roster,
            )
            .is_err()
    );

    // 5. Admin Alice adds Frank (group_epoch = 2, rotates EpochId)!
    alice
        .add_group_member(gid, profiles[5].clone())
        .await
        .unwrap();
    for d in &daemons {
        d.sync_once().await.unwrap();
        let grp = d.store().get_conversation(gid).unwrap().unwrap();
        assert!(grp.active);
        assert_eq!(grp.group_roster.as_ref().unwrap().group_epoch, 2);
        assert_eq!(grp.members.len(), 6);
    }

    frank
        .send_text(gid, "frank joined at epoch 2!".into(), None)
        .await
        .unwrap();
    for d in [&alice, &bob, &charlie, &dave, &eve] {
        d.sync_once().await.unwrap();
        let msgs = d.store().get_messages(gid, None, 20).unwrap();
        assert_eq!(msgs.last().unwrap().body, "frank joined at epoch 2!");
    }

    // 6. Admin Alice removes Eve (group_epoch = 3, rotates EpochId)!
    alice
        .remove_group_member(gid, profiles[4].clone())
        .await
        .unwrap();
    for d in &daemons {
        d.sync_once().await.unwrap();
    }

    // Eve's group is now inactive; remaining 5 members see group_epoch = 3 without Eve!
    assert!(!eve.store().get_conversation(gid).unwrap().unwrap().active);
    for d in [&alice, &bob, &charlie, &dave, &frank] {
        let grp = d.store().get_conversation(gid).unwrap().unwrap();
        assert!(grp.active);
        assert_eq!(grp.group_roster.as_ref().unwrap().group_epoch, 3);
        assert!(!grp.members.contains(&profiles[4]));
    }

    // Eve cannot send any new messages to the group!
    assert!(eve.send_text(gid, "eve locked out".into(), None).await.is_err());

    // Remaining members continue chatting cleanly on epoch 3; Eve receives ZERO copies!
    let eve_count_before = eve.store().get_messages(gid, None, 20).unwrap().len();
    alice
        .send_text(gid, "secret after eve removed".into(), None)
        .await
        .unwrap();
    for d in [&bob, &charlie, &dave, &frank] {
        d.sync_once().await.unwrap();
        let msgs = d.store().get_messages(gid, None, 20).unwrap();
        assert_eq!(msgs.last().unwrap().body, "secret after eve removed");
    }
    eve.sync_once().await.unwrap();
    assert_eq!(
        eve.store().get_messages(gid, None, 20).unwrap().len(),
        eve_count_before,
        "removed member Eve must receive zero messages after epoch rotation"
    );

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn phase_2a_daemon_copy_paste_invite_code_and_ipc_roundtrip() {
    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-2a-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob = enroll_daemon(&srv, &work_dir, "bob", "bob").await;

    let alice_profile = ProfileName::parse("alice").unwrap();
    let bob_profile = ProfileName::parse("bob").unwrap();

    // Serve Alice's IPC socket and request a copy-paste invite code through IPC!
    let sock_path = work_dir.join("alice.sock");
    let (ipc_stop_tx, ipc_stop_rx) = oneshot::channel();
    let alice_for_ipc = Arc::clone(&alice);
    let sock_for_srv = sock_path.clone();
    tokio::spawn(async move {
        let _ = serve_ipc_socket(&sock_for_srv, alice_for_ipc, ipc_stop_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let stream = UnixStream::connect(&sock_path).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let req = serde_json::to_string(&IpcRequest::new(1, IpcCommand::IssueInviteCode)).unwrap();
    w.write_all(format!("{req}\n").as_bytes()).await.unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: IpcResponse = serde_json::from_str(&line).unwrap();
    assert!(resp.ok, "IssueInviteCode failed: {:?}", resp.error);
    let Some(IpcResponseData::InviteCode { token, expires_at }) = resp.data else {
        panic!("expected InviteCode response, got {:?}", resp.data);
    };
    assert_eq!(token.len(), 43);
    assert!(expires_at > 0);

    // Bob redeems the copy-paste code (zero SMTP!) -> mutual encrypted DM activates!
    let peer = bob.accept_invite(token).await.unwrap();
    assert_eq!(peer, alice_profile);
    alice.sync_once().await.unwrap();

    alice.pin_trusted_device_sync(&bob_profile, bob.own_roster_entry().await).unwrap();
    bob.pin_trusted_device_sync(&alice_profile, alice.own_roster_entry().await).unwrap();

    let conv = alice
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.title == "bob" && c.active)
        .expect("active DM with bob");
    alice
        .send_text(conv.conversation_id, "Zero-SMTP invite works!".into(), None)
        .await
        .unwrap();
    bob.sync_once().await.unwrap();
    let msgs = bob
        .store()
        .get_messages(conv.conversation_id, None, 10)
        .unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].body, "Zero-SMTP invite works!");

    let _ = ipc_stop_tx.send(());
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn phase_2b_multi_mailbox_single_daemon_unified_ipc_and_hot_reload() {
    // Two completely independent oc-server mailboxes!
    let srv_primary = HarnessServer::start().await;
    let srv_work = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-2b-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice_state = work_dir.join("alice_multi");
    let primary_id = MailboxId::primary();
    let work_id = MailboxId::parse("work").unwrap();

    // 1. Alice enrolls on her `primary` mailbox first.
    let mut cfg_primary = daemon_cfg(&alice_state);
    cfg_primary.mailbox_id = primary_id.clone();
    let _alice_p = DaemonEngine::enroll_with_uri(
        cfg_primary.clone(),
        ProfileName::parse("alice").unwrap(),
        &srv_primary.enroll_uri("alice"),
    )
    .await
    .unwrap();

    // Bob is on srv_primary; Carol is on srv_work!
    let bob = enroll_daemon(&srv_primary, &work_dir, "bob", "bob").await;
    let carol = enroll_daemon(&srv_work, &work_dir, "carol", "carol").await;

    // 2. Start ONE unified DaemonHub + IPC socket for Alice (initially only `primary`).
    let hub = DaemonHub::open_all(daemon_cfg(&alice_state)).await.unwrap();
    let sock = work_dir.join("alice.sock");
    let (ipc_stop_tx, ipc_stop_rx) = oneshot::channel();
    let hub_ipc = Arc::clone(&hub);
    let sock_srv = sock.clone();
    tokio::spawn(async move {
        let _ = serve_ipc_hub(&sock_srv, hub_ipc, ipc_stop_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. Alice pairs a SECOND mailbox (`work`) into the SAME state dir and hot-reloads via IPC!
    let mut cfg_work = daemon_cfg(&alice_state);
    cfg_work.mailbox_id = work_id.clone();
    let _alice_w = DaemonEngine::enroll_with_uri(
        cfg_work,
        ProfileName::parse("alice").unwrap(),
        &srv_work.enroll_uri("alice"),
    )
    .await
    .unwrap();

    let stream = UnixStream::connect(&sock).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);

    let send_ipc = |id: u64, mb: Option<MailboxId>, cmd: IpcCommand| {
        serde_json::to_string(&IpcRequest::for_mailbox(id, mb, cmd)).unwrap() + "\n"
    };

    // Hot-reload via ReloadMailboxes -> both `primary` and `work` are now live in ONE DaemonHub!
    w.write_all(send_ipc(1, None, IpcCommand::ReloadMailboxes).as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let reload_resp: IpcResponse = serde_json::from_str(&line).unwrap();
    assert!(reload_resp.ok);
    let Some(IpcResponseData::Mailboxes { mailboxes }) = reload_resp.data else {
        panic!("expected Mailboxes response");
    };
    assert_eq!(mailboxes.len(), 2);
    assert_eq!(mailboxes[0].mailbox_id, primary_id);
    assert_eq!(mailboxes[1].mailbox_id, work_id);

    // 4. Connect Alice<->Bob on `primary` and Alice<->Carol on `work` using mailbox-scoped IPC!
    let bob_code = bob.issue_invite_code().await.unwrap().token;
    let carol_code = carol.issue_invite_code().await.unwrap().token;

    w.write_all(
        send_ipc(
            2,
            Some(primary_id.clone()),
            IpcCommand::AcceptInvite { token: bob_code },
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(serde_json::from_str::<IpcResponse>(&line).unwrap().ok);

    w.write_all(
        send_ipc(
            3,
            Some(work_id.clone()),
            IpcCommand::AcceptInvite { token: carol_code },
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(serde_json::from_str::<IpcResponse>(&line).unwrap().ok);

    // Pin Bob on `primary`, Carol on `work`, and Alice on both Bob & Carol.
    let alice_p_eng = hub.engine_for(Some(&primary_id)).await.unwrap();
    let alice_w_eng = hub.engine_for(Some(&work_id)).await.unwrap();
    let alice_prof = ProfileName::parse("alice").unwrap();
    let bob_prof = ProfileName::parse("bob").unwrap();
    let carol_prof = ProfileName::parse("carol").unwrap();

    alice_p_eng
        .pin_trusted_device_sync(&bob_prof, bob.own_roster_entry().await)
        .unwrap();
    bob.pin_trusted_device_sync(&alice_prof, alice_p_eng.own_roster_entry().await)
        .unwrap();
    alice_w_eng
        .pin_trusted_device_sync(&carol_prof, carol.own_roster_entry().await)
        .unwrap();
    carol
        .pin_trusted_device_sync(&alice_prof, alice_w_eng.own_roster_entry().await)
        .unwrap();

    // 5. ListConversations returns BOTH conversations in ONE unified view with distinct mailbox_ids!
    w.write_all(send_ipc(4, None, IpcCommand::ListConversations).as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let conv_resp: IpcResponse = serde_json::from_str(&line).unwrap();
    let Some(IpcResponseData::Conversations { conversations }) = conv_resp.data else {
        panic!("expected Conversations");
    };
    let bob_conv = conversations
        .iter()
        .find(|c| c.title == "bob" && c.mailbox_id == primary_id)
        .expect("bob on primary");
    let carol_conv = conversations
        .iter()
        .find(|c| c.title == "carol" && c.mailbox_id == work_id)
        .expect("carol on work");

    // 6. SendText via IPC automatically routes to the right server solely by conversation_id!
    w.write_all(
        send_ipc(
            5,
            None,
            IpcCommand::SendText {
                conversation_id: bob_conv.conversation_id,
                text: "Hello Bob on primary!".into(),
                reply_to: None,
            },
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(serde_json::from_str::<IpcResponse>(&line).unwrap().ok);

    w.write_all(
        send_ipc(
            6,
            None,
            IpcCommand::SendText {
                conversation_id: carol_conv.conversation_id,
                text: "Hello Carol on work!".into(),
                reply_to: None,
            },
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(serde_json::from_str::<IpcResponse>(&line).unwrap().ok);

    // Sync both mailboxes & peers and verify strict isolation and delivery!
    hub.sync_all_once().await.unwrap();
    bob.sync_once().await.unwrap();
    carol.sync_once().await.unwrap();

    let bob_msgs = bob
        .store()
        .get_messages(bob_conv.conversation_id, None, 10)
        .unwrap();
    assert_eq!(bob_msgs.len(), 1);
    assert_eq!(bob_msgs[0].body, "Hello Bob on primary!");

    let carol_msgs = carol
        .store()
        .get_messages(carol_conv.conversation_id, None, 10)
        .unwrap();
    assert_eq!(carol_msgs.len(), 1);
    assert_eq!(carol_msgs[0].body, "Hello Carol on work!");

    // Both Bob and Carol reply simultaneously -> Alice receives both in ONE unified store!
    bob.send_text(bob_conv.conversation_id, "Reply from Bob".into(), None)
        .await
        .unwrap();
    carol
        .send_text(carol_conv.conversation_id, "Reply from Carol".into(), None)
        .await
        .unwrap();
    hub.sync_all_once().await.unwrap();

    let alice_bob_msgs = hub
        .store()
        .get_messages(bob_conv.conversation_id, None, 10)
        .unwrap();
    assert_eq!(alice_bob_msgs.last().unwrap().body, "Reply from Bob");
    let alice_carol_msgs = hub
        .store()
        .get_messages(carol_conv.conversation_id, None, 10)
        .unwrap();
    assert_eq!(alice_carol_msgs.last().unwrap().body, "Reply from Carol");

    let _ = ipc_stop_tx.send(());
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn phase_2c_directional_media_permits_online_only_revoke_regrant_and_safe_0600_downloads() {
    use std::os::unix::fs::PermissionsExt;

    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-2c-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob = enroll_daemon(&srv, &work_dir, "bob", "bob").await;
    let charlie = enroll_daemon(&srv, &work_dir, "charlie", "charlie").await;

    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();

    // Establish mutual DM between Alice and Bob and pin keys.
    alice.approve_contact(&p_bob).await.unwrap();
    bob.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob.sync_once().await.unwrap();
    alice
        .pin_trusted_device_sync(&p_bob, bob.own_roster_entry().await)
        .unwrap();
    bob.pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await)
        .unwrap();

    let dm_id = alice
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.title == "bob" && c.active)
        .unwrap()
        .conversation_id;

    // Create sample original-quality photo bytes & real RFC 7845 Ogg Opus voice note bytes.
    let photo_bytes: Vec<u8> = (0..4096u32).map(|i| ((i * 31) % 251) as u8).collect();
    let photo_path = work_dir.join("sunset_original.jpg");
    std::fs::write(&photo_path, &photo_bytes).unwrap();

    let voice_bytes = valid_ogg_opus_sample();
    let voice_path = work_dir.join("note.ogg");
    std::fs::write(&voice_path, &voice_bytes).unwrap();

    // 1. Default OFF: Alice cannot send photo or voice note before Bob grants a permit!
    assert!(
        alice
            .send_media(dm_id, MessageKind::File, &photo_path, None, None, None)
            .await
            .is_err()
    );

    // 2. Bob grants Alice a directional permit (file + voice, store-and-forward).
    let permit1 = bob
        .grant_media_permit(&p_alice, true, true, false, None)
        .await
        .unwrap();
    assert!(permit1.allow_file && permit1.allow_voice && !permit1.online_only);

    // Strictly directional: Bob STILL cannot send media to Alice!
    assert!(
        bob.send_media(dm_id, MessageKind::File, &photo_path, None, None, None)
            .await
            .is_err()
    );

    // 3. Alice sends original-quality photo + Opus voice note!
    let photo_mid = alice
        .send_media(
            dm_id,
            MessageKind::File,
            &photo_path,
            None,
            Some("Full quality!".into()),
            None,
        )
        .await
        .unwrap();
    let voice_mid = alice
        .send_media(dm_id, MessageKind::Voice, &voice_path, Some(4200), None, None)
        .await
        .unwrap();

    // Sister-Test #3: Simulate Bob being offline for 8 days before syncing -> BOTH the message
    // AND its encrypted media blobs must still be alive (30-day TTL, not 7-day)!
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let _ = srv.store.run_expiry_sweep(now_secs + 8 * 86_400).unwrap();

    bob.sync_once().await.unwrap();
    let bob_msgs = bob.store().get_messages(dm_id, None, 20).unwrap();
    assert_eq!(bob_msgs.len(), 2);
    assert!(bob_msgs[0].body.contains("[Photo: sunset_original.jpg"));
    assert!(bob_msgs[0].body.contains("Full quality!"));
    assert!(bob_msgs[1].body.contains("[Voice: note.ogg"));

    // 4. Even if another expiry sweep runs >7 days after Bob synced, Bob can still `/save`
    //    within the 30-day blob TTL -> exact bit-for-bit match & strict 0600 non-executable mode!
    let _ = srv.store.run_expiry_sweep(now_secs + 10 * 86_400).unwrap();

    let (saved_photo, photo_meta) = bob.download_media(photo_mid, None).await.unwrap();
    assert_eq!(photo_meta.mime_type, "image/jpeg");
    assert_eq!(std::fs::read(&saved_photo).unwrap(), photo_bytes);
    let mode = std::fs::metadata(&saved_photo).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "downloaded attachment MUST be 0600 non-executable");

    let (saved_voice, voice_meta) = bob.download_media(voice_mid, None).await.unwrap();
    assert_eq!(voice_meta.mime_type, "audio/ogg");
    assert_eq!(voice_meta.duration_ms, Some(4200));
    assert_eq!(std::fs::read(&saved_voice).unwrap(), voice_bytes);

    // Unauthorized 3rd party (Charlie) cannot download Bob's blob from oc-server!
    assert!(charlie.download_media(photo_mid, None).await.is_err());

    // 5. Permit revoke cancels undelivered media & purges blobs; re-grant issues a fresh PermitId!
    let cancelled_mid = alice
        .send_media(dm_id, MessageKind::File, &photo_path, None, None, None)
        .await
        .unwrap();
    // Bob revokes BEFORE syncing!
    bob.revoke_media_permit(&p_alice).await.unwrap();
    bob.sync_once().await.unwrap();
    assert!(
        !bob.store()
            .get_messages(dm_id, None, 20)
            .unwrap()
            .iter()
            .any(|m| m.id == cancelled_mid),
        "revoked-permit media must not be delivered"
    );
    alice.sync_once().await.unwrap();
    let alice_row = alice
        .store()
        .get_messages(dm_id, None, 20)
        .unwrap()
        .into_iter()
        .find(|m| m.id == cancelled_mid)
        .unwrap();
    assert_eq!(alice_row.status, DeliveryStatus::Cancelled);

    // 6. Online-only permit: fails while Bob is offline, succeeds as soon as Bob connects WebSocket!
    let permit2 = bob
        .grant_media_permit(&p_alice, true, false, true, None)
        .await
        .unwrap();
    assert_ne!(permit2.permit_id, permit1.permit_id);
    assert!(permit2.online_only);

    // Bob is offline (no WS loop running) -> Alice's online-only send must fail with recipient_offline
    // AND leave ZERO orphan blobs on the mailbox server (P1 #4)!
    let blobs_before = srv.store.pending_media_blob_count().unwrap();
    let offline_err = alice
        .send_media(dm_id, MessageKind::File, &photo_path, None, None, None)
        .await
        .unwrap_err();
    assert!(
        offline_err.to_string().contains("recipient_offline"),
        "expected recipient_offline error, got: {offline_err}"
    );
    assert_eq!(
        srv.store.pending_media_blob_count().unwrap(),
        blobs_before,
        "failed online-only send must leave ZERO orphan blobs on disk"
    );

    // Start Bob's live WebSocket loop -> now online-only transfer succeeds immediately!
    let (bob_stop_tx, bob_stop_rx) = oneshot::channel();
    let bob_ws = tokio::spawn(Arc::clone(&bob).run_sync_loop(bob_stop_rx));
    tokio::time::sleep(Duration::from_millis(150)).await;

    let live_mid = alice
        .send_media(dm_id, MessageKind::File, &photo_path, None, Some("Live!".into()), None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (saved_live, _) = bob.download_media(live_mid, None).await.unwrap();
    assert_eq!(std::fs::read(&saved_live).unwrap(), photo_bytes);

    let _ = bob_stop_tx.send(());
    let _ = bob_ws.await;
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn phase_2d_zero_downtime_cert_and_spk_rotation_and_expiry_reporting() {
    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-2d-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob = enroll_daemon(&srv, &work_dir, "bob", "bob").await;
    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();

    alice.approve_contact(&p_bob).await.unwrap();
    bob.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob.sync_once().await.unwrap();
    alice
        .pin_trusted_device_sync(&p_bob, bob.own_roster_entry().await)
        .unwrap();
    bob.pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await)
        .unwrap();

    // 1. Fresh 365-day cert reports ~364-365 days remaining and no warning.
    let status_before = alice.status_snapshot().await.unwrap();
    let days = status_before.cert_days_remaining.expect("cert days parsed");
    assert!((363..=366).contains(&days), "unexpected cert days: {days}");
    assert!(status_before.cert_warning.is_none());

    // 2. Zero-downtime rotation: rotates client mTLS cert + SPK (spk_id 1 -> 2) in-place!
    let (new_fp, new_spk_id, rot_days) = alice.rotate_device_credentials().await.unwrap();
    assert_eq!(new_spk_id, 2);
    assert_eq!(new_fp.as_str().len(), 64);
    assert!(rot_days.unwrap() >= 363);

    // 3. Alice immediately sends & receives over the NEW mTLS cert without restarting!
    let dm = alice
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.title == "bob" && c.active)
        .unwrap()
        .conversation_id;
    alice
        .send_text(dm, "Sent right after zero-downtime cert rotation!".into(), None)
        .await
        .unwrap();
    bob.sync_once().await.unwrap();
    let bob_msgs = bob.store().get_messages(dm, None, 10).unwrap();
    assert_eq!(
        bob_msgs.last().unwrap().body,
        "Sent right after zero-downtime cert rotation!"
    );

    // 4. Reopening Alice's daemon from persisted KeyStore continues seamlessly on the rotated cert!
    drop(alice);
    let alice_reopened = DaemonEngine::open(daemon_cfg(&work_dir.join("alice")))
        .await
        .unwrap();
    bob.send_text(dm, "Reply after Alice reopened on rotated cert!".into(), None)
        .await
        .unwrap();
    alice_reopened.sync_once().await.unwrap();
    let alice_msgs = alice_reopened.store().get_messages(dm, None, 10).unwrap();
    assert_eq!(
        alice_msgs.last().unwrap().body,
        "Reply after Alice reopened on rotated cert!"
    );

    let _ = std::fs::remove_dir_all(&work_dir);
}

fn build_test_ogg_page(flags: u8, granule: u64, serial: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut page = Vec::with_capacity(28 + payload.len());
    page.extend_from_slice(b"OggS");
    page.push(0);
    page.push(flags);
    page.extend_from_slice(&granule.to_le_bytes());
    page.extend_from_slice(&serial.to_le_bytes());
    page.extend_from_slice(&seq.to_le_bytes());
    page.extend_from_slice(&0u32.to_le_bytes());
    page.push(1);
    page.push(payload.len() as u8);
    page.extend_from_slice(payload);
    let crc = oc_proto::ogg_page_crc32(&page);
    page[22..26].copy_from_slice(&crc.to_le_bytes());
    page
}

fn valid_ogg_opus_sample() -> Vec<u8> {
    let mut head = Vec::new();
    head.extend_from_slice(b"OpusHead");
    head.push(1); // version = 1
    head.push(1); // channels = 1
    head.extend_from_slice(&312u16.to_le_bytes());
    head.extend_from_slice(&48_000u32.to_le_bytes());
    head.extend_from_slice(&0u16.to_le_bytes());
    head.push(0);

    let tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00";
    // Real RFC 6716 20ms mono CELT Opus silence frame (decodes cleanly with libopus).
    let audio = b"\xf8\xff\xfe";

    let mut out = Vec::new();
    out.extend_from_slice(&build_test_ogg_page(0x02, 0, 7, 0, &head));
    out.extend_from_slice(&build_test_ogg_page(0x00, 0, 7, 1, tags));
    out.extend_from_slice(&build_test_ogg_page(0x04, 1272, 7, 2, audio));
    out
}

#[tokio::test]
async fn phase_2_review_regressions_local_consent_opus_collision_and_crash_safe_rotation() {
    use oc_crypto::{WrapContext, encrypt_shared_body, initiate_session, wrap_content_key};
    use ocd::{KeyStore, PendingCertRotation};

    // =========================================================================
    // PART A (P1 #3): Recipient device locally enforces granted media permits
    // AND validates RFC 7845 Ogg Opus bytes on both send and download!
    // =========================================================================
    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-rev-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob = enroll_daemon(&srv, &work_dir, "bob", "bob").await;
    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();

    alice.approve_contact(&p_bob).await.unwrap();
    bob.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob.sync_once().await.unwrap();
    alice
        .pin_trusted_device_sync(&p_bob, bob.own_roster_entry().await)
        .unwrap();
    bob.pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await)
        .unwrap();

    let dm_id = alice
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.title == "bob" && c.active)
        .unwrap()
        .conversation_id;

    // Bob grants Alice a VOICE-ONLY permit (allow_file = false, allow_voice = true).
    let voice_permit = bob
        .grant_media_permit(&p_alice, false, true, false, None)
        .await
        .unwrap();
    assert!(!voice_permit.allow_file && voice_permit.allow_voice);

    // (a) Honest client send check rejects disguised shell script sent as Voice!
    let evil_script = b"#!/bin/sh\necho disguised-payload\n";
    let evil_path = work_dir.join("evil.ogg");
    std::fs::write(&evil_path, evil_script).unwrap();
    assert!(
        alice
            .send_media(dm_id, MessageKind::Voice, &evil_path, Some(1000), None, None)
            .await
            .is_err(),
        "send_media must reject non-Opus bytes for Voice"
    );

    // (b) Lying sender bypasses client send validation and uploads non-Opus bytes under Bob's
    //     valid voice-only permit -> Bob's download_media MUST refuse to save non-Opus bytes!
    let alice_secrets = KeyStore::new(work_dir.join("alice"), KeyStoreMode::FileOnly)
        .load(&MailboxId::primary())
        .await
        .unwrap()
        .unwrap();
    let bob_secrets = KeyStore::new(work_dir.join("bob"), KeyStoreMode::FileOnly)
        .load(&MailboxId::primary())
        .await
        .unwrap()
        .unwrap();
    let dm_row = alice.store().get_conversation(dm_id).unwrap().unwrap();
    let blob_id = BlobId::new_v4();
    let enc_blob =
        oc_crypto::encrypt_media_blob(blob_id, voice_permit.permit_id, evil_script).unwrap();
    srv.store
        .put_media_blob_with_presence(
            &oc_server::AuthenticatedDevice {
                device_id: alice_secrets.device_secrets.device_id,
                profile: p_alice.clone(),
            },
            blob_id,
            voice_permit.permit_id,
            &enc_blob.ciphertext,
            |_| true,
        )
        .unwrap();
    let evil_meta = MediaAttachmentMeta {
        blob_id,
        blob_key: enc_blob.blob_key_b64,
        blob_sha256: enc_blob.sha256,
        filename: "spoofed.ogg".into(),
        mime_type: "audio/ogg".into(),
        size_bytes: evil_script.len() as u64,
        duration_ms: Some(1500),
        caption: None,
    };
    let evil_frame =
        PlaintextFrame::media(MessageKind::Voice, 1_800_000_001_000, &evil_meta, None).unwrap();
    let mut bob_bundle = bob_secrets.device_secrets.prekey_bundle(None);
    bob_bundle.one_time_prekeys.clear(); // don't silently burn an OPK without server popping it
    let bob_entry = bob.own_roster_entry().await;
    let sender_addr = Address::local(p_alice.clone());
    let forged_msg_id = MessageId::new_v4();

    let voice_aad = BodyAadContext::new(
        SuiteId::HybridPqxdhDoubleRatchetV1,
        dm_id,
        &sender_addr,
        alice_secrets.device_secrets.device_id,
        forged_msg_id,
        dm_row.epoch,
        MessageKind::Voice,
        Some(voice_permit.permit_id),
    );
    let voice_body = encrypt_shared_body(&evil_frame, &voice_aad).unwrap();
    let (mut rogue_sess, pq_init) = initiate_session(
        &alice_secrets.device_secrets,
        &bob_bundle,
        &bob_entry.ik_sign_pub,
        dm_id,
        dm_row.epoch,
    )
    .unwrap();
    let voice_wrapped = wrap_content_key(
        &mut rogue_sess,
        &voice_body,
        &WrapContext {
            suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
            conversation_id: dm_id,
            sender_address: &sender_addr,
            sender_device: alice_secrets.device_secrets.device_id,
            target_device: bob_entry.device_id,
            self_sync: false,
            message_id: forged_msg_id,
            epoch: dm_row.epoch,
            kind: MessageKind::Voice,
            permit: Some(voice_permit.permit_id),
        },
        Some(pq_init),
    )
    .unwrap();

    srv.store
        .accept_message_with_presence(
            &oc_server::AuthenticatedDevice {
                device_id: alice_secrets.device_secrets.device_id,
                profile: p_alice.clone(),
            },
            &SendMessageRequest {
                id: forged_msg_id,
                suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
                conversation_id: dm_id,
                epoch: dm_row.epoch,
                kind: MessageKind::Voice,
                permit: Some(voice_permit.permit_id),
                blob_id: Some(blob_id),
                encrypted_body: voice_body.encrypted_body_b64.clone(),
                body_hash: voice_body.body_hash.clone(),
                wrapped_keys: vec![voice_wrapped],
            },
            |_| true,
        )
        .unwrap();
    bob.sync_once().await.unwrap();
    let out_dir = work_dir.join("bob_downloads");
    let dl_err = bob
        .download_media(forged_msg_id, Some(&out_dir))
        .await
        .unwrap_err();
    assert!(
        dl_err.to_string().contains("Ogg") || dl_err.to_string().contains("Opus"),
        "expected Ogg Opus rejection on download, got: {dl_err}"
    );
    assert!(
        !out_dir.join("spoofed.ogg").exists(),
        "rejected non-Opus payload must NEVER be written to disk"
    );

    // (c) Rogue server/sender injects a `File` envelope (attaching Bob's voice-only permit) ->
    //     Bob's ocd MUST reject it locally on receive against `local_granted_permits`!
    let rogue_file_id = MessageId::new_v4();
    let rogue_file_meta = MediaAttachmentMeta {
        blob_id: BlobId::new_v4(),
        blob_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        blob_sha256: Sha256Hex::from_bytes(&[0x44u8; 32]),
        filename: "malware.bin".into(),
        mime_type: "application/octet-stream".into(),
        size_bytes: 128,
        duration_ms: None,
        caption: None,
    };
    let rogue_file_frame =
        PlaintextFrame::media(MessageKind::File, 1_800_000_002_000, &rogue_file_meta, None)
            .unwrap();
    let file_aad = BodyAadContext::new(
        SuiteId::HybridPqxdhDoubleRatchetV1,
        dm_id,
        &sender_addr,
        alice_secrets.device_secrets.device_id,
        rogue_file_id,
        dm_row.epoch,
        MessageKind::File,
        Some(voice_permit.permit_id),
    );
    let file_body = encrypt_shared_body(&rogue_file_frame, &file_aad).unwrap();
    let file_wrapped = wrap_content_key(
        &mut rogue_sess,
        &file_body,
        &WrapContext {
            suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
            conversation_id: dm_id,
            sender_address: &sender_addr,
            sender_device: alice_secrets.device_secrets.device_id,
            target_device: bob_entry.device_id,
            self_sync: false,
            message_id: rogue_file_id,
            epoch: dm_row.epoch,
            kind: MessageKind::File,
            permit: Some(voice_permit.permit_id),
        },
        None,
    )
    .unwrap();
    let fake_env = InboxEnvelope {
        seq: 0,
        sender_device: alice_secrets.device_secrets.device_id,
        sender_address: sender_addr,
        message_id: rogue_file_id,
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: dm_id,
        epoch: dm_row.epoch,
        kind: MessageKind::File,
        permit: Some(voice_permit.permit_id), // Server lies and attaches voice-only permit to a File!
        encrypted_body: file_body.encrypted_body_b64.clone(),
        body_hash: file_body.body_hash.clone(),
        wrapped_key: file_wrapped,
    };
    bob.process_incoming_envelope(fake_env).await.unwrap();
    assert!(
        !bob.store()
            .has_message(bob.mailbox_id(), dm_id, rogue_file_id)
            .unwrap(),
        "recipient daemon MUST locally reject File when only voice-only permit was granted"
    );

    // =========================================================================
    // PART B (P1 #6): Crash right after server commits cert rotation + >10 min
    // grace expiry -> DaemonEngine::open recovers from PendingCertRotation!
    // =========================================================================
    let carol_rot = enroll_daemon(&srv, &work_dir, "carol_rot", "carol_rot").await;
    let p_carol_rot = ProfileName::parse("carol_rot").unwrap();
    carol_rot.approve_contact(&p_bob).await.unwrap();
    bob.approve_contact(&p_carol_rot).await.unwrap();
    carol_rot.sync_once().await.unwrap();
    bob.sync_once().await.unwrap();
    carol_rot
        .pin_trusted_device_sync(&p_bob, bob.own_roster_entry().await)
        .unwrap();
    bob.pin_trusted_device_sync(&p_carol_rot, carol_rot.own_roster_entry().await)
        .unwrap();
    let rot_dm_id = carol_rot
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.title == "bob" && c.active)
        .unwrap()
        .conversation_id;

    let carol_ks = KeyStore::new(work_dir.join("carol_rot"), KeyStoreMode::FileOnly);
    let old_bundle = carol_ks.load(&MailboxId::primary()).await.unwrap().unwrap();
    let new_cert = oc_server::generate_client_cert(old_bundle.device_secrets.device_id).unwrap();
    // 1. Write-ahead pending rotation saved BEFORE network call (exact crash window).
    carol_ks
        .save_pending_cert_rotation(&PendingCertRotation {
            mailbox_id: MailboxId::primary(),
            device_id: old_bundle.device_secrets.device_id,
            new_tls_cert_pem: new_cert.cert_pem.clone(),
            new_tls_key_pem: new_cert.key_pem.clone(),
            new_tls_cert_fp: new_cert.fingerprint.clone(),
        })
        .unwrap();
    // 2. Server commits the rotation!
    let rot_sig = old_bundle.device_secrets.sign(
        &canonical_rotate_cert_bytes(old_bundle.device_secrets.device_id, &new_cert.fingerprint),
    );
    srv.store
        .rotate_device_cert(
            &oc_server::AuthenticatedDevice {
                device_id: old_bundle.device_secrets.device_id,
                profile: p_carol_rot.clone(),
            },
            &RotateCertRequest {
                new_tls_cert_pem: new_cert.cert_pem.clone(),
                signature: rot_sig,
            },
        )
        .unwrap();
    // 3. Simulate client crashing BEFORE saving to KeyStore AND staying offline >10 minutes
    //    so the old cert's grace period has completely expired on the server!
    drop(carol_rot);
    {
        let conn = rusqlite::Connection::open(&srv.db_path).unwrap();
        conn.execute(
            "UPDATE device_cert_grace SET grace_until = 1 WHERE device_id = ?1",
            rusqlite::params![old_bundle.device_secrets.device_id.to_string()],
        )
        .unwrap();
    }
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let _ = srv.store.run_expiry_sweep(now_secs).unwrap();

    // 4. Reopen daemon -> MUST automatically recover from PendingCertRotation with ZERO lockout!
    let carol_recovered = DaemonEngine::open(daemon_cfg(&work_dir.join("carol_rot")))
        .await
        .unwrap();
    assert!(
        carol_ks
            .load_pending_cert_rotation(&MailboxId::primary())
            .unwrap()
            .is_none(),
        "pending cert rotation marker must be cleared after recovery"
    );
    let recovered_bundle = carol_ks.load(&MailboxId::primary()).await.unwrap().unwrap();
    assert_eq!(
        oc_server::cert_pem_fingerprint(&recovered_bundle.client_tls_cert_pem).unwrap(),
        new_cert.fingerprint
    );
    carol_recovered
        .send_text(
            rot_dm_id,
            "Recovered seamlessly after crash + expired grace!".into(),
            None,
        )
        .await
        .unwrap();
    bob.sync_once().await.unwrap();
    let bob_after = bob.store().get_messages(rot_dm_id, None, 20).unwrap();
    assert_eq!(
        bob_after.last().unwrap().body,
        "Recovered seamlessly after crash + expired grace!"
    );

    // =========================================================================
    // PART C (P1 #5): Shared conversation_id across two mailboxes (`primary` &
    // `work`) in ONE DaemonHub must NOT overwrite each other and must reject
    // ambiguous IPC unless `mailbox_id` is supplied!
    // =========================================================================
    let srv_b = HarnessServer::start().await;
    let multi_state = work_dir.join("multi_collision");
    let primary_mb = MailboxId::primary();
    let work_mb = MailboxId::parse("work").unwrap();

    let mut cfg_p = daemon_cfg(&multi_state);
    cfg_p.mailbox_id = primary_mb.clone();
    let _eng_p = DaemonEngine::enroll_with_uri(
        cfg_p,
        ProfileName::parse("alice").unwrap(),
        &srv.enroll_uri("alice"),
    )
    .await
    .unwrap();
    let mut cfg_w = daemon_cfg(&multi_state);
    cfg_w.mailbox_id = work_mb.clone();
    let _eng_w = DaemonEngine::enroll_with_uri(
        cfg_w,
        ProfileName::parse("alice").unwrap(),
        &srv_b.enroll_uri("alice"),
    )
    .await
    .unwrap();

    let hub = DaemonHub::open_all(daemon_cfg(&multi_state)).await.unwrap();
    let shared_cid = ConversationId::new_v4();
    let p_carol = ProfileName::parse("carol").unwrap();
    hub.store()
        .sync_conversations(
            &primary_mb,
            &p_alice,
            &[ConversationSummaryWire {
                conversation_id: shared_cid,
                kind: ConversationKind::Dm,
                epoch: EpochId::new_v4(),
                peer: Some(p_bob.clone()),
                group_roster: None,
            }],
        )
        .unwrap();
    hub.store()
        .sync_conversations(
            &work_mb,
            &p_alice,
            &[ConversationSummaryWire {
                conversation_id: shared_cid,
                kind: ConversationKind::Dm,
                epoch: EpochId::new_v4(),
                peer: Some(p_carol.clone()),
                group_roster: None,
            }],
        )
        .unwrap();

    // Both rows must coexist intact in `conversations`!
    let views = hub.store().list_conversation_views().unwrap();
    assert!(views.iter().any(|v| {
        v.mailbox_id == primary_mb && v.conversation_id == shared_cid && v.title == "bob"
    }));
    assert!(views.iter().any(|v| {
        v.mailbox_id == work_mb && v.conversation_id == shared_cid && v.title == "carol"
    }));

    // Unqualified IPC GetMessages for shared_cid MUST return an explicit ambiguity error!
    let sock = work_dir.join("multi_collision.sock");
    let (stop_tx, stop_rx) = oneshot::channel();
    let hub_ipc = Arc::clone(&hub);
    let sock_srv = sock.clone();
    tokio::spawn(async move {
        let _ = serve_ipc_hub(&sock_srv, hub_ipc, stop_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let stream = UnixStream::connect(&sock).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);

    let ambig_req = serde_json::to_string(&IpcRequest::for_mailbox(
        1,
        None,
        IpcCommand::GetMessages {
            conversation_id: shared_cid,
            before_seq: None,
            limit: 10,
        },
    ))
    .unwrap();
    w.write_all(format!("{ambig_req}\n").as_bytes()).await.unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let ambig_resp: IpcResponse = serde_json::from_str(&line).unwrap();
    assert!(
        !ambig_resp.ok
            && ambig_resp
                .error
                .as_deref()
                .unwrap_or("")
                .contains("exists in multiple mailboxes"),
        "expected ambiguity error for shared conversation_id, got: {ambig_resp:?}"
    );

    // Qualified IPC GetMessages with explicit `mailbox_id` succeeds cleanly!
    let qual_req = serde_json::to_string(&IpcRequest::for_mailbox(
        2,
        Some(work_mb.clone()),
        IpcCommand::GetMessages {
            conversation_id: shared_cid,
            before_seq: None,
            limit: 10,
        },
    ))
    .unwrap();
    w.write_all(format!("{qual_req}\n").as_bytes()).await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let qual_resp: IpcResponse = serde_json::from_str(&line).unwrap();
    assert!(qual_resp.ok, "qualified IPC failed: {:?}", qual_resp.error);

    let _ = stop_tx.send(());
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn encrypted_backup_restore_idempotency_and_secure_erase_and_panic_wipe() {
    use std::os::unix::fs::PermissionsExt;

    use ocd::{
        export_encrypted_backup_with_iterations, import_encrypted_backup, inspect_encrypted_backup,
        nuke_local_state,
    };

    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-backup-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob = enroll_daemon(&srv, &work_dir, "bob", "bob").await;
    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();

    alice.approve_contact(&p_bob).await.unwrap();
    bob.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob.sync_once().await.unwrap();
    alice
        .pin_trusted_device_sync(&p_bob, bob.own_roster_entry().await)
        .unwrap();
    bob.pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await)
        .unwrap();

    let dm_id = alice
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.title == "bob" && c.active)
        .unwrap()
        .conversation_id;

    // Save contact email + exchange text + downloaded photo on Bob's side!
    bob.store()
        .set_contact_email(
            bob.mailbox_id(),
            &p_alice,
            &EmailAddress::parse("alice@example.com").unwrap(),
        )
        .unwrap();
    bob.grant_media_permit(&p_alice, true, true, false, None)
        .await
        .unwrap();

    alice
        .send_text(dm_id, "Important family memory #1".into(), None)
        .await
        .unwrap();
    let photo_bytes = b"\x89PNG\r\n\x1a\noriginal-photo-bytes-1234567890".to_vec();
    let photo_src = work_dir.join("family_trip.png");
    std::fs::write(&photo_src, &photo_bytes).unwrap();
    let photo_mid = alice
        .send_media(dm_id, MessageKind::File, &photo_src, None, Some("Trip!".into()), None)
        .await
        .unwrap();

    bob.sync_once().await.unwrap();
    let (saved_photo, _) = bob.download_media(photo_mid, None).await.unwrap();
    assert!(saved_photo.is_file());

    // 1. Export encrypted backup on Bob's machine (with downloads included).
    let bob_state = work_dir.join("bob");
    let backup_file = work_dir.join("bob-chats.ocbackup");
    let pass = "my-strong-backup-passphrase";
    let summary = export_encrypted_backup_with_iterations(
        &bob_state,
        &backup_file,
        pass,
        true,
        10_000,
    )
    .unwrap();
    assert_eq!(summary.contact_count, 1);
    assert_eq!(summary.conversation_count, 1);
    assert_eq!(summary.message_count, 2);
    assert_eq!(summary.download_count, 1);
    let archive_mode = std::fs::metadata(&backup_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(archive_mode, 0o600, "backup archive must be 0600");

    // Wrong passphrase is rejected; right passphrase decrypts and contains NO private keys!
    assert!(inspect_encrypted_backup(&backup_file, "wrong-passphrase").is_err());
    let inspected = inspect_encrypted_backup(&backup_file, pass).unwrap();
    assert_eq!(inspected.message_count, 2);
    let raw_decrypted =
        oc_crypto::open_backup_blob(&std::fs::read(&backup_file).unwrap(), pass).unwrap();
    let raw_str = String::from_utf8(raw_decrypted).unwrap();
    assert!(
        !raw_str.contains("ik_sign_seed") && !raw_str.contains("bearer_token"),
        "backup must NEVER contain private keys or bearer tokens"
    );

    // 2. Live IPC EraseConversation wipes Bob's local chat + shreds downloaded photo, emits event,
    //    AND leaves the encrypted session intact for future messages!
    let bob_sock = work_dir.join("bob.sock");
    let (stop_tx, stop_rx) = oneshot::channel();
    let bob_hub = DaemonHub::from_single(Arc::clone(&bob));
    let bob_hub_ipc = Arc::clone(&bob_hub);
    let sock_srv = bob_sock.clone();
    tokio::spawn(async move {
        let _ = serve_ipc_hub(&sock_srv, bob_hub_ipc, stop_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut ev_rx = bob_hub.subscribe_events();
    let stream = UnixStream::connect(&bob_sock).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let erase_req = serde_json::to_string(&IpcRequest::for_mailbox(
        1,
        Some(MailboxId::primary()),
        IpcCommand::EraseConversation {
            conversation_id: dm_id,
        },
    ))
    .unwrap();
    w.write_all(format!("{erase_req}\n").as_bytes()).await.unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let erase_resp: IpcResponse = serde_json::from_str(&line).unwrap();
    assert!(erase_resp.ok, "EraseConversation failed: {:?}", erase_resp.error);
    assert_eq!(
        erase_resp.data,
        Some(IpcResponseData::Erased {
            messages_deleted: 2,
            files_shredded: 1,
        })
    );
    assert!(!saved_photo.exists(), "downloaded file must be shredded on erase");
    assert!(bob.store().get_messages(dm_id, None, 20).unwrap().is_empty());
    let ev = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        IpcEvent::ConversationErased { conversation_id, .. } if conversation_id == dm_id
    ));

    // Active encrypted session still works immediately after per-chat erase!
    alice
        .send_text(dm_id, "Fresh message after clean slate!".into(), None)
        .await
        .unwrap();
    bob.sync_once().await.unwrap();
    let after_erase = bob.store().get_messages(dm_id, None, 20).unwrap();
    assert_eq!(after_erase.len(), 1);
    assert_eq!(after_erase[0].body, "Fresh message after clean slate!");

    // 3. Live IPC EraseAll wipes ALL remaining local messages!
    let erase_all_req = serde_json::to_string(&IpcRequest::new(2, IpcCommand::EraseAll)).unwrap();
    w.write_all(format!("{erase_all_req}\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let all_resp: IpcResponse = serde_json::from_str(&line).unwrap();
    assert_eq!(
        all_resp.data,
        Some(IpcResponseData::Erased {
            messages_deleted: 1,
            files_shredded: 0,
        })
    );
    assert!(bob.store().get_messages(dm_id, None, 20).unwrap().is_empty());

    let _ = stop_tx.send(());

    // 4. Simulate full OS reinstall into a brand-new state dir -> import backup idempotently!
    let fresh_os_state = work_dir.join("bob_fresh_os");
    let imp1 = import_encrypted_backup(&fresh_os_state, &backup_file, pass).unwrap();
    assert_eq!(imp1.contacts_imported, 1);
    assert_eq!(imp1.conversations_imported, 1);
    assert_eq!(imp1.messages_imported, 2);
    assert_eq!(imp1.downloads_restored, 1);

    let restored_store = ocd::LocalStore::open(fresh_os_state.join("client.db")).unwrap();
    let restored_msgs = restored_store.get_messages(dm_id, None, 20).unwrap();
    assert_eq!(restored_msgs.len(), 2);
    assert_eq!(restored_msgs[0].body, "Important family memory #1");
    let restored_dl = fresh_os_state.join("downloads").join("family_trip.png");
    assert_eq!(std::fs::read(&restored_dl).unwrap(), photo_bytes);
    assert_eq!(
        std::fs::metadata(&restored_dl).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Re-importing the same backup is idempotent (0 duplicate messages/contacts/conversations/downloads)!
    let imp2 = import_encrypted_backup(&fresh_os_state, &backup_file, pass).unwrap();
    assert_eq!(imp2.contacts_imported, 0);
    assert_eq!(imp2.conversations_imported, 0);
    assert_eq!(imp2.messages_imported, 0);
    assert_eq!(
        imp2.downloads_restored, 0,
        "re-importing the same backup must NOT duplicate attachments (no family_trip_2.png!)"
    );
    assert_eq!(restored_store.get_messages(dm_id, None, 20).unwrap().len(), 2);
    let dl_entries: Vec<_> = std::fs::read_dir(fresh_os_state.join("downloads"))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(
        dl_entries.len(),
        1,
        "downloads dir must still have exactly 1 file after repeated import"
    );

    // 5. Panic wipe (`nuke_local_state`) shreds DB, secrets, and downloads completely!
    drop(bob);
    let nuke = nuke_local_state(&bob_state, KeyStoreMode::FileOnly)
        .await
        .unwrap();
    assert!(nuke.files_shredded >= 2);
    assert!(!bob_state.join("client.db").exists());
    assert!(!bob_state.join("secrets.primary.json").exists());

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn third_eye_regressions_sender_photo_preserved_on_erase_polyglot_opus_rejected_and_multidevice_permit() {
    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-third-eye-{}", uuid::Uuid::new_v4()));
    let pictures_dir = work_dir.join("Pictures");
    std::fs::create_dir_all(&pictures_dir).unwrap();

    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob1 = enroll_daemon(&srv, &work_dir, "bob1", "bob").await;
    let bob2 = enroll_daemon(&srv, &work_dir, "bob2", "bob").await;

    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();

    // Link bob1 and bob2 into Bob's signed DeviceRoster (multi-device receiving profile!).
    bob1.pin_trusted_device_sync(&p_bob, bob2.own_roster_entry().await)
        .unwrap();
    bob2.pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();
    bob1.publish_own_device_roster(vec![bob2.own_roster_entry().await], vec![])
        .await
        .unwrap();

    alice.approve_contact(&p_bob).await.unwrap();
    bob1.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob1.sync_once().await.unwrap();
    bob2.sync_once().await.unwrap();

    alice
        .pin_trusted_device_sync(&p_bob, bob1.own_roster_entry().await)
        .unwrap();
    alice
        .pin_trusted_device_sync(&p_bob, bob2.own_roster_entry().await)
        .unwrap();
    bob1.pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await)
        .unwrap();
    bob2.pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await)
        .unwrap();

    let dm_id = alice
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.title == "bob" && c.active)
        .unwrap()
        .conversation_id;

    // -------------------------------------------------------------------------
    // 1. Multi-device signed media permit: bob1 grants Alice permission ->
    //    Alice sends original photo from ~/Pictures -> bob2 (which NEVER ran
    //    grant_media_permit locally!) verifies bob1's Ed25519 signature and accepts it!
    // -------------------------------------------------------------------------
    let permit = bob1
        .grant_media_permit(&p_alice, true, true, false, None)
        .await
        .unwrap();
    assert!(permit.grantor_device == Some(bob1.own_device_id().await));
    assert!(permit.signature.is_some());

    let orig_photo = pictures_dir.join("family_vacation.png");
    let photo_bytes = b"\x89PNG\r\n\x1a\ncherished-family-photo-original-bytes".to_vec();
    std::fs::write(&orig_photo, &photo_bytes).unwrap();

    let photo_mid = alice
        .send_media(dm_id, MessageKind::File, &orig_photo, None, None, None)
        .await
        .unwrap();

    // bob2 syncs and downloads the photo cleanly despite the grant happening on bob1!
    bob2.sync_once().await.unwrap();
    let (bob2_saved, _) = bob2.download_media(photo_mid, None).await.unwrap();
    assert_eq!(std::fs::read(&bob2_saved).unwrap(), photo_bytes);

    // -------------------------------------------------------------------------
    // 2. P1 #1 Release Gate: Alice erases her chat -> her original file in
    //    ~/Pictures/family_vacation.png MUST STILL EXIST with identical bytes!
    //    Even if a legacy DB row manually points local_path at an external file,
    //    erase MUST refuse to touch anything outside `<state>/downloads/`.
    // -------------------------------------------------------------------------
    let legacy_external = pictures_dir.join("legacy_external.jpg");
    std::fs::write(&legacy_external, b"do-not-delete-me").unwrap();
    alice
        .store()
        .set_media_local_path(
            alice.mailbox_id(),
            photo_mid,
            legacy_external.to_str().unwrap(),
        )
        .unwrap();

    let (msgs_del, files_shred) = alice
        .store()
        .erase_conversation(alice.mailbox_id(), dm_id)
        .unwrap();
    assert_eq!(msgs_del, 1);
    assert_eq!(
        files_shred, 0,
        "external paths outside <state>/downloads/ must NEVER be shredded"
    );
    assert_eq!(
        std::fs::read(&orig_photo).unwrap(),
        photo_bytes,
        "sender's original photo MUST survive erasing the chat"
    );
    assert_eq!(
        std::fs::read(&legacy_external).unwrap(),
        b"do-not-delete-me",
        "even a legacy DB local_path pointing outside downloads/ MUST survive erase"
    );

    // -------------------------------------------------------------------------
    // 3. P1 #4: Polyglot Ogg Opus + trailing shell script is rejected!
    // -------------------------------------------------------------------------
    let mut polyglot = valid_ogg_opus_sample();
    polyglot.extend_from_slice(b"#!/bin/sh\necho smuggled-after-eos\n");
    let poly_path = work_dir.join("polyglot.ogg");
    std::fs::write(&poly_path, &polyglot).unwrap();
    assert!(
        alice
            .send_media(dm_id, MessageKind::Voice, &poly_path, Some(1000), None, None)
            .await
            .is_err(),
        "polyglot Ogg Opus with trailing payload must be rejected"
    );

    // -------------------------------------------------------------------------
    // 4. Phase 3 Third-Eye Regression: Real Opus packet decode enforcement!
    //    Valid OggS + CRC-32 + OpusHead + OpusTags carrying non-Opus garbage
    //    bytes (`#!/bin/sh\necho fake`) as packet 2 MUST be rejected!
    // -------------------------------------------------------------------------
    let mut head = Vec::new();
    head.extend_from_slice(b"OpusHead");
    head.extend_from_slice(&[1, 1]);
    head.extend_from_slice(&312u16.to_le_bytes());
    head.extend_from_slice(&48_000u32.to_le_bytes());
    head.extend_from_slice(&0u16.to_le_bytes());
    head.push(0);
    let tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00";
    let fake_ogg = [
        build_test_ogg_page(0x02, 0, 77, 0, &head),
        build_test_ogg_page(0x00, 0, 77, 1, tags),
        build_test_ogg_page(0x04, 1272, 77, 2, b"#!/bin/sh\necho not-opus\n"),
    ]
    .concat();
    let fake_voice_path = work_dir.join("fake_voice.ogg");
    std::fs::write(&fake_voice_path, &fake_ogg).unwrap();
    assert!(
        alice
            .send_media(dm_id, MessageKind::Voice, &fake_voice_path, Some(500), None, None)
            .await
            .is_err(),
        "fake non-Opus payload wrapped in a valid Ogg container must fail Opus decode verification"
    );

    // -------------------------------------------------------------------------
    // 5. Phase 3 Third-Eye Regression (P1 #4): `queue_text_and_notify` MUST
    //    immediately emit `IpcEvent::MessageReceived` (outgoing, Queued) so
    //    connected GUIs show the outgoing bubble immediately without reopening!
    // -------------------------------------------------------------------------
    let mut ev_rx = alice.subscribe_events();
    let out_id = alice
        .queue_text_and_notify(dm_id, "Immediate outgoing bubble test".into(), None)
        .await
        .unwrap();
    let first_ev = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv())
        .await
        .expect("expected immediate IPC event on queued send")
        .unwrap();
    match first_ev {
        IpcEvent::MessageReceived {
            conversation_id,
            message,
            ..
        } => {
            assert_eq!(conversation_id, dm_id);
            assert_eq!(message.id, out_id);
            assert!(message.outgoing);
            assert_eq!(message.body, "Immediate outgoing bubble test");
            assert_eq!(message.status, DeliveryStatus::Queued);
        }
        other => panic!("expected IpcEvent::MessageReceived on queued send, got: {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn phase_3c_low_power_mobile_sleep_wakeup_delivers_offline_message() {
    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-e2e-3c-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob_initial = enroll_daemon(&srv, &work_dir, "bob", "bob").await;
    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();

    alice.approve_contact(&p_bob).await.unwrap();
    bob_initial.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob_initial.sync_once().await.unwrap();
    alice
        .pin_trusted_device_sync(&p_bob, bob_initial.own_roster_entry().await)
        .unwrap();
    bob_initial
        .pin_trusted_device_sync(&p_alice, alice.own_roster_entry().await)
        .unwrap();
    drop(bob_initial);

    // Reopen Bob's daemon in mobile `low_power = true` mode (Omarchy Phone profile).
    let mut bob_cfg = daemon_cfg(&work_dir.join("bob"));
    bob_cfg.low_power = true;
    let bob = DaemonEngine::open(bob_cfg).await.unwrap();

    // Alice sends a message while Bob's phone is asleep (sync loop not yet active).
    let dm = alice
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.title == "bob" && c.active)
        .unwrap()
        .conversation_id;
    alice
        .send_text(dm, "Wake up on ARM64 phone!".into(), None)
        .await
        .unwrap();

    // Start Bob's low-power sync loop and trigger immediate wakeup (same path as SIGUSR1 / UnifiedPush).
    let (stop_tx, stop_rx) = oneshot::channel();
    let bob_loop = tokio::spawn(Arc::clone(&bob).run_sync_loop(stop_rx));
    bob.trigger_wakeup();

    let mut received = false;
    for _ in 0..40 {
        let msgs = bob.store().get_messages(dm, None, 10).unwrap();
        if msgs.iter().any(|m| m.body == "Wake up on ARM64 phone!") {
            received = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        received,
        "low-power daemon must deliver queued offline message promptly after wakeup"
    );

    let _ = stop_tx.send(());
    let _ = bob_loop.await;
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn maintainer_review_gates_identity_isolation_backup_ownership_revocation_and_download_dir() {
    use std::os::unix::fs::PermissionsExt;
    use ocd::{KeyStore, export_encrypted_backup_with_iterations, import_encrypted_backup};

    let srv = HarnessServer::start().await;
    let work_dir = std::env::temp_dir().join(format!("oc-maint-gates-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&work_dir).unwrap();

    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();

    // =========================================================================
    // Gate 1: Identity isolation across separate state dirs on one Linux login
    // =========================================================================
    let alice = enroll_daemon(&srv, &work_dir, "alice", "alice").await;
    let bob1 = enroll_daemon(&srv, &work_dir, "bob1", "bob").await;
    let carol = enroll_daemon(&srv, &work_dir, "carol", "carol").await;

    let ks_alice = KeyStore::new(work_dir.join("alice"), KeyStoreMode::AutoKeyring);
    let ks_bob = KeyStore::new(work_dir.join("bob1"), KeyStoreMode::AutoKeyring);
    assert_ne!(
        ks_alice.state_scope(),
        ks_bob.state_scope(),
        "separate OC state dirs MUST map to distinct OS keyring state_scope attributes"
    );
    assert_ne!(
        ks_alice.keyring_attrs(&MailboxId::primary()),
        ks_bob.keyring_attrs(&MailboxId::primary())
    );

    let alice_fp_before = alice.own_roster_entry().await.device_id;
    let bob_fp_before = bob1.own_roster_entry().await.device_id;
    drop(alice);
    drop(bob1);

    let alice = DaemonEngine::open(daemon_cfg(&work_dir.join("alice")))
        .await
        .unwrap();
    let bob1 = DaemonEngine::open(daemon_cfg(&work_dir.join("bob1")))
        .await
        .unwrap();
    assert_eq!(alice.own_roster_entry().await.device_id, alice_fp_before);
    assert_eq!(bob1.own_roster_entry().await.device_id, bob_fp_before);

    // Defense-in-depth: if a keystore ever returned the wrong profile/device for a state dir,
    // `DaemonEngine::open` refuses to start rather than silently signing as the wrong person!
    let wrong_secret_dir = work_dir.join("wrong_secret_probe");
    std::fs::create_dir_all(&wrong_secret_dir).unwrap();
    std::fs::copy(
        work_dir.join("alice").join("client.db"),
        wrong_secret_dir.join("client.db"),
    )
    .unwrap();
    std::fs::copy(
        work_dir.join("bob1").join("secrets.primary.json"),
        wrong_secret_dir.join("secrets.primary.json"),
    )
    .unwrap();
    let mismatch_err = DaemonEngine::open(daemon_cfg(&wrong_secret_dir))
        .await
        .err()
        .expect("mismatched keystore identity must fail DaemonEngine::open");
    assert!(
        mismatch_err.to_string().contains("mismatch"),
        "expected keystore identity mismatch error, got: {mismatch_err}"
    );

    // =========================================================================
    // Gate 2: Backup ownership check (refuse Bob->Carol, allow Bob->Bob replacement)
    // =========================================================================
    alice.approve_contact(&p_bob).await.unwrap();
    bob1.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob1.sync_once().await.unwrap();
    alice
        .pin_trusted_device(&p_bob, bob1.own_roster_entry().await)
        .await
        .unwrap();
    bob1.pin_trusted_device(&p_alice, alice.own_roster_entry().await)
        .await
        .unwrap();

    let dm_id = alice
        .store()
        .list_conversation_views()
        .unwrap()
        .into_iter()
        .find(|c| c.title == "bob" && c.active)
        .unwrap()
        .conversation_id;
    alice
        .send_text(dm_id, "Bob's private message from Alice".into(), None)
        .await
        .unwrap();
    bob1.sync_once().await.unwrap();

    let bob_backup = work_dir.join("bob.ocbackup");
    export_encrypted_backup_with_iterations(&work_dir.join("bob1"), &bob_backup, "strong-pass-123", false, 10_000)
        .unwrap();

    // Importing Bob's backup into enrolled Carol MUST FAIL before writing a single row!
    let carol_err = import_encrypted_backup(&work_dir.join("carol"), &bob_backup, "strong-pass-123")
        .expect_err("importing Bob's backup into Carol MUST fail");
    assert!(
        carol_err.to_string().contains("ownership mismatch"),
        "expected ownership mismatch error, got: {carol_err}"
    );
    assert!(
        carol
            .store()
            .get_messages(dm_id, None, 10)
            .unwrap()
            .is_empty(),
        "Carol's database must remain completely untouched after refused backup import"
    );

    // Bob's replacement device (freshly enrolled as `bob` with a brand-new device_id) CAN restore!
    let bob_replacement = enroll_daemon(&srv, &work_dir, "bob_replacement", "bob").await;
    let rep = import_encrypted_backup(&work_dir.join("bob_replacement"), &bob_backup, "strong-pass-123")
        .expect("Bob's replacement device must be able to restore Bob's backup");
    assert_eq!(rep.messages_imported, 1);
    let restored = bob_replacement
        .store()
        .get_messages(dm_id, None, 10)
        .unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].body, "Bob's private message from Alice");

    // =========================================================================
    // Gate 3: Durable media revocation & replay defense across offline sibling device
    // =========================================================================
    let bob2 = enroll_daemon(&srv, &work_dir, "bob2", "bob").await;
    bob1.publish_own_device_roster(vec![bob2.own_roster_entry().await], vec![])
        .await
        .unwrap();
    bob2.pin_trusted_device(&p_bob, bob1.own_roster_entry().await)
        .await
        .unwrap();
    bob2.pin_trusted_device(&p_alice, alice.own_roster_entry().await)
        .await
        .unwrap();
    alice
        .pin_trusted_device(&p_bob, bob2.own_roster_entry().await)
        .await
        .unwrap();
    bob2.sync_once().await.unwrap();

    // 3a. bob1 grants Alice file access (P1); bob2 syncs and caches P1; Alice sends a file and
    //     bob1 downloads it into an existing 0755 shared folder (Gate 4!).
    let p1 = bob1
        .grant_media_permit(&p_alice, true, false, false, None)
        .await
        .unwrap();
    bob2.sync_once().await.unwrap();
    assert_eq!(
        bob2.store()
            .get_local_granted_permit(bob2.mailbox_id(), &p_alice)
            .unwrap()
            .unwrap()
            .permit_id,
        p1.permit_id
    );

    // Gate 4: Download into an existing 0755 directory MUST NOT chmod the directory to 0700!
    let photo_src = work_dir.join("sample.png");
    std::fs::write(&photo_src, b"\x89PNG\r\n\x1a\nhello-shared-dir").unwrap();
    let file_mid = alice
        .send_media(dm_id, MessageKind::File, &photo_src, None, None, None)
        .await
        .unwrap();
    bob1.sync_once().await.unwrap();

    let shared_dir = work_dir.join("shared_out");
    std::fs::create_dir_all(&shared_dir).unwrap();
    std::fs::set_permissions(&shared_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (saved_shared, _) = bob1.download_media(file_mid, Some(&shared_dir)).await.unwrap();
    assert_eq!(
        std::fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777,
        0o755,
        "existing user download directory permissions (0755) must NOT be changed to 0700!"
    );
    assert_eq!(
        std::fs::metadata(&saved_shared).unwrap().permissions().mode() & 0o777,
        0o600,
        "downloaded file itself must still be non-executable 0600"
    );

    // 3b. Now bob2 is offline. bob1 revokes P1!
    bob1.revoke_media_permit(&p_alice).await.unwrap();
    assert!(
        bob1.store()
            .is_permit_revoked(bob1.mailbox_id(), p1.permit_id)
            .unwrap(),
        "bob1 must durably tombstone revoked permit P1"
    );
    // Even if a malicious server replays the exact validly-signed old P1 row, bob1 MUST refuse!
    assert!(
        bob1.store()
            .save_local_granted_permit(bob1.mailbox_id(), &p1)
            .is_err(),
        "local store must refuse to re-accept a durably revoked permit_id"
    );

    // 3c. bob1 now grants a new voice-only permit P2 while bob2 is still offline.
    let p2 = bob1
        .grant_media_permit(&p_alice, false, true, false, None)
        .await
        .unwrap();
    assert_ne!(p2.permit_id, p1.permit_id);

    // 3d. bob2 reconnects (`sync_once`) -> MUST reconcile the signed revocation of P1 and switch
    //     to voice-only P2! Old file permit P1 MUST stay permanently revoked on bob2!
    bob2.sync_once().await.unwrap();
    assert!(
        bob2.store()
            .is_permit_revoked(bob2.mailbox_id(), p1.permit_id)
            .unwrap(),
        "offline sibling device bob2 must durably tombstone revoked file permit P1 upon reconnect"
    );
    let bob2_active = bob2
        .store()
        .get_local_granted_permit(bob2.mailbox_id(), &p_alice)
        .unwrap()
        .expect("bob2 should have synced voice-only permit P2");
    assert_eq!(bob2_active.permit_id, p2.permit_id);
    assert!(!bob2_active.allow_file, "file permission must remain revoked on bob2");
    assert!(bob2_active.allow_voice, "new voice-only permit P2 must be active on bob2");
    assert!(
        bob2.store()
            .save_local_granted_permit(bob2.mailbox_id(), &p1)
            .is_err(),
        "bob2 must refuse any replay of revoked file permit P1"
    );

    // 3e. Direct replacement without calling `revoke` first (P2 -> P3): P2 must ALSO get a
    //     cryptographically signed revocation on the server and be tombstoned on bob2!
    let p3 = bob1
        .grant_media_permit(&p_alice, true, true, true, None)
        .await
        .unwrap();
    assert_ne!(p3.permit_id, p2.permit_id);
    bob2.sync_once().await.unwrap();
    assert!(
        bob2.store()
            .is_permit_revoked(bob2.mailbox_id(), p2.permit_id)
            .unwrap(),
        "direct permit replacement must also durably revoke superseded permit P2 on bob2"
    );

    let _ = std::fs::remove_dir_all(&work_dir);
}
