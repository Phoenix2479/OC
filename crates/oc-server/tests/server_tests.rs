use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use oc_crypto::{
    DeviceSecrets, WrapContext, accept_session_and_decrypt, encrypt_shared_body, initiate_session,
    wrap_content_key,
};
use oc_proto::*;
use oc_server::*;
use rustls::ClientConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::{Notify, oneshot};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{Connector, connect_async_tls_with_config};

struct TestServer {
    base_url: String,
    ws_url: String,
    pin: Sha256Hex,
    store: Arc<MailboxStore>,
    mail_dir: std::path::PathBuf,
    mail_transport: MailTransport,
    _tmp_dir: std::path::PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_dir_all(&self._tmp_dir);
    }
}

async fn start_test_server() -> TestServer {
    let tmp_dir = std::env::temp_dir().join(format!("oc-server-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("mailbox.db");
    let mail_dir = tmp_dir.join("outgoing");

    let cert = generate_server_cert(
        "127.0.0.1",
        &["localhost".into()],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
    )
    .unwrap();
    let tls_cfg = build_server_tls_config(&cert.cert_pem, &cert.key_pem).unwrap();

    let store = Arc::new(MailboxStore::open(&db_path).unwrap());
    let hub = Arc::new(StreamHub::new());
    let mail_wake = Arc::new(Notify::new());
    let mail_transport = MailTransport::PickupDir {
        from: EmailAddress::parse("pilot@example.test").unwrap(),
        dir: mail_dir.clone(),
    };

    let router = build_router(AppState {
        store: Arc::clone(&store),
        hub,
        mail_wake,
        server_cert_pem: cert.cert_pem,
        proxy_mode: false,
        rate_limiter: Arc::new(RateLimiter::default()),
    });

    let listener = bind_tcp_listener(SocketAddr::from(([127, 0, 0, 1], 0)), None).unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = serve_tls(listener, tls_cfg, router, shutdown_rx).await;
    });

    TestServer {
        base_url: format!("https://127.0.0.1:{}", addr.port()),
        ws_url: format!("wss://127.0.0.1:{}/v1/stream", addr.port()),
        pin: cert.fingerprint,
        store,
        mail_dir,
        mail_transport,
        _tmp_dir: tmp_dir,
        shutdown_tx: Some(shutdown_tx),
    }
}

fn tls_client_config(pin: &Sha256Hex, client_cert: Option<&GeneratedCert>) -> ClientConfig {
    let provider = ring_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerCertVerifier::new(pin.clone())));

    if let Some(cert) = client_cert {
        let cert_der = CertificateDer::from_pem_slice(cert.cert_pem.as_bytes()).unwrap();
        let key_der = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes()).unwrap();
        builder
            .with_client_auth_cert(vec![cert_der], key_der)
            .unwrap()
    } else {
        builder.with_no_client_auth()
    }
}

fn http_client(pin: &Sha256Hex, client_cert: Option<&GeneratedCert>) -> reqwest::Client {
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls_client_config(pin, client_cert))
        .no_proxy()
        .build()
        .unwrap()
}

struct EnrolledPeer {
    secrets: DeviceSecrets,
    tls: GeneratedCert,
    token: String,
    http: reqwest::Client,
}

async fn enroll_via_claim(srv: &TestServer, profile: &str) -> EnrolledPeer {
    let profile_name = ProfileName::parse(profile).unwrap();
    let secrets = DeviceSecrets::generate(profile_name.clone(), 2).unwrap();
    let tls = generate_client_cert(secrets.device_id).unwrap();
    let code = srv.store.create_enroll_code(&profile_name).unwrap();
    let claim_id = ClaimId::new_v4();

    let anon = http_client(&srv.pin, None);
    let resp = anon
        .post(format!("{}/v1/enroll/claim", srv.base_url))
        .json(&EnrollClaimRequest {
            code,
            claim_id,
            device_id: secrets.device_id,
            tls_cert_pem: tls.cert_pem.clone(),
            prekey_bundle: secrets.prekey_bundle(Some(tls.cert_pem.clone())),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let claimed: EnrollClaimResponse = resp.json().await.unwrap();
    let http = http_client(&srv.pin, Some(&tls));
    EnrolledPeer {
        secrets,
        tls,
        token: claimed.token,
        http,
    }
}

#[tokio::test]
async fn zero_device_startup_bootstrap_claim_idempotent_retry_and_mtls_enforcement() {
    let srv = start_test_server().await;

    // 1. Health works with 0 enrolled devices over pinned TLS 1.3.
    let anon = http_client(&srv.pin, None);
    let health = anon
        .get(format!("{}/v1/health", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);

    // 2. Blank device claims enrollment code.
    let bob_p = ProfileName::parse("bob").unwrap();
    let bob = DeviceSecrets::generate(bob_p.clone(), 2).unwrap();
    let bob_tls = generate_client_cert(bob.device_id).unwrap();
    let code = srv.store.create_enroll_code(&bob_p).unwrap();
    let claim_id = ClaimId::new_v4();

    let claim_req = EnrollClaimRequest {
        code: code.clone(),
        claim_id,
        device_id: bob.device_id,
        tls_cert_pem: bob_tls.cert_pem.clone(),
        prekey_bundle: bob.prekey_bundle(Some(bob_tls.cert_pem.clone())),
    };
    let r1 = anon
        .post(format!("{}/v1/enroll/claim", srv.base_url))
        .json(&claim_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    let c1: EnrollClaimResponse = r1.json().await.unwrap();

    // 3. Simulated drop-after-redemption: retry with SAME (code, claim_id, device_id) -> 200 + fresh token!
    let r2 = anon
        .post(format!("{}/v1/enroll/claim", srv.base_url))
        .json(&claim_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    let c2: EnrollClaimResponse = r2.json().await.unwrap();
    assert_ne!(c1.token, c2.token);

    // 4. Different claim_id trying to reuse the same code -> 403 Forbidden!
    let mut stolen = claim_req.clone();
    stolen.claim_id = ClaimId::new_v4();
    let r_bad = anon
        .post(format!("{}/v1/enroll/claim", srv.base_url))
        .json(&stolen)
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), 403);

    // 5. Old rotated token is rejected; fresh token + matching mTLS cert succeeds!
    let bob_http = http_client(&srv.pin, Some(&bob_tls));
    let old_tok_res = bob_http
        .get(format!("{}/v1/contacts", srv.base_url))
        .bearer_auth(&c1.token)
        .send()
        .await
        .unwrap();
    assert_eq!(old_tok_res.status(), 403);

    let ok_res = bob_http
        .get(format!("{}/v1/contacts", srv.base_url))
        .bearer_auth(&c2.token)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_res.status(), 200);

    // 6. Valid Bearer token presented with a DIFFERENT client TLS cert -> 403 Forbidden!
    let wrong_tls = generate_client_cert(DeviceId::new_v4()).unwrap();
    let wrong_http = http_client(&srv.pin, Some(&wrong_tls));
    let wrong_res = wrong_http
        .get(format!("{}/v1/contacts", srv.base_url))
        .bearer_auth(&c2.token)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_res.status(), 403);
}

#[tokio::test]
async fn live_websocket_pqxdh_delivery_receipt_push_idempotency_and_auto_purge() {
    let srv = start_test_server().await;
    let alice = enroll_via_claim(&srv, "alice").await;
    let mut bob = enroll_via_claim(&srv, "bob").await;

    // Mutual approval creates DM conversation + epoch.
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/contacts/bob/approve", srv.base_url))
            .bearer_auth(&alice.token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        bob.http
            .post(format!("{}/v1/contacts/alice/approve", srv.base_url))
            .bearer_auth(&bob.token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let convs_val: serde_json::Value = alice
        .http
        .get(format!("{}/v1/conversations", srv.base_url))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let convs: Vec<ConversationSummaryWire> =
        serde_json::from_value(convs_val["conversations"].clone()).unwrap();
    assert_eq!(convs.len(), 1);
    let dm = &convs[0];
    assert_eq!(dm.kind, ConversationKind::Dm);

    // Alice fetches Bob's device prekey bundle (pops 1 OPK).
    let dev_resp: DeviceBundlesResponse = alice
        .http
        .get(format!("{}/v1/keys/devices/bob", srv.base_url))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dev_resp.bundles.len(), 1);
    assert_eq!(dev_resp.bundles[0].one_time_prekeys.len(), 1);

    // Connect both Alice and Bob to live mTLS WebSocket /v1/stream!
    let connect_ws = |url: &str, pin: &Sha256Hex, peer: &EnrolledPeer| {
        let mut req = url.into_client_request().unwrap();
        req.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {}", peer.token)).unwrap(),
        );
        let connector = Connector::Rustls(Arc::new(tls_client_config(pin, Some(&peer.tls))));
        async move { connect_async_tls_with_config(req, None, false, Some(connector)).await.unwrap().0 }
    };
    let mut alice_ws = connect_ws(&srv.ws_url, &srv.pin, &alice).await;
    let mut bob_ws = connect_ws(&srv.ws_url, &srv.pin, &bob).await;

    // Alice encrypts a real Hybrid PQC PQXDH + Double Ratchet message for Bob.
    let (mut alice_sess, init) = initiate_session(
        &alice.secrets,
        &dev_resp.bundles[0],
        &bob.secrets.ik_sign_pub_b64(),
        dm.conversation_id,
        dm.epoch,
    )
    .unwrap();
    let msg_id = MessageId::new_v4();
    let sender_addr = Address::local(alice.secrets.profile.clone());
    let frame = PlaintextFrame::text(1_796_574_500_000, "Hello over live TLS 1.3 WS!".into(), None).unwrap();
    let body_aad = BodyAadContext::new(
        SuiteId::HybridPqxdhDoubleRatchetV1,
        dm.conversation_id,
        &sender_addr,
        alice.secrets.device_id,
        msg_id,
        dm.epoch,
        MessageKind::Text,
        None,
    );
    let body = encrypt_shared_body(&frame, &body_aad).unwrap();
    let wrapped = wrap_content_key(
        &mut alice_sess,
        &body,
        &WrapContext {
            suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
            conversation_id: dm.conversation_id,
            sender_address: &sender_addr,
            sender_device: alice.secrets.device_id,
            target_device: bob.secrets.device_id,
            self_sync: false,
            message_id: msg_id,
            epoch: dm.epoch,
            kind: MessageKind::Text,
            permit: None,
        },
        Some(init),
    )
    .unwrap();

    let send_req = SendMessageRequest {
        id: msg_id,
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: dm.conversation_id,
        epoch: dm.epoch,
        kind: MessageKind::Text,
        permit: None,
        blob_id: None,
        encrypted_body: body.encrypted_body_b64.clone(),
        body_hash: body.body_hash.clone(),
        wrapped_keys: vec![wrapped],
    };

    let send_res = alice
        .http
        .post(format!("{}/v1/messages", srv.base_url))
        .bearer_auth(&alice.token)
        .json(&send_req)
        .send()
        .await
        .unwrap();
    assert_eq!(send_res.status(), 200);

    // Idempotent retry with identical payload -> 200 OK; different payload -> 409 Conflict.
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/messages", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&send_req)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let mut bad_retry = send_req.clone();
    bad_retry.encrypted_body = oc_crypto::encoding::b64std_encode(b"different-body");
    bad_retry.body_hash = oc_crypto::sha256_digest_hex(b"different-body");
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/messages", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&bad_retry)
            .send()
            .await
            .unwrap()
            .status(),
        409
    );

    // Bob immediately receives the encrypted envelope over live WebSocket!
    let ws_msg = tokio::time::timeout(Duration::from_secs(3), bob_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let event: ServerStreamEvent = serde_json::from_str(ws_msg.to_text().unwrap()).unwrap();
    let env = match event {
        ServerStreamEvent::Envelope { envelope } => *envelope,
        other => panic!("expected Envelope event, got {other:?}"),
    };

    let (_bob_sess, decrypted) = accept_session_and_decrypt(
        &mut bob.secrets,
        &env,
        &alice.secrets.ik_sign_pub_b64(),
        &alice.secrets.ik_dh_pub_b64(),
    )
    .unwrap();
    assert_eq!(decrypted.body, "Hello over live TLS 1.3 WS!");

    // Payload is NOT purged before ack.
    assert_eq!(
        srv.store
            .is_message_purged(alice.secrets.device_id, msg_id)
            .unwrap(),
        Some(false)
    );

    // Bob ACKs delivery -> Alice immediately receives Receipt::Delivered over WebSocket,
    // AND server automatically purges the encrypted payload!
    assert_eq!(
        bob.http
            .post(format!(
                "{}/v1/deliveries/{}/{}/ack",
                srv.base_url, alice.secrets.device_id, msg_id
            ))
            .bearer_auth(&bob.token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let receipt_msg = tokio::time::timeout(Duration::from_secs(3), alice_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let receipt_ev: ServerStreamEvent =
        serde_json::from_str(receipt_msg.to_text().unwrap()).unwrap();
    assert_eq!(
        receipt_ev,
        ServerStreamEvent::Receipt {
            id: msg_id,
            status: DeliveryStatus::Delivered,
        }
    );

    assert_eq!(
        srv.store
            .is_message_purged(alice.secrets.device_id, msg_id)
            .unwrap(),
        Some(true)
    );
}

#[tokio::test]
async fn atomic_409_stale_devices_on_revoked_target_and_clean_rewrap() {
    let srv = start_test_server().await;
    let alice = enroll_via_claim(&srv, "alice").await;
    let bob1 = enroll_via_claim(&srv, "bob").await;
    let bob2 = enroll_via_claim(&srv, "bob").await;

    alice
        .http
        .post(format!("{}/v1/contacts/bob/approve", srv.base_url))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    bob1.http
        .post(format!("{}/v1/contacts/alice/approve", srv.base_url))
        .bearer_auth(&bob1.token)
        .send()
        .await
        .unwrap();

    let convs = srv
        .store
        .list_conversations(&alice.secrets.profile)
        .unwrap();
    let dm = &convs[0];

    // Host revokes Bob's second device (bob2).
    srv.store.revoke_device(bob2.secrets.device_id).unwrap();

    let msg_id = MessageId::new_v4();
    let raw_body = b"opaque-encrypted-body";
    let dummy_entry = |target: DeviceId| WrappedKeyEntry {
        target_device: target,
        self_sync: false,
        ratchet_header: RatchetHeader {
            dh_pub: oc_crypto::encoding::b64url_encode(&[0x11u8; 32]),
            prev_chain_len: 0,
            msg_num: 0,
        },
        pqxdh_init: None,
        ciphertext: oc_crypto::encoding::b64std_encode(&[0x22u8; WRAPPED_KEY_CT_BYTES]),
    };

    // Sending to [bob1, bob2] must atomically return 409 StaleDevices (nothing stored!).
    let stale_req = SendMessageRequest {
        id: msg_id,
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: dm.conversation_id,
        epoch: dm.epoch,
        kind: MessageKind::Text,
        permit: None,
        blob_id: None,
        encrypted_body: oc_crypto::encoding::b64std_encode(raw_body),
        body_hash: oc_crypto::sha256_digest_hex(raw_body),
        wrapped_keys: vec![
            dummy_entry(bob1.secrets.device_id),
            dummy_entry(bob2.secrets.device_id),
        ],
    };

    let resp = alice
        .http
        .post(format!("{}/v1/messages", srv.base_url))
        .bearer_auth(&alice.token)
        .json(&stale_req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
    let err: StaleDevicesError = resp.json().await.unwrap();
    assert_eq!(err.error, "stale_devices");
    assert_eq!(err.revoked, vec![bob2.secrets.device_id]);
    assert_eq!(err.active_devices, vec![bob1.secrets.device_id]);

    // Nothing was stored partially for bob1!
    let bob1_inbox: InboxResponse = bob1
        .http
        .get(format!("{}/v1/inbox", srv.base_url))
        .bearer_auth(&bob1.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bob1_inbox.messages.is_empty());

    // Re-wrapping for [bob1] only under the same message_id succeeds cleanly!
    let mut clean_req = stale_req;
    clean_req.wrapped_keys = vec![dummy_entry(bob1.secrets.device_id)];
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/messages", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&clean_req)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let bob1_inbox2: InboxResponse = bob1
        .http
        .get(format!("{}/v1/inbox", srv.base_url))
        .bearer_auth(&bob1.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob1_inbox2.messages.len(), 1);
    assert_eq!(bob1_inbox2.messages[0].message_id, msg_id);
}

#[tokio::test]
async fn email_invites_anti_enumeration_removal_cancellation_and_30_day_expiry() {
    let srv = start_test_server().await;
    let alice = enroll_via_claim(&srv, "alice").await;
    let bob = enroll_via_claim(&srv, "bob").await;
    let charlie = enroll_via_claim(&srv, "charlie").await;

    srv.store
        .bind_invite_email(
            &bob.secrets.profile,
            &EmailAddress::parse("bob@example.test").unwrap(),
        )
        .unwrap();

    // 1. Unknown address -> 200 OK (anti-enumeration), 0 emails generated.
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/invites", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&InviteRequest {
                email: EmailAddress::parse("nobody@example.test").unwrap(),
            })
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    drain_pending_jobs(&srv.store, &srv.mail_transport).await;
    assert!(!srv.mail_dir.exists());

    // 2. Real address -> queued & delivered asynchronously to pickup dir.
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/invites", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&InviteRequest {
                email: EmailAddress::parse("bob@example.test").unwrap(),
            })
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // Second invite within 60s cooldown is silently rate-limited.
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/invites", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&InviteRequest {
                email: EmailAddress::parse("bob@example.test").unwrap(),
            })
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    drain_pending_jobs(&srv.store, &srv.mail_transport).await;
    let eml_files: Vec<_> = std::fs::read_dir(&srv.mail_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(eml_files.len(), 1);
    let eml_text = std::fs::read_to_string(&eml_files[0]).unwrap();
    let token = eml_text
        .lines()
        .find_map(|l| l.strip_prefix("/accept "))
        .expect("missing /accept token in pickup email")
        .trim()
        .to_owned();

    // 3. Wrong recipient (Charlie) cannot redeem Bob's token.
    assert_eq!(
        charlie
            .http
            .post(format!("{}/v1/invites/accept", srv.base_url))
            .bearer_auth(&charlie.token)
            .json(&AcceptInviteRequest {
                token: token.clone(),
            })
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 4. Bob redeems token -> mutual epoch active! Replay -> 403!
    let accept_res = bob
        .http
        .post(format!("{}/v1/invites/accept", srv.base_url))
        .bearer_auth(&bob.token)
        .json(&AcceptInviteRequest {
            token: token.clone(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(accept_res.status(), 200);
    let accepted: AcceptInviteResponse = accept_res.json().await.unwrap();
    assert_eq!(accepted.peer, alice.secrets.profile);

    assert_eq!(
        bob.http
            .post(format!("{}/v1/invites/accept", srv.base_url))
            .bearer_auth(&bob.token)
            .json(&AcceptInviteRequest { token })
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 5. Alice sends an offline message, then 30-day TTL expires it -> Expired receipt + purged!
    let convs = srv
        .store
        .list_conversations(&alice.secrets.profile)
        .unwrap();
    let dm = &convs[0];
    let exp_mid = MessageId::new_v4();
    let raw = b"expires-after-30-days";
    let exp_req = SendMessageRequest {
        id: exp_mid,
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: dm.conversation_id,
        epoch: dm.epoch,
        kind: MessageKind::Text,
        permit: None,
        blob_id: None,
        encrypted_body: oc_crypto::encoding::b64std_encode(raw),
        body_hash: oc_crypto::sha256_digest_hex(raw),
        wrapped_keys: vec![WrappedKeyEntry {
            target_device: bob.secrets.device_id,
            self_sync: false,
            ratchet_header: RatchetHeader {
                dh_pub: oc_crypto::encoding::b64url_encode(&[0x33u8; 32]),
                prev_chain_len: 0,
                msg_num: 0,
            },
            pqxdh_init: None,
            ciphertext: oc_crypto::encoding::b64std_encode(&[0x44u8; WRAPPED_KEY_CT_BYTES]),
        }],
    };
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/messages", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&exp_req)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let future = now_unix() + MESSAGE_TTL_SECS + 5;
    let (expired_n, pruned_n) = srv.store.run_expiry_sweep(future).unwrap();
    assert_eq!(expired_n, 1);
    assert_eq!(pruned_n, 0);
    assert_eq!(
        srv.store
            .is_message_purged(alice.secrets.device_id, exp_mid)
            .unwrap(),
        Some(true)
    );

    let receipts: ReceiptsResponse = alice
        .http
        .post(format!("{}/v1/receipts", srv.base_url))
        .bearer_auth(&alice.token)
        .json(&ReceiptsRequest { ids: vec![exp_mid] })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(receipts.receipts.len(), 1);
    assert_eq!(receipts.receipts[0].status, DeliveryStatus::Expired);

    // After 7 more days, tombstone is pruned completely.
    let (_e2, pruned_2) = srv
        .store
        .run_expiry_sweep(future + TOMBSTONE_RETENTION_SECS + 5)
        .unwrap();
    assert_eq!(pruned_2, 1);

    // 6. Send a second offline message, then Bob removes Alice -> Alice sees Cancelled & Bob's inbox empty!
    let cancel_mid = MessageId::new_v4();
    let mut cancel_req = exp_req;
    cancel_req.id = cancel_mid;
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/messages", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&cancel_req)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    assert_eq!(
        bob.http
            .post(format!("{}/v1/contacts/alice/remove", srv.base_url))
            .bearer_auth(&bob.token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let bob_inbox: InboxResponse = bob
        .http
        .get(format!("{}/v1/inbox", srv.base_url))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bob_inbox.messages.is_empty());

    let cancel_receipts: ReceiptsResponse = alice
        .http
        .post(format!("{}/v1/receipts", srv.base_url))
        .bearer_auth(&alice.token)
        .json(&ReceiptsRequest {
            ids: vec![cancel_mid],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cancel_receipts.receipts[0].status, DeliveryStatus::Cancelled);
    // Removed contact's cancelled payload is immediately purged on disk!
    assert_eq!(
        srv.store
            .is_message_purged(alice.secrets.device_id, cancel_mid)
            .unwrap(),
        Some(true)
    );
}

#[tokio::test]
async fn pre_1f_server_hardening_regressions() {
    let srv = start_test_server().await;
    let alice = enroll_via_claim(&srv, "alice").await;
    let bob1 = enroll_via_claim(&srv, "bob").await;
    let bob2 = enroll_via_claim(&srv, "bob").await;
    let charlie = enroll_via_claim(&srv, "charlie").await;

    // 1. ContactUpdated WebSocket push delivers peer's handle ("bob") to Alice, not "alice"!
    let connect_ws = |url: &str, pin: &Sha256Hex, peer: &EnrolledPeer| {
        let mut req = url.into_client_request().unwrap();
        req.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {}", peer.token)).unwrap(),
        );
        let connector = Connector::Rustls(Arc::new(tls_client_config(pin, Some(&peer.tls))));
        async move { connect_async_tls_with_config(req, None, false, Some(connector)).await.unwrap().0 }
    };
    let mut alice_ws = connect_ws(&srv.ws_url, &srv.pin, &alice).await;

    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/contacts/bob/approve", srv.base_url))
            .bearer_auth(&alice.token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        bob1.http
            .post(format!("{}/v1/contacts/alice/approve", srv.base_url))
            .bearer_auth(&bob1.token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let ws_ev = tokio::time::timeout(Duration::from_secs(3), alice_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let parsed_ev: ServerStreamEvent = serde_json::from_str(ws_ev.to_text().unwrap()).unwrap();
    assert!(
        matches!(parsed_ev, ServerStreamEvent::ContactUpdated { ref peer, .. } if peer.as_str() == "bob"),
        "expected ContactUpdated {{ peer: bob }}, got {parsed_ev:?}"
    );

    // 2. OPK resurrection blocked AND ?pop_opk=0 does not pop OPKs!
    let dev_no_pop: DeviceBundlesResponse = alice
        .http
        .get(format!("{}/v1/keys/devices/bob?pop_opk=0", srv.base_url))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(dev_no_pop.bundles.iter().all(|b| b.one_time_prekeys.is_empty()));

    let dev_pop1: DeviceBundlesResponse = alice
        .http
        .get(format!("{}/v1/keys/devices/bob?pop_opk=1", srv.base_url))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob1_bundle_pop1 = dev_pop1
        .bundles
        .iter()
        .find(|b| b.device_id == bob1.secrets.device_id)
        .unwrap();
    assert_eq!(bob1_bundle_pop1.one_time_prekeys.len(), 1);
    let popped_opk_id = bob1_bundle_pop1.one_time_prekeys[0].opk_id;

    // Bob1 re-uploads his original bundle containing the already-consumed OPK -> server MUST ignore it!
    assert_eq!(
        bob1.http
            .put(format!("{}/v1/keys/bundle", srv.base_url))
            .bearer_auth(&bob1.token)
            .json(&bob1.secrets.prekey_bundle(Some(bob1.tls.cert_pem.clone())))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let dev_pop2: DeviceBundlesResponse = alice
        .http
        .get(format!("{}/v1/keys/devices/bob?pop_opk=1", srv.base_url))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob1_bundle_pop2 = dev_pop2
        .bundles
        .iter()
        .find(|b| b.device_id == bob1.secrets.device_id)
        .unwrap();
    assert_eq!(bob1_bundle_pop2.one_time_prekeys.len(), 1);
    assert_ne!(
        bob1_bundle_pop2.one_time_prekeys[0].opk_id, popped_opk_id,
        "consumed OPK must never be resurrected"
    );

    // 3. PUT /v1/roster rejects forged signature (400) and u64::MAX roster_seq (400).
    let mut forged_roster = oc_crypto::sign_device_roster(
        &bob1.secrets,
        1,
        vec![bob1.secrets.roster_entry()],
        vec![],
    )
    .unwrap();
    forged_roster.signature = oc_crypto::encoding::b64url_encode(&[0u8; 64]);
    assert_eq!(
        bob1.http
            .put(format!("{}/v1/roster", srv.base_url))
            .bearer_auth(&bob1.token)
            .json(&forged_roster)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    let max_seq_roster = oc_crypto::sign_device_roster(
        &bob1.secrets,
        u64::MAX,
        vec![bob1.secrets.roster_entry()],
        vec![],
    )
    .unwrap();
    assert_eq!(
        bob1.http
            .put(format!("{}/v1/roster", srv.base_url))
            .bearer_auth(&bob1.token)
            .json(&max_seq_roster)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // 4. POST /v1/conversations cannot hijack an existing DM UUID or add non-contact Charlie!
    let dm = &srv
        .store
        .list_conversations(&alice.secrets.profile)
        .unwrap()[0];
    let hijack_roster = oc_crypto::sign_group_roster(
        &alice.secrets,
        dm.conversation_id,
        "Hijacked".into(),
        1,
        vec![alice.secrets.profile.clone()],
        vec![alice.secrets.profile.clone(), bob1.secrets.profile.clone()],
    )
    .unwrap();
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/conversations", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&hijack_roster)
            .send()
            .await
            .unwrap()
            .status(),
        409
    );

    let non_contact_group = oc_crypto::sign_group_roster(
        &alice.secrets,
        ConversationId::new_v4(),
        "Outsider".into(),
        1,
        vec![alice.secrets.profile.clone()],
        vec![alice.secrets.profile.clone(), charlie.secrets.profile.clone()],
    )
    .unwrap();
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/conversations", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&non_contact_group)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 5. POST /v1/messages rejects mismatched self_sync flag (400) and M1 File kind (400).
    let raw = b"check-validation";
    let bad_self_sync = SendMessageRequest {
        id: MessageId::new_v4(),
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: dm.conversation_id,
        epoch: dm.epoch,
        kind: MessageKind::Text,
        permit: None,
        blob_id: None,
        encrypted_body: oc_crypto::encoding::b64std_encode(raw),
        body_hash: oc_crypto::sha256_digest_hex(raw),
        wrapped_keys: vec![WrappedKeyEntry {
            target_device: bob1.secrets.device_id,
            self_sync: true, // LIE: bob1 belongs to bob, not alice!
            ratchet_header: RatchetHeader {
                dh_pub: oc_crypto::encoding::b64url_encode(&[0x55u8; 32]),
                prev_chain_len: 0,
                msg_num: 0,
            },
            pqxdh_init: None,
            ciphertext: oc_crypto::encoding::b64std_encode(&[0x66u8; WRAPPED_KEY_CT_BYTES]),
        }],
    };
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/messages", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&bad_self_sync)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    let mut bad_file = bad_self_sync.clone();
    bad_file.kind = MessageKind::File;
    bad_file.permit = Some(PermitId::new_v4());
    bad_file.wrapped_keys[0].self_sync = false;
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/messages", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&bad_file)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // 6. Receipt status when one sibling device is revoked and the remaining device expires -> Expired!
    let mix_mid = MessageId::new_v4();
    let mix_req = SendMessageRequest {
        id: mix_mid,
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: dm.conversation_id,
        epoch: dm.epoch,
        kind: MessageKind::Text,
        permit: None,
        blob_id: None,
        encrypted_body: oc_crypto::encoding::b64std_encode(raw),
        body_hash: oc_crypto::sha256_digest_hex(raw),
        wrapped_keys: vec![
            WrappedKeyEntry {
                target_device: bob1.secrets.device_id,
                self_sync: false,
                ratchet_header: RatchetHeader {
                    dh_pub: oc_crypto::encoding::b64url_encode(&[0x77u8; 32]),
                    prev_chain_len: 0,
                    msg_num: 0,
                },
                pqxdh_init: None,
                ciphertext: oc_crypto::encoding::b64std_encode(&[0x88u8; WRAPPED_KEY_CT_BYTES]),
            },
            WrappedKeyEntry {
                target_device: bob2.secrets.device_id,
                self_sync: false,
                ratchet_header: RatchetHeader {
                    dh_pub: oc_crypto::encoding::b64url_encode(&[0x77u8; 32]),
                    prev_chain_len: 0,
                    msg_num: 0,
                },
                pqxdh_init: None,
                ciphertext: oc_crypto::encoding::b64std_encode(&[0x88u8; WRAPPED_KEY_CT_BYTES]),
            },
        ],
    };
    assert_eq!(
        alice
            .http
            .post(format!("{}/v1/messages", srv.base_url))
            .bearer_auth(&alice.token)
            .json(&mix_req)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    srv.store.revoke_device(bob2.secrets.device_id).unwrap();
    srv.store
        .run_expiry_sweep(now_unix() + MESSAGE_TTL_SECS + 5)
        .unwrap();
    let receipts: ReceiptsResponse = alice
        .http
        .post(format!("{}/v1/receipts", srv.base_url))
        .bearer_auth(&alice.token)
        .json(&ReceiptsRequest { ids: vec![mix_mid] })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(receipts.receipts[0].status, DeliveryStatus::Expired);
}

#[tokio::test]
async fn phase_2a_proxy_mode_ed25519_auth_rate_limiting_and_copy_paste_invite_codes() {
    let tmp_dir = std::env::temp_dir().join(format!("oc-proxy-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let store = Arc::new(MailboxStore::open(tmp_dir.join("mailbox.db")).unwrap());
    let hub = Arc::new(StreamHub::new());
    let mail_wake = Arc::new(Notify::new());

    // 1. serve_proxy_http MUST refuse any non-loopback bind address (defense-in-depth).
    let non_loopback = bind_tcp_listener(SocketAddr::from(([0, 0, 0, 0], 0)), None).unwrap();
    let (_tx_bad, rx_bad) = oneshot::channel();
    let dummy_router = build_router(AppState {
        store: Arc::clone(&store),
        hub: Arc::clone(&hub),
        mail_wake: Arc::clone(&mail_wake),
        server_cert_pem: String::new(),
        proxy_mode: true,
        rate_limiter: Arc::new(RateLimiter::default()),
    });
    assert!(
        serve_proxy_http(non_loopback, dummy_router, rx_bad)
            .await
            .is_err(),
        "proxy mode must refuse non-loopback bind"
    );

    // 2. Start loopback proxy-mode server with tight test rate limits.
    let limiter = Arc::new(RateLimiter::new(RateLimitConfig {
        enroll_burst: 3.0,
        enroll_refill_per_sec: 0.01,
        device_burst: 10.0,
        device_refill_per_sec: 0.01,
    }));
    let router = build_router(AppState {
        store: Arc::clone(&store),
        hub: Arc::clone(&hub),
        mail_wake: Arc::clone(&mail_wake),
        server_cert_pem: String::new(),
        proxy_mode: true,
        rate_limiter: limiter,
    });
    let listener = bind_tcp_listener(SocketAddr::from(([127, 0, 0, 1], 0)), None).unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = serve_proxy_http(listener, router, shutdown_rx).await;
    });

    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let ws_url = format!("ws://127.0.0.1:{}/v1/stream", addr.port());
    let plain_tls_cfg = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured(plain_tls_cfg)
        .no_proxy()
        .build()
        .unwrap();

    // Helper to enroll a peer over proxy-mode HTTP.
    let enroll_proxy = |profile: &'static str| {
        let store = Arc::clone(&store);
        let http = http.clone();
        let base_url = base_url.clone();
        async move {
            let p = ProfileName::parse(profile).unwrap();
            let code = store.create_enroll_code(&p).unwrap();
            let secrets = DeviceSecrets::generate(p, 8).unwrap();
            let tls = generate_client_cert(secrets.device_id).unwrap();
            let bundle = secrets.prekey_bundle(Some(tls.cert_pem.clone()));
            let resp = http
                .post(format!("{base_url}/v1/enroll/claim"))
                .json(&EnrollClaimRequest {
                    code,
                    claim_id: ClaimId::new_v4(),
                    device_id: secrets.device_id,
                    tls_cert_pem: tls.cert_pem.clone(),
                    prekey_bundle: bundle,
                })
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let claimed: EnrollClaimResponse = resp.json().await.unwrap();
            (secrets, claimed.token)
        }
    };

    let (alice_secrets, alice_token) = enroll_proxy("alice").await;
    let (bob_secrets, bob_token) = enroll_proxy("bob").await;

    // 3. Per-IP enrollment rate limit triggers 429 Too Many Requests after burst=3!
    let mut got_429_enroll = false;
    for _ in 0..4 {
        let status = http
            .post(format!("{base_url}/v1/enroll/claim"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .status();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            got_429_enroll = true;
            break;
        }
    }
    assert!(got_429_enroll, "expected HTTP 429 on /v1/enroll/claim burst");

    let sign_req = |secrets: &DeviceSecrets, method: &str, path: &str, ts: i64, body: &[u8]| {
        let body_hash = oc_crypto::sha256_digest_hex(body);
        let canonical =
            canonical_http_auth_bytes(secrets.device_id, method, path, ts, body_hash.as_str());
        let sig = secrets.sign(&canonical);
        (secrets.device_id.to_string(), ts.to_string(), sig)
    };

    // 4. Proxy-mode auth rejects missing signature, forged signature, expired timestamp, and body mismatch!
    assert_eq!(
        http.get(format!("{base_url}/v1/contacts"))
            .bearer_auth(&alice_token)
            .send()
            .await
            .unwrap()
            .status(),
        403,
        "Bearer-only without Ed25519 signature must be rejected in proxy mode"
    );

    let (dev_s, ts_s, _sig_s) = sign_req(&alice_secrets, "GET", "/v1/contacts", now_unix(), &[]);
    assert_eq!(
        http.get(format!("{base_url}/v1/contacts"))
            .bearer_auth(&alice_token)
            .header(HTTP_AUTH_DEVICE_HEADER, &dev_s)
            .header(HTTP_AUTH_TIMESTAMP_HEADER, &ts_s)
            .header(
                HTTP_AUTH_SIGNATURE_HEADER,
                oc_crypto::encoding::b64url_encode(&[0u8; 64]),
            )
            .send()
            .await
            .unwrap()
            .status(),
        403,
        "forged Ed25519 signature must be rejected"
    );

    let (dev_old, ts_old, sig_old) = sign_req(
        &alice_secrets,
        "GET",
        "/v1/contacts",
        now_unix() - HTTP_AUTH_MAX_SKEW_SECS - 30,
        &[],
    );
    assert_eq!(
        http.get(format!("{base_url}/v1/contacts"))
            .bearer_auth(&alice_token)
            .header(HTTP_AUTH_DEVICE_HEADER, &dev_old)
            .header(HTTP_AUTH_TIMESTAMP_HEADER, &ts_old)
            .header(HTTP_AUTH_SIGNATURE_HEADER, &sig_old)
            .send()
            .await
            .unwrap()
            .status(),
        403,
        "expired timestamp (>60s skew) must be rejected"
    );

    // Body tampering: sign over empty body, send non-empty JSON body -> 403!
    let (dev_b, ts_b, sig_b) = sign_req(
        &alice_secrets,
        "POST",
        "/v1/invites/accept",
        now_unix(),
        &[],
    );
    assert_eq!(
        http.post(format!("{base_url}/v1/invites/accept"))
            .bearer_auth(&alice_token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(HTTP_AUTH_DEVICE_HEADER, &dev_b)
            .header(HTTP_AUTH_TIMESTAMP_HEADER, &ts_b)
            .header(HTTP_AUTH_SIGNATURE_HEADER, &sig_b)
            .body(r#"{"token":"tampered"}"#)
            .send()
            .await
            .unwrap()
            .status(),
        403,
        "signature over mismatched body hash must be rejected"
    );

    // 5. Valid Ed25519-signed POST /v1/invites/code generates a single-use copy-paste invite code!
    let (dev_ic, ts_ic, sig_ic) =
        sign_req(&alice_secrets, "POST", "/v1/invites/code", now_unix(), &[]);
    let code_resp = http
        .post(format!("{base_url}/v1/invites/code"))
        .bearer_auth(&alice_token)
        .header(HTTP_AUTH_DEVICE_HEADER, &dev_ic)
        .header(HTTP_AUTH_TIMESTAMP_HEADER, &ts_ic)
        .header(HTTP_AUTH_SIGNATURE_HEADER, &sig_ic)
        .send()
        .await
        .unwrap();
    assert_eq!(code_resp.status(), 200);
    let issued: IssueInviteCodeResponse = code_resp.json().await.unwrap();
    assert_eq!(issued.token.len(), 43);

    // Self-redemption by Alice must fail (403)!
    let accept_body = serde_json::to_vec(&AcceptInviteRequest {
        token: issued.token.clone(),
    })
    .unwrap();
    let (dev_self, ts_self, sig_self) = sign_req(
        &alice_secrets,
        "POST",
        "/v1/invites/accept",
        now_unix(),
        &accept_body,
    );
    assert_eq!(
        http.post(format!("{base_url}/v1/invites/accept"))
            .bearer_auth(&alice_token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(HTTP_AUTH_DEVICE_HEADER, &dev_self)
            .header(HTTP_AUTH_TIMESTAMP_HEADER, &ts_self)
            .header(HTTP_AUTH_SIGNATURE_HEADER, &sig_self)
            .body(accept_body.clone())
            .send()
            .await
            .unwrap()
            .status(),
        403,
        "sender must not be able to redeem their own copy-paste invite code"
    );

    // Bob redeems cleanly -> mutual active epoch created!
    let (dev_bob, ts_bob, sig_bob) = sign_req(
        &bob_secrets,
        "POST",
        "/v1/invites/accept",
        now_unix(),
        &accept_body,
    );
    let bob_accept = http
        .post(format!("{base_url}/v1/invites/accept"))
        .bearer_auth(&bob_token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(HTTP_AUTH_DEVICE_HEADER, &dev_bob)
        .header(HTTP_AUTH_TIMESTAMP_HEADER, &ts_bob)
        .header(HTTP_AUTH_SIGNATURE_HEADER, &sig_bob)
        .body(accept_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bob_accept.status(), 200);
    let accepted: AcceptInviteResponse = bob_accept.json().await.unwrap();
    assert_eq!(accepted.peer.as_str(), "alice");

    // Replaying the burned invite code must fail (403)!
    let (dev_rep, ts_rep, sig_rep) = sign_req(
        &bob_secrets,
        "POST",
        "/v1/invites/accept",
        now_unix(),
        &accept_body,
    );
    assert_eq!(
        http.post(format!("{base_url}/v1/invites/accept"))
            .bearer_auth(&bob_token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(HTTP_AUTH_DEVICE_HEADER, &dev_rep)
            .header(HTTP_AUTH_TIMESTAMP_HEADER, &ts_rep)
            .header(HTTP_AUTH_SIGNATURE_HEADER, &sig_rep)
            .body(accept_body)
            .send()
            .await
            .unwrap()
            .status(),
        403,
        "reused copy-paste invite code must be rejected"
    );

    // 6. Authenticated WebSocket /v1/stream works in proxy mode with signed GET headers!
    let (dev_ws, ts_ws, sig_ws) = sign_req(&bob_secrets, "GET", "/v1/stream", now_unix(), &[]);
    let mut ws_req = ws_url.as_str().into_client_request().unwrap();
    ws_req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {bob_token}")).unwrap(),
    );
    ws_req
        .headers_mut()
        .insert(HTTP_AUTH_DEVICE_HEADER, HeaderValue::from_str(&dev_ws).unwrap());
    ws_req.headers_mut().insert(
        HTTP_AUTH_TIMESTAMP_HEADER,
        HeaderValue::from_str(&ts_ws).unwrap(),
    );
    ws_req.headers_mut().insert(
        HTTP_AUTH_SIGNATURE_HEADER,
        HeaderValue::from_str(&sig_ws).unwrap(),
    );
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let _ = ws_stream.close(None).await;

    // 7. Per-device rate limit triggers 429 Too Many Requests on burst!
    let mut got_429_dev = false;
    for _ in 0..15 {
        let (d, t, s) = sign_req(&alice_secrets, "GET", "/v1/contacts", now_unix(), &[]);
        let status = http
            .get(format!("{base_url}/v1/contacts"))
            .bearer_auth(&alice_token)
            .header(HTTP_AUTH_DEVICE_HEADER, &d)
            .header(HTTP_AUTH_TIMESTAMP_HEADER, &t)
            .header(HTTP_AUTH_SIGNATURE_HEADER, &s)
            .send()
            .await
            .unwrap()
            .status();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            got_429_dev = true;
            break;
        }
    }
    assert!(got_429_dev, "expected HTTP 429 on per-device burst");

    let _ = shutdown_tx.send(());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
