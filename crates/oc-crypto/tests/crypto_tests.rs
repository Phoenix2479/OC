use std::collections::BTreeMap;

use oc_crypto::*;
use oc_proto::*;

fn make_inbox_envelope(
    seq: i64,
    sender: &DeviceSecrets,
    conv: ConversationId,
    epoch: EpochId,
    msg_id: MessageId,
    body: &EncryptedBody,
    wrapped: WrappedKeyEntry,
) -> InboxEnvelope {
    InboxEnvelope {
        seq,
        sender_device: sender.device_id,
        sender_address: Address::local(sender.profile.clone()),
        message_id: msg_id,
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: conv,
        epoch,
        kind: MessageKind::Text,
        permit: None,
        encrypted_body: body.encrypted_body_b64.clone(),
        body_hash: body.body_hash.clone(),
        wrapped_key: wrapped,
    }
}

fn encrypt_one_to_one(
    sender: &DeviceSecrets,
    session: &mut RatchetSession,
    target_device: DeviceId,
    self_sync: bool,
    conv: ConversationId,
    epoch: EpochId,
    text: &str,
    pqxdh_init: Option<PqxdhInitHeader>,
) -> InboxEnvelope {
    let msg_id = MessageId::new_v4();
    let sender_addr = Address::local(sender.profile.clone());
    let frame = PlaintextFrame::text(1_796_574_000_000, text.to_owned(), None).unwrap();
    let body_aad = BodyAadContext::new(
        SuiteId::HybridPqxdhDoubleRatchetV1,
        conv,
        &sender_addr,
        sender.device_id,
        msg_id,
        epoch,
        MessageKind::Text,
        None,
    );
    let body = encrypt_shared_body(&frame, &body_aad).unwrap();
    let wrap_ctx = WrapContext {
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: conv,
        sender_address: &sender_addr,
        sender_device: sender.device_id,
        target_device,
        self_sync,
        message_id: msg_id,
        epoch,
        kind: MessageKind::Text,
        permit: None,
    };
    let wrapped = wrap_content_key(session, &body, &wrap_ctx, pqxdh_init).unwrap();
    make_inbox_envelope(1, sender, conv, epoch, msg_id, &body, wrapped)
}

#[test]
fn pqxdh_offline_and_multi_turn_double_ratchet_with_opk_consumption() {
    let alice = DeviceSecrets::generate(ProfileName::parse("alice").unwrap(), 2).unwrap();
    let mut bob = DeviceSecrets::generate(ProfileName::parse("bob").unwrap(), 2).unwrap();
    let bob_bundle = bob.prekey_bundle(None);
    let conv = ConversationId::new_v4();
    let epoch = EpochId::new_v4();

    // Alice initiates offline using Bob's verified bundle (with OPK).
    let (mut alice_sess, init) = initiate_session(
        &alice,
        &bob_bundle,
        &bob.ik_sign_pub_b64(),
        conv,
        epoch,
    )
    .unwrap();
    assert!(init.opk_id.is_some());

    // Alice sends 3 messages while Bob is offline.
    let m1 = encrypt_one_to_one(&alice, &mut alice_sess, bob.device_id, false, conv, epoch, "msg 1", Some(init.clone()));
    let m2 = encrypt_one_to_one(&alice, &mut alice_sess, bob.device_id, false, conv, epoch, "msg 2", None);
    let m3 = encrypt_one_to_one(&alice, &mut alice_sess, bob.device_id, false, conv, epoch, "msg 3", None);

    // Bob comes online, accepts PQXDH, and decrypts all 3.
    let mut bob_sess = accept_session(
        &mut bob,
        m1.wrapped_key.pqxdh_init.as_ref().unwrap(),
        alice.device_id,
        &alice.ik_sign_pub_b64(),
        &alice.ik_dh_pub_b64(),
        conv,
        epoch,
    )
    .unwrap();

    assert_eq!(decrypt_inbox_envelope(&mut bob_sess, &m1, bob.device_id).unwrap().body, "msg 1");
    assert_eq!(decrypt_inbox_envelope(&mut bob_sess, &m2, bob.device_id).unwrap().body, "msg 2");
    assert_eq!(decrypt_inbox_envelope(&mut bob_sess, &m3, bob.device_id).unwrap().body, "msg 3");

    // Replaying the same PQXDH init must fail because the OPK was consumed single-use!
    assert!(matches!(
        accept_session(
            &mut bob,
            &init,
            alice.device_id,
            &alice.ik_sign_pub_b64(),
            &alice.ik_dh_pub_b64(),
            conv,
            epoch,
        ),
        Err(CryptoError::UnknownOneTimePrekey(_))
    ));

    // Multi-turn alternating replies (triggers full X25519 DH ratchet steps in both directions).
    let b1 = encrypt_one_to_one(&bob, &mut bob_sess, alice.device_id, false, conv, epoch, "reply 1", None);
    let b2 = encrypt_one_to_one(&bob, &mut bob_sess, alice.device_id, false, conv, epoch, "reply 2", None);
    assert_eq!(decrypt_inbox_envelope(&mut alice_sess, &b1, alice.device_id).unwrap().body, "reply 1");
    assert_eq!(decrypt_inbox_envelope(&mut alice_sess, &b2, alice.device_id).unwrap().body, "reply 2");

    let a4 = encrypt_one_to_one(&alice, &mut alice_sess, bob.device_id, false, conv, epoch, "turn 3", None);
    assert_eq!(decrypt_inbox_envelope(&mut bob_sess, &a4, bob.device_id).unwrap().body, "turn 3");

    let b3 = encrypt_one_to_one(&bob, &mut bob_sess, alice.device_id, false, conv, epoch, "turn 4", None);
    assert_eq!(decrypt_inbox_envelope(&mut alice_sess, &b3, alice.device_id).unwrap().body, "turn 4");
}

#[test]
fn pqxdh_fallback_without_opks_works() {
    let alice = DeviceSecrets::generate(ProfileName::parse("alice").unwrap(), 0).unwrap();
    let mut bob = DeviceSecrets::generate(ProfileName::parse("bob").unwrap(), 0).unwrap();
    let bob_bundle = bob.prekey_bundle(None);
    assert!(bob_bundle.one_time_prekeys.is_empty());

    let conv = ConversationId::new_v4();
    let epoch = EpochId::new_v4();
    let (mut alice_sess, init) = initiate_session(
        &alice,
        &bob_bundle,
        &bob.ik_sign_pub_b64(),
        conv,
        epoch,
    )
    .unwrap();
    assert!(init.opk_id.is_none());

    let m = encrypt_one_to_one(&alice, &mut alice_sess, bob.device_id, false, conv, epoch, "no-opk ok", Some(init));
    let mut bob_sess = accept_session(
        &mut bob,
        m.wrapped_key.pqxdh_init.as_ref().unwrap(),
        alice.device_id,
        &alice.ik_sign_pub_b64(),
        &alice.ik_dh_pub_b64(),
        conv,
        epoch,
    )
    .unwrap();
    assert_eq!(decrypt_inbox_envelope(&mut bob_sess, &m, bob.device_id).unwrap().body, "no-opk ok");
}

#[test]
fn out_of_order_delivery_and_max_skip_dos_guard() {
    let alice = DeviceSecrets::generate(ProfileName::parse("alice").unwrap(), 1).unwrap();
    let mut bob = DeviceSecrets::generate(ProfileName::parse("bob").unwrap(), 1).unwrap();
    let conv = ConversationId::new_v4();
    let epoch = EpochId::new_v4();

    let (mut alice_sess, init) = initiate_session(
        &alice,
        &bob.prekey_bundle(None),
        &bob.ik_sign_pub_b64(),
        conv,
        epoch,
    )
    .unwrap();

    let msgs: Vec<_> = (0..5)
        .map(|i| {
            encrypt_one_to_one(
                &alice,
                &mut alice_sess,
                bob.device_id,
                false,
                conv,
                epoch,
                &format!("ordered-{i}"),
                if i == 0 { Some(init.clone()) } else { None },
            )
        })
        .collect();

    let mut bob_sess = accept_session(
        &mut bob,
        &init,
        alice.device_id,
        &alice.ik_sign_pub_b64(),
        &alice.ik_dh_pub_b64(),
        conv,
        epoch,
    )
    .unwrap();

    // Deliver completely out of order: 3, 1, 4, 0, 2
    for idx in [3usize, 1, 4, 0, 2] {
        let f = decrypt_inbox_envelope(&mut bob_sess, &msgs[idx], bob.device_id).unwrap();
        assert_eq!(f.body, format!("ordered-{idx}"));
    }
    assert_eq!(bob_sess.skipped_key_count(), 0);

    // Crafted DoS header with huge msg_num must be rejected without corrupting session.
    let mut dos = encrypt_one_to_one(&alice, &mut alice_sess, bob.device_id, false, conv, epoch, "real next", None);
    let mut forged = dos.clone();
    forged.wrapped_key.ratchet_header.msg_num = (MAX_SKIP as u32) + 50;
    assert!(matches!(
        decrypt_inbox_envelope(&mut bob_sess, &forged, bob.device_id),
        Err(CryptoError::TooManySkippedMessages(_))
    ));

    // Genuine message still decrypts cleanly (transactional guarantee).
    dos.seq = 99;
    assert_eq!(decrypt_inbox_envelope(&mut bob_sess, &dos, bob.device_id).unwrap().body, "real next");
}

#[test]
fn multi_recipient_shared_body_fanout_and_self_sync() {
    let alice_laptop = DeviceSecrets::generate(ProfileName::parse("alice").unwrap(), 1).unwrap();
    let mut alice_phone = DeviceSecrets::generate(ProfileName::parse("alice").unwrap(), 1).unwrap();
    let mut bob_laptop = DeviceSecrets::generate(ProfileName::parse("bob").unwrap(), 1).unwrap();
    let mut bob_phone = DeviceSecrets::generate(ProfileName::parse("bob").unwrap(), 1).unwrap();

    let conv = ConversationId::new_v4();
    let epoch = EpochId::new_v4();

    let (mut s_a2, i_a2) = initiate_session(&alice_laptop, &alice_phone.prekey_bundle(None), &alice_phone.ik_sign_pub_b64(), conv, epoch).unwrap();
    let (mut s_b1, i_b1) = initiate_session(&alice_laptop, &bob_laptop.prekey_bundle(None), &bob_laptop.ik_sign_pub_b64(), conv, epoch).unwrap();
    let (mut s_b2, i_b2) = initiate_session(&alice_laptop, &bob_phone.prekey_bundle(None), &bob_phone.ik_sign_pub_b64(), conv, epoch).unwrap();

    let msg_id = MessageId::new_v4();
    let sender_addr = Address::local(alice_laptop.profile.clone());
    let frame = PlaintextFrame::text(1_796_574_100_000, "shared encrypted body!".into(), None).unwrap();
    let body_aad = BodyAadContext::new(
        SuiteId::HybridPqxdhDoubleRatchetV1,
        conv,
        &sender_addr,
        alice_laptop.device_id,
        msg_id,
        epoch,
        MessageKind::Text,
        None,
    );
    let body = encrypt_shared_body(&frame, &body_aad).unwrap();

    let wrap = |sess: &mut RatchetSession, target: DeviceId, self_sync: bool, init: PqxdhInitHeader| {
        let ctx = WrapContext {
            suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
            conversation_id: conv,
            sender_address: &sender_addr,
            sender_device: alice_laptop.device_id,
            target_device: target,
            self_sync,
            message_id: msg_id,
            epoch,
            kind: MessageKind::Text,
            permit: None,
        };
        wrap_content_key(sess, &body, &ctx, Some(init)).unwrap()
    };

    let w_a2 = wrap(&mut s_a2, alice_phone.device_id, true, i_a2.clone());
    let w_b1 = wrap(&mut s_b1, bob_laptop.device_id, false, i_b1.clone());
    let w_b2 = wrap(&mut s_b2, bob_phone.device_id, false, i_b2.clone());

    let e_a2 = make_inbox_envelope(1, &alice_laptop, conv, epoch, msg_id, &body, w_a2);
    let e_b1 = make_inbox_envelope(2, &alice_laptop, conv, epoch, msg_id, &body, w_b1);
    let e_b2 = make_inbox_envelope(3, &alice_laptop, conv, epoch, msg_id, &body, w_b2);

    for (dev, init, env) in [
        (&mut alice_phone, &i_a2, &e_a2),
        (&mut bob_laptop, &i_b1, &e_b1),
        (&mut bob_phone, &i_b2, &e_b2),
    ] {
        let mut r_sess = accept_session(
            dev,
            init,
            alice_laptop.device_id,
            &alice_laptop.ik_sign_pub_b64(),
            &alice_laptop.ik_dh_pub_b64(),
            conv,
            epoch,
        )
        .unwrap();
        let got = decrypt_inbox_envelope(&mut r_sess, env, dev.device_id).unwrap();
        assert_eq!(got.body, "shared encrypted body!");
    }
}

#[test]
fn tamper_aad_body_hash_and_prekey_substitution_all_fail_safely() {
    let alice = DeviceSecrets::generate(ProfileName::parse("alice").unwrap(), 1).unwrap();
    let mut bob = DeviceSecrets::generate(ProfileName::parse("bob").unwrap(), 1).unwrap();
    let mut bad_bundle = bob.prekey_bundle(None);

    // Server substituting Bob's ML-KEM OPK must fail signature verification!
    let attacker = DeviceSecrets::generate(ProfileName::parse("eve").unwrap(), 1).unwrap();
    bad_bundle.one_time_prekeys[0].opk_pq_pub = attacker.prekey_bundle(None).one_time_prekeys[0].opk_pq_pub.clone();
    assert!(matches!(
        verify_prekey_bundle(&bad_bundle, Some(&bob.ik_sign_pub_b64())),
        Err(CryptoError::InvalidSignature(_))
    ));

    let conv = ConversationId::new_v4();
    let epoch = EpochId::new_v4();
    let (mut alice_sess, init) = initiate_session(&alice, &bob.prekey_bundle(None), &bob.ik_sign_pub_b64(), conv, epoch).unwrap();
    let valid1 = encrypt_one_to_one(&alice, &mut alice_sess, bob.device_id, false, conv, epoch, "first", Some(init.clone()));
    let valid2 = encrypt_one_to_one(&alice, &mut alice_sess, bob.device_id, false, conv, epoch, "second", None);

    let mut bob_sess = accept_session(
        &mut bob,
        &init,
        alice.device_id,
        &alice.ik_sign_pub_b64(),
        &alice.ik_dh_pub_b64(),
        conv,
        epoch,
    )
    .unwrap();
    assert_eq!(decrypt_inbox_envelope(&mut bob_sess, &valid1, bob.device_id).unwrap().body, "first");

    // 1. Tamper encrypted_body bytes -> BodyHashMismatch (session must stay intact!)
    let mut bad_body = valid2.clone();
    bad_body.encrypted_body = encoding::b64std_encode(b"tampered-body-bytes");
    assert!(matches!(
        decrypt_inbox_envelope(&mut bob_sess, &bad_body, bob.device_id),
        Err(CryptoError::BodyHashMismatch)
    ));

    // 2. Swap epoch (replay across relationship epoch) -> DecryptFailed
    let mut bad_epoch = valid2.clone();
    bad_epoch.epoch = EpochId::new_v4();
    assert!(matches!(
        decrypt_inbox_envelope(&mut bob_sess, &bad_epoch, bob.device_id),
        Err(CryptoError::DecryptFailed)
    ));

    // 3. Relabel kind text -> file -> DecryptFailed
    let mut bad_kind = valid2.clone();
    bad_kind.kind = MessageKind::File;
    assert!(matches!(
        decrypt_inbox_envelope(&mut bob_sess, &bad_kind, bob.device_id),
        Err(CryptoError::DecryptFailed)
    ));

    // 4. Genuine valid2 STILL decrypts after all 3 failed tampered deliveries!
    assert_eq!(decrypt_inbox_envelope(&mut bob_sess, &valid2, bob.device_id).unwrap().body, "second");
}

#[test]
fn forward_secrecy_and_state_persistence_across_restart() {
    let alice = DeviceSecrets::generate(ProfileName::parse("alice").unwrap(), 1).unwrap();
    let mut bob = DeviceSecrets::generate(ProfileName::parse("bob").unwrap(), 1).unwrap();
    let conv = ConversationId::new_v4();
    let epoch = EpochId::new_v4();

    let (mut alice_sess, init) = initiate_session(&alice, &bob.prekey_bundle(None), &bob.ik_sign_pub_b64(), conv, epoch).unwrap();
    let m1 = encrypt_one_to_one(&alice, &mut alice_sess, bob.device_id, false, conv, epoch, "secret-1", Some(init.clone()));
    let m2 = encrypt_one_to_one(&alice, &mut alice_sess, bob.device_id, false, conv, epoch, "secret-2", None);

    let mut bob_sess = accept_session(
        &mut bob,
        &init,
        alice.device_id,
        &alice.ik_sign_pub_b64(),
        &alice.ik_dh_pub_b64(),
        conv,
        epoch,
    )
    .unwrap();
    assert_eq!(decrypt_inbox_envelope(&mut bob_sess, &m1, bob.device_id).unwrap().body, "secret-1");
    assert_eq!(decrypt_inbox_envelope(&mut bob_sess, &m2, bob.device_id).unwrap().body, "secret-2");

    // Forward secrecy: Bob's current session state after decrypting m1 & m2 CANNOT decrypt m1 again!
    assert!(decrypt_inbox_envelope(&mut bob_sess, &m1, bob.device_id).is_err());

    // Simulate process restart via full JSON serialization of both ratchet sessions & device secrets.
    let alice_sess_json = serde_json::to_string(&alice_sess).unwrap();
    let bob_sess_json = serde_json::to_string(&bob_sess).unwrap();
    let alice_secrets_json = serde_json::to_string(&alice).unwrap();
    let bob_secrets_json = serde_json::to_string(&bob).unwrap();

    let mut alice_sess2: RatchetSession = serde_json::from_str(&alice_sess_json).unwrap();
    let mut bob_sess2: RatchetSession = serde_json::from_str(&bob_sess_json).unwrap();
    let alice2: DeviceSecrets = serde_json::from_str(&alice_secrets_json).unwrap();
    let bob2: DeviceSecrets = serde_json::from_str(&bob_secrets_json).unwrap();

    let reply = encrypt_one_to_one(&bob2, &mut bob_sess2, alice2.device_id, false, conv, epoch, "after-restart", None);
    assert_eq!(decrypt_inbox_envelope(&mut alice_sess2, &reply, alice2.device_id).unwrap().body, "after-restart");
}

#[test]
fn signed_device_and_group_rosters_block_rogue_server_injections() {
    let bob_p = ProfileName::parse("bob").unwrap();
    let b1 = DeviceSecrets::generate(bob_p.clone(), 0).unwrap();
    let b2 = DeviceSecrets::generate(bob_p.clone(), 0).unwrap();
    let evil = DeviceSecrets::generate(bob_p.clone(), 0).unwrap();

    // Safety fingerprint formatting check
    let fp = b1.safety_fingerprint();
    let blocks = format_safety_blocks(&fp);
    assert_eq!(blocks.split(' ').count(), 16);

    // Alice pinned B1 out-of-band.
    let mut alice_trusted_bob = BTreeMap::new();
    alice_trusted_bob.insert(b1.device_id, b1.roster_entry());

    // B1 signs roster_seq = 1 endorsing B1 + B2 -> accepted!
    let r1 = sign_device_roster(&b1, 1, vec![b1.roster_entry(), b2.roster_entry()], vec![]).unwrap();
    verify_device_roster_update(&bob_p, 0, &alice_trusted_bob, &r1).unwrap();

    // Update Alice's trusted map to [B1, B2].
    alice_trusted_bob.insert(b2.device_id, b2.roster_entry());

    // Rogue server tries to inject `evil` signed by `evil` itself -> REJECTED!
    let rogue = sign_device_roster(
        &evil,
        2,
        vec![b1.roster_entry(), b2.roster_entry(), evil.roster_entry()],
        vec![],
    )
    .unwrap();
    assert!(matches!(
        verify_device_roster_update(&bob_p, 1, &alice_trusted_bob, &rogue),
        Err(CryptoError::UntrustedRoster(_))
    ));

    // Non-monotonic seq replay -> REJECTED!
    assert!(matches!(
        verify_device_roster_update(&bob_p, 1, &alice_trusted_bob, &r1),
        Err(CryptoError::UntrustedRoster(_))
    ));

    // GroupRoster test: Alice (admin) creates 5-member group, then removes eve; non-admin Bob rejected.
    let alice = DeviceSecrets::generate(ProfileName::parse("alice").unwrap(), 0).unwrap();
    let charlie_p = ProfileName::parse("charlie").unwrap();
    let dave_p = ProfileName::parse("dave").unwrap();
    let eve_p = ProfileName::parse("eve").unwrap();
    let gid = ConversationId::new_v4();

    let mut trust_table = BTreeMap::new();
    trust_table.insert((alice.profile.clone(), alice.device_id), alice.ik_sign_pub_b64());
    trust_table.insert((b1.profile.clone(), b1.device_id), b1.ik_sign_pub_b64());
    let lookup = |p: &ProfileName, d: DeviceId| trust_table.get(&(p.clone(), d)).cloned();

    let g1 = sign_group_roster(
        &alice,
        gid,
        "Family".into(),
        1,
        vec![alice.profile.clone()],
        vec![alice.profile.clone(), bob_p.clone(), charlie_p.clone(), dave_p.clone(), eve_p],
    )
    .unwrap();
    verify_group_roster_update(None, &g1, lookup).unwrap();

    // Non-admin Bob tries to modify group -> REJECTED!
    let bad_g2 = sign_group_roster(
        &b1,
        gid,
        "Hijacked".into(),
        2,
        vec![bob_p.clone()],
        vec![bob_p.clone()],
    )
    .unwrap();
    assert!(matches!(
        verify_group_roster_update(Some(&g1), &bad_g2, lookup),
        Err(CryptoError::UntrustedRoster(_))
    ));

    // Admin Alice removes Eve at group_epoch = 2 -> ACCEPTED!
    let g2 = sign_group_roster(
        &alice,
        gid,
        "Family".into(),
        2,
        vec![alice.profile.clone()],
        vec![alice.profile.clone(), bob_p, charlie_p, dave_p],
    )
    .unwrap();
    verify_group_roster_update(Some(&g1), &g2, lookup).unwrap();
}

#[test]
fn tampered_first_message_does_not_burn_opk_and_spk_rotation_keeps_inflight_valid() {
    let alice = DeviceSecrets::generate(ProfileName::parse("alice").unwrap(), 1).unwrap();
    let mut bob = DeviceSecrets::generate(ProfileName::parse("bob").unwrap(), 1).unwrap();
    let bob_bundle = bob.prekey_bundle(None);
    let conv = ConversationId::new_v4();
    let epoch = EpochId::new_v4();

    // Alice encrypts offline using Bob's spk_id = 1 and opk_id = 1.
    let (mut alice_sess, init) = initiate_session(
        &alice,
        &bob_bundle,
        &bob.ik_sign_pub_b64(),
        conv,
        epoch,
    )
    .unwrap();
    let genuine = encrypt_one_to_one(
        &alice,
        &mut alice_sess,
        bob.device_id,
        false,
        conv,
        epoch,
        "arrived after SPK rotation",
        Some(init),
    );

    // Bob rotates his SPK to spk_id = 2 before receiving Alice's in-flight message!
    bob.rotate_signed_prekey().unwrap();
    assert_eq!(bob.spk_id, 2);

    // Attacker delivers a tampered copy of Alice's first message -> must fail AND NOT burn OPK!
    let mut tampered = genuine.clone();
    tampered.encrypted_body = encoding::b64std_encode(b"corrupted-by-rogue-server");
    assert!(accept_session_and_decrypt(
        &mut bob,
        &tampered,
        &alice.ik_sign_pub_b64(),
        &alice.ik_dh_pub_b64(),
    )
    .is_err());
    assert_eq!(bob.one_time_prekeys.len(), 1, "OPK must not be consumed on tampered envelope");

    // Genuine message still decrypts cleanly using retained previous SPK + unburned OPK!
    let (_bob_sess, frame) = accept_session_and_decrypt(
        &mut bob,
        &genuine,
        &alice.ik_sign_pub_b64(),
        &alice.ik_dh_pub_b64(),
    )
    .unwrap();
    assert_eq!(frame.body, "arrived after SPK rotation");
    assert!(bob.one_time_prekeys.is_empty(), "OPK is now consumed after authentication");
}

#[test]
fn staged_pqxdh_accept_incremental_opk_export_and_skipped_key_ttl() {
    let alice = DeviceSecrets::generate(ProfileName::parse("alice").unwrap(), 1).unwrap();
    let mut bob = DeviceSecrets::generate(ProfileName::parse("bob").unwrap(), 2).unwrap();

    // Incremental OPK export only emits OPKs above uploaded_up_to_opk_id.
    let (bundle1, wm1) = bob.prekey_bundle_new_opks(None);
    assert_eq!(bundle1.one_time_prekeys.len(), 2);
    assert_eq!(wm1, 2);
    bob.uploaded_up_to_opk_id = wm1;

    let (empty_bundle, wm_same) = bob.prekey_bundle_new_opks(None);
    assert!(empty_bundle.one_time_prekeys.is_empty());
    assert_eq!(wm_same, 2);

    bob.replenish_opks(3).unwrap();
    let (bundle2, wm2) = bob.prekey_bundle_new_opks(None);
    assert_eq!(bundle2.one_time_prekeys.len(), 3);
    assert_eq!(wm2, 5);
    assert!(bundle2.one_time_prekeys.iter().all(|o| o.opk_id > 2));

    // Staged PQXDH accept decrypts without mutating Bob's DeviceSecrets until caller commits!
    let conv = ConversationId::new_v4();
    let epoch = EpochId::new_v4();
    let (mut alice_sess, init) = initiate_session(
        &alice,
        &bundle1,
        &bob.ik_sign_pub_b64(),
        conv,
        epoch,
    )
    .unwrap();
    let m0 = encrypt_one_to_one(
        &alice,
        &mut alice_sess,
        bob.device_id,
        false,
        conv,
        epoch,
        "staged-0",
        Some(init),
    );
    let _m1 = encrypt_one_to_one(
        &alice,
        &mut alice_sess,
        bob.device_id,
        false,
        conv,
        epoch,
        "skipped-1",
        None,
    );
    let m2 = encrypt_one_to_one(
        &alice,
        &mut alice_sess,
        bob.device_id,
        false,
        conv,
        epoch,
        "after-skip-2",
        None,
    );

    let opk_count_before = bob.one_time_prekeys.len();
    let (mut bob_sess, frame0, consumed_opk) = accept_session_and_decrypt_staged(
        &bob,
        &m0,
        &alice.ik_sign_pub_b64(),
        &alice.ik_dh_pub_b64(),
    )
    .unwrap();
    assert_eq!(frame0.body, "staged-0");
    assert!(consumed_opk.is_some());
    assert_eq!(
        bob.one_time_prekeys.len(),
        opk_count_before,
        "staged accept must not mutate DeviceSecrets before commit"
    );
    assert!(bob.consume_opk(consumed_opk.unwrap()).is_ok());
    assert_eq!(bob.one_time_prekeys.len(), opk_count_before - 1);

    // Out-of-order m2 stores a skipped key for m1; pruning past MAX_SKIP_AGE_SECS removes it.
    assert_eq!(
        decrypt_inbox_envelope(&mut bob_sess, &m2, bob.device_id)
            .unwrap()
            .body,
        "after-skip-2"
    );
    assert_eq!(bob_sess.skipped_key_count(), 1);
    let future_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + MAX_SKIP_AGE_SECS
        + 10;
    assert_eq!(bob_sess.prune_skipped_keys(future_unix), 1);
    assert_eq!(bob_sess.skipped_key_count(), 0);
}

#[test]
fn oc_v1_pqxdh_hkdf_fixed_test_vector_matches_spec() {
    let dh1 = [0x11u8; 32];
    let dh2 = [0x22u8; 32];
    let dh3 = [0x33u8; 32];
    let dh4 = [0x44u8; 32];
    let pq_ss = [0x55u8; 32];
    let sender_device: DeviceId = "11111111-1111-4111-8111-111111111111".parse().unwrap();
    let recipient_device: DeviceId = "22222222-2222-4222-8222-222222222222".parse().unwrap();
    let sender_ik_dh = encoding::b64url_encode(&[0xaau8; 32]);
    let recipient_ik_dh = encoding::b64url_encode(&[0xbbu8; 32]);
    let conversation_id: ConversationId = "33333333-3333-4333-8333-333333333333".parse().unwrap();
    let epoch: EpochId = "44444444-4444-4444-8444-444444444444".parse().unwrap();

    let info = pqxdh_info_bytes(
        sender_device,
        recipient_device,
        &sender_ik_dh,
        &recipient_ik_dh,
        conversation_id,
        epoch,
    );
    let expected_info = concat!(
        r#"{"domain":"OC_v1_PQXDH","#,
        r#""sender_device":"11111111-1111-4111-8111-111111111111","#,
        r#""recipient_device":"22222222-2222-4222-8222-222222222222","#,
        r#""sender_ik_dh":"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo","#,
        r#""recipient_ik_dh":"u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s","#,
        r#""conversation_id":"33333333-3333-4333-8333-333333333333","#,
        r#""epoch":"44444444-4444-4444-8444-444444444444"}"#,
    );
    assert_eq!(std::str::from_utf8(&info).unwrap(), expected_info);
    assert_eq!(
        sha256_digest_hex(&info).as_str(),
        "27d85af11ce807ed8e8903baec9336f795b0ce20e69af73fa363f9515e947626"
    );

    // Independently verified against Python RFC 5869 HKDF-SHA256 implementation:
    let rk0_with_opk = derive_pqxdh_root_key(
        &dh1,
        &dh2,
        &dh3,
        Some(&dh4),
        &pq_ss,
        sender_device,
        recipient_device,
        &sender_ik_dh,
        &recipient_ik_dh,
        conversation_id,
        epoch,
    );
    let rk0_with_opk_hex: String = rk0_with_opk.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        rk0_with_opk_hex,
        "ee7e3a47a83b1fba0f72c3a4f618214aee818fb753727991c69c609d8bdb409e"
    );

    let rk0_no_opk = derive_pqxdh_root_key(
        &dh1,
        &dh2,
        &dh3,
        None,
        &pq_ss,
        sender_device,
        recipient_device,
        &sender_ik_dh,
        &recipient_ik_dh,
        conversation_id,
        epoch,
    );
    let rk0_no_opk_hex: String = rk0_no_opk.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        rk0_no_opk_hex,
        "14f32fb9e367ce46e8f1c3c1ca6e25191fa9b60d50acc92c5670406e18a313a4"
    );
}

#[test]
fn pbkdf2_hmac_sha256_vectors_and_encrypted_backup_blob_roundtrip() {
    // Standard PBKDF2-HMAC-SHA256 test vectors (password="password", salt="salt", dkLen=32).
    let mut dk1 = [0u8; 32];
    pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut dk1).unwrap();
    let dk1_hex: String = dk1.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        dk1_hex,
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );

    let mut dk2 = [0u8; 32];
    pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut dk2).unwrap();
    let dk2_hex: String = dk2.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        dk2_hex,
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
    );

    let mut dk4096 = [0u8; 32];
    pbkdf2_hmac_sha256(b"password", b"salt", 4096, &mut dk4096).unwrap();
    let dk4096_hex: String = dk4096.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        dk4096_hex,
        "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    );

    // Reject short passphrases on export.
    assert!(seal_backup_blob_with_iterations(b"secret", "short", 10_000).is_err());

    // Seal & open roundtrip.
    let payload = b"{\"schema_version\":1,\"messages\":[\"hello family\"]}";
    let sealed =
        seal_backup_blob_with_iterations(payload, "correct-horse-battery-staple", 10_000).unwrap();
    assert_eq!(&sealed[0..4], BACKUP_MAGIC);
    assert_eq!(sealed[4], BACKUP_VERSION);

    let opened = open_backup_blob(&sealed, "correct-horse-battery-staple").unwrap();
    assert_eq!(opened, payload);

    // Wrong passphrase fails authentication cleanly.
    assert!(open_backup_blob(&sealed, "wrong-passphrase-123").is_err());

    // Any tampered byte in AAD header (iterations, salt, nonce) or ciphertext fails cleanly!
    for idx in [5usize, 10, 42, BACKUP_HEADER_LEN, sealed.len() - 1] {
        let mut tampered = sealed.clone();
        tampered[idx] ^= 0x01;
        assert!(
            open_backup_blob(&tampered, "correct-horse-battery-staple").is_err(),
            "tampered byte at index {idx} must fail Poly1305 verification"
        );
    }
}
