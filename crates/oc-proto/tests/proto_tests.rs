use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use oc_proto::*;
use url::Url;

fn sample_pin() -> Sha256Hex {
    Sha256Hex::from_bytes(&[0xab; 32])
}

fn sample_code() -> String {
    URL_SAFE_NO_PAD.encode([0x42u8; 32])
}

#[test]
fn profile_and_address_validation_and_roundtrip() {
    let p = ProfileName::parse("alice_01-dev").unwrap();
    assert_eq!(p.as_str(), "alice_01-dev");

    for bad in ["", "Alice", "1bob", "-bob", "a b", "bob!", &"a".repeat(33)] {
        assert!(ProfileName::parse(bad).is_err(), "expected error for {bad:?}");
    }

    let local = Address::parse("bob").unwrap();
    assert_eq!(local.local_part().as_str(), "bob");
    assert_eq!(local.host(), None);
    assert_eq!(local.to_string(), "bob");

    let fed = Address::parse("john@john-vps.example.com").unwrap();
    assert_eq!(fed.local_part().as_str(), "john");
    assert_eq!(fed.host(), Some("john-vps.example.com"));
    let json = serde_json::to_string(&fed).unwrap();
    assert_eq!(json, "\"john@john-vps.example.com\"");
    let back: Address = serde_json::from_str(&json).unwrap();
    assert_eq!(back, fed);

    for bad in [
        "Bob@example.com",
        "bob@EXAMPLE.COM",
        "bob@a@b.com",
        "bob@-bad.com",
        "bob@bad..com",
        "bob@",
        "@example.com",
    ] {
        assert!(Address::parse(bad).is_err(), "expected invalid address for {bad:?}");
    }
}

#[test]
fn email_normalization_and_validation() {
    let e = EmailAddress::parse("Alice.Test+oc@Example.COM").unwrap();
    assert_eq!(e.as_str(), "alice.test+oc@example.com");

    for bad in ["not-an-email", "a@localhost", "a@b.1", "a b@example.com", "@example.com"] {
        assert!(EmailAddress::parse(bad).is_err(), "expected invalid email for {bad:?}");
    }
}

#[test]
fn enroll_uri_roundtrip_and_strict_pinning() {
    let origin = Url::parse("https://mailbox.tail1234.ts.net:8443").unwrap();
    let uri = EnrollUri::new(origin.clone(), sample_pin(), sample_code()).unwrap();
    let rendered = uri.to_uri_string();
    assert!(rendered.starts_with("oc-enroll://v1?"));

    let parsed = EnrollUri::parse(&rendered).unwrap();
    assert_eq!(parsed, uri);

    // Raw VPS IP without a domain must also work cleanly!
    let vps_uri = EnrollUri::new(
        Url::parse("https://203.0.113.10:8443").unwrap(),
        sample_pin(),
        sample_code(),
    )
    .unwrap();
    assert_eq!(EnrollUri::parse(&vps_uri.to_uri_string()).unwrap(), vps_uri);

    // Reject insecure http://, bad pin, short code, path on origin, unexpected param
    let bad_http = format!(
        "oc-enroll://v1?url=http%3A%2F%2F203.0.113.10%3A8443&pin=sha256:{}&code={}",
        sample_pin(),
        sample_code()
    );
    assert!(EnrollUri::parse(&bad_http).is_err());

    let bad_pin = format!(
        "oc-enroll://v1?url=https%3A%2F%2F203.0.113.10%3A8443&pin=sha256:deadbeef&code={}",
        sample_code()
    );
    assert!(EnrollUri::parse(&bad_pin).is_err());

    let bad_code = format!(
        "oc-enroll://v1?url=https%3A%2F%2F203.0.113.10%3A8443&pin=sha256:{}&code=short",
        sample_pin()
    );
    assert!(EnrollUri::parse(&bad_code).is_err());

    let bad_extra = format!("{rendered}&evil=1");
    assert!(EnrollUri::parse(&bad_extra).is_err());

    // Reject duplicate query parameters and unexpected URI components (port, userinfo, path, fragment).
    let dup_pin = format!("{rendered}&pin=sha256:{}", sample_pin());
    assert!(EnrollUri::parse(&dup_pin).is_err());
    let dup_code = format!("{rendered}&code={}", sample_code());
    assert!(EnrollUri::parse(&dup_code).is_err());
    let with_fragment = format!("{rendered}#frag");
    assert!(EnrollUri::parse(&with_fragment).is_err());
    let with_path = rendered.replace("oc-enroll://v1?", "oc-enroll://v1/extra?");
    assert!(EnrollUri::parse(&with_path).is_err());
    let with_port = rendered.replace("oc-enroll://v1?", "oc-enroll://v1:8443?");
    assert!(EnrollUri::parse(&with_port).is_err());

    // Phase 2A: public HTTPS WebPKI mode (`pin=webpki`) round-trips cleanly.
    let webpki_uri = EnrollUri::new_webpki(
        Url::parse("https://chat.example.com").unwrap(),
        sample_code(),
    )
    .unwrap();
    assert!(webpki_uri.is_webpki());
    let webpki_rendered = webpki_uri.to_uri_string();
    assert!(webpki_rendered.contains("pin=webpki"));
    let webpki_parsed = EnrollUri::parse(&webpki_rendered).unwrap();
    assert_eq!(webpki_parsed, webpki_uri);
    assert!(webpki_parsed.is_webpki());

    // Phase 2A: canonical HTTP request-proof signing bytes are deterministic and bind all fields.
    let dev = DeviceId::new_v4();
    let a = canonical_http_auth_bytes(dev, "POST", "/v1/invites/code", 1_800_000_000, "abc");
    let b = canonical_http_auth_bytes(dev, "POST", "/v1/invites/code", 1_800_000_000, "abc");
    let c = canonical_http_auth_bytes(dev, "POST", "/v1/invites/code", 1_800_000_001, "abc");
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn chat_text_validation_blocks_control_and_oversize() {
    assert!(validate_chat_text("Hello 🌍\nLine 2\tindented\r\n").is_ok());
    assert!(validate_chat_text(&"a".repeat(MAX_TEXT_BYTES)).is_ok());
    assert!(validate_chat_text("").is_err());
    assert!(validate_chat_text(&"a".repeat(MAX_TEXT_BYTES + 1)).is_err());
    assert!(validate_chat_text("hi\x00there").is_err());
    assert!(validate_chat_text("escape\x1b[31mred").is_err());
    assert!(validate_chat_text("del\x7fchar").is_err());
    assert!(validate_chat_text("c1\u{0085}ctrl").is_err());
}

#[test]
fn suite_id_rejects_unknown_versions() {
    assert_eq!(
        serde_json::from_str::<SuiteId>("1").unwrap(),
        SuiteId::HybridPqxdhDoubleRatchetV1
    );
    assert!(serde_json::from_str::<SuiteId>("0").is_err());
    assert!(serde_json::from_str::<SuiteId>("99").is_err());
}

#[test]
fn device_roster_validation_and_canonical_ordering() {
    let d1 = DeviceId::new_v4();
    let d2 = DeviceId::new_v4();
    let d3 = DeviceId::new_v4();

    let e1 = RosterDeviceEntry {
        device_id: d1,
        ik_sign_pub: "sig1".into(),
        ik_dh_pub: "dh1".into(),
    };
    let e2 = RosterDeviceEntry {
        device_id: d2,
        ik_sign_pub: "sig2".into(),
        ik_dh_pub: "dh2".into(),
    };

    let r_a = DeviceRoster {
        profile: ProfileName::parse("bob").unwrap(),
        roster_seq: 2,
        active_devices: vec![e1.clone(), e2.clone()],
        revoked_devices: vec![d3],
        signed_by: d1,
        signature: "ed25519sig".into(),
    };
    let r_b = DeviceRoster {
        active_devices: vec![e2, e1],
        ..r_a.clone()
    };
    assert!(r_a.validate_structure().is_ok());
    assert_eq!(r_a.canonical_signable_bytes(), r_b.canonical_signable_bytes());

    // Overlapping active & revoked must fail
    let mut bad = r_a.clone();
    bad.revoked_devices.push(d1);
    assert!(bad.validate_structure().is_err());

    // Zero seq must fail
    let mut bad_seq = r_a;
    bad_seq.roster_seq = 0;
    assert!(bad_seq.validate_structure().is_err());
}

#[test]
fn group_roster_validation_and_canonical_ordering() {
    let alice = ProfileName::parse("alice").unwrap();
    let bob = ProfileName::parse("bob").unwrap();
    let charlie = ProfileName::parse("charlie").unwrap();

    let g1 = GroupRoster {
        group_id: ConversationId::new_v4(),
        name: "Family".into(),
        group_epoch: 1,
        admins: vec![alice.clone()],
        members: vec![bob.clone(), alice.clone(), charlie.clone()],
        signed_by_profile: alice.clone(),
        signed_by_device: DeviceId::new_v4(),
        signature: "sig".into(),
    };
    let g2 = GroupRoster {
        members: vec![charlie, bob, alice],
        ..g1.clone()
    };
    assert!(g1.validate_structure().is_ok());
    assert_eq!(g1.canonical_signable_bytes(), g2.canonical_signable_bytes());

    // Admin not in members must fail
    let mut bad = g1.clone();
    bad.admins.push(ProfileName::parse("outsider").unwrap());
    assert!(bad.validate_structure().is_err());

    // Exceeding MAX_GROUP_MEMBERS must fail
    let mut huge = g1;
    huge.members = (0..=MAX_GROUP_MEMBERS)
        .map(|i| ProfileName::parse(format!("user{i}")).unwrap())
        .collect();
    huge.admins = vec![huge.members[0].clone()];
    assert!(huge.validate_structure().is_err());
}

#[test]
fn two_layer_aad_contexts_are_distinct_and_send_validation_works() {
    let conv = ConversationId::new_v4();
    let sender = Address::parse("alice").unwrap();
    let sender_dev = DeviceId::new_v4();
    let target_dev = DeviceId::new_v4();
    let msg_id = MessageId::new_v4();
    let epoch = EpochId::new_v4();
    let hdr = RatchetHeader {
        dh_pub: URL_SAFE_NO_PAD.encode([0x11u8; 32]),
        prev_chain_len: 0,
        msg_num: 1,
    };

    let body_aad = BodyAadContext::new(
        SuiteId::HybridPqxdhDoubleRatchetV1,
        conv,
        &sender,
        sender_dev,
        msg_id,
        epoch,
        MessageKind::Text,
        None,
    )
    .canonical_bytes();

    let wrap_aad = WrapperAadContext::new(
        SuiteId::HybridPqxdhDoubleRatchetV1,
        conv,
        &sender,
        sender_dev,
        target_dev,
        msg_id,
        epoch,
        MessageKind::Text,
        None,
        &hdr,
    )
    .canonical_bytes();

    assert_ne!(body_aad, wrap_aad);
    assert!(String::from_utf8(body_aad).unwrap().contains("OC-v1-BODY"));
    let wrap_str = String::from_utf8(wrap_aad).unwrap();
    assert!(wrap_str.contains("OC-v1-WRAP"));
    assert!(wrap_str.contains(&target_dev.to_string()));

    let req = SendMessageRequest {
        id: msg_id,
        suite_id: SuiteId::HybridPqxdhDoubleRatchetV1,
        conversation_id: conv,
        epoch,
        kind: MessageKind::Text,
        permit: None,
        blob_id: None,
        encrypted_body: STANDARD.encode(b"ciphertext-body"),
        body_hash: sample_pin(),
        wrapped_keys: vec![WrappedKeyEntry {
            target_device: target_dev,
            self_sync: false,
            ratchet_header: hdr,
            pqxdh_init: None,
            ciphertext: STANDARD.encode([0x22u8; WRAPPED_KEY_CT_BYTES]),
        }],
    };
    assert!(req.validate().is_ok());

    // Invalid dh_pub byte length must fail
    let mut bad_dh = req.clone();
    bad_dh.wrapped_keys[0].ratchet_header.dh_pub = URL_SAFE_NO_PAD.encode([0x11u8; 16]);
    assert!(bad_dh.validate().is_err());

    // Invalid wrapped_key ciphertext length must fail
    let mut bad_wrap = req.clone();
    bad_wrap.wrapped_keys[0].ciphertext = STANDARD.encode([0x22u8; 40]);
    assert!(bad_wrap.validate().is_err());

    // Invalid pq_ciphertext length in pqxdh_init must fail
    let mut bad_pq = req.clone();
    bad_pq.wrapped_keys[0].pqxdh_init = Some(PqxdhInitHeader {
        sender_ik_sign_pub: URL_SAFE_NO_PAD.encode([0x11u8; 32]),
        sender_ik_dh_pub: URL_SAFE_NO_PAD.encode([0x22u8; 32]),
        sender_ek_dh_pub: URL_SAFE_NO_PAD.encode([0x33u8; 32]),
        pq_ciphertext: URL_SAFE_NO_PAD.encode([0x44u8; 64]),
        spk_id: 1,
        opk_id: None,
    });
    assert!(bad_pq.validate().is_err());

    // Exact valid ML-KEM-768 pq_ciphertext (1088 bytes) passes
    let mut ok_pq = req.clone();
    ok_pq.wrapped_keys[0].pqxdh_init = Some(PqxdhInitHeader {
        sender_ik_sign_pub: URL_SAFE_NO_PAD.encode([0x11u8; 32]),
        sender_ik_dh_pub: URL_SAFE_NO_PAD.encode([0x22u8; 32]),
        sender_ek_dh_pub: URL_SAFE_NO_PAD.encode([0x33u8; 32]),
        pq_ciphertext: URL_SAFE_NO_PAD.encode([0x44u8; ML_KEM_768_CT_BYTES]),
        spk_id: 1,
        opk_id: Some(7),
    });
    assert!(ok_pq.validate().is_ok());

    // PlaintextFrame::validate rejects control characters even on non-Text frames
    let bad_frame = PlaintextFrame {
        v: 1,
        sent_at_ms: 1_796_574_000_000,
        kind: MessageKind::File,
        body: "evil\x1b[31m".into(),
        reply_to: None,
    };
    assert!(bad_frame.validate().is_err());

    // Text message with permit must fail
    let mut bad_text = req.clone();
    bad_text.permit = Some(PermitId::new_v4());
    assert!(bad_text.validate().is_err());

    // File message without permit must fail
    let mut bad_file = req.clone();
    bad_file.kind = MessageKind::File;
    assert!(bad_file.validate().is_err());

    // Duplicate target device must fail
    let mut dup = req;
    let clone_entry = dup.wrapped_keys[0].clone();
    dup.wrapped_keys.push(clone_entry);
    assert!(dup.validate().is_err());
}

#[test]
fn ipc_and_server_stream_roundtrip() {
    let req = IpcRequest::new(
        7,
        IpcCommand::SetContactEmail {
            peer: ProfileName::parse("bob").unwrap(),
            email: EmailAddress::parse("bob@example.com").unwrap(),
        },
    );
    let line = serde_json::to_string(&req).unwrap();
    assert!(line.contains("\"cmd\":\"set_contact_email\""));
    let back: IpcRequest = serde_json::from_str(&line).unwrap();
    assert_eq!(back, req);

    let ev = IpcEvent::MessageStatus {
        mailbox_id: None,
        conversation_id: ConversationId::new_v4(),
        id: MessageId::new_v4(),
        status: DeliveryStatus::Expired,
    };
    let ev_line = serde_json::to_string(&ev).unwrap();
    assert!(ev_line.contains("\"event\":\"message_status\""));
    assert!(ev_line.contains("\"status\":\"expired\""));
    assert_eq!(serde_json::from_str::<IpcEvent>(&ev_line).unwrap(), ev);

    let srv_ev = ServerStreamEvent::Receipt {
        id: MessageId::new_v4(),
        status: DeliveryStatus::Delivered,
    };
    let srv_json = serde_json::to_string(&srv_ev).unwrap();
    assert_eq!(
        serde_json::from_str::<ServerStreamEvent>(&srv_json).unwrap(),
        srv_ev
    );
}

#[test]
fn phase_2c_media_filename_sanitization_and_attachment_meta_validation() {
    for evil in [
        "",
        ".bashrc",
        "../../.bashrc",
        "dir/file.png",
        "dir\\file.png",
        "foo..bar.png",
        "bad\x1bname.txt",
        &"a".repeat(MAX_MEDIA_FILENAME_BYTES + 1),
    ] {
        assert!(
            validate_media_filename(evil).is_err(),
            "expected invalid filename for {evil:?}"
        );
    }
    assert!(validate_media_filename("sunset_2026.jpg").is_ok());
    assert_eq!(sanitize_media_filename("../../.bashrc"), "bashrc");
    assert_eq!(sanitize_media_filename(".."), "attachment.bin");
    assert_eq!(sanitize_media_filename("vacation/photo.jpg"), "photo.jpg");

    let meta = MediaAttachmentMeta {
        blob_id: BlobId::new_v4(),
        blob_key: URL_SAFE_NO_PAD.encode([0x33u8; 32]),
        blob_sha256: sample_pin(),
        filename: "voice.ogg".into(),
        mime_type: "audio/ogg".into(),
        size_bytes: 12_345,
        duration_ms: Some(4200),
        caption: Some("Quick voice note".into()),
    };
    let frame = PlaintextFrame::media(MessageKind::Voice, 1_800_000_000_000, &meta, None).unwrap();
    assert!(frame.validate().is_ok());
    assert_eq!(frame.parse_media().unwrap(), Some(meta));
}

fn build_ogg_page_granule(flags: u8, granule: u64, serial: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 255);
    let mut page = Vec::with_capacity(28 + payload.len());
    page.extend_from_slice(b"OggS");
    page.push(0); // version 0
    page.push(flags);
    page.extend_from_slice(&granule.to_le_bytes()); // granule position
    page.extend_from_slice(&serial.to_le_bytes());
    page.extend_from_slice(&seq.to_le_bytes());
    page.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder
    page.push(1); // 1 segment
    page.push(payload.len() as u8);
    page.extend_from_slice(payload);
    let crc = ogg_page_crc32(&page);
    page[22..26].copy_from_slice(&crc.to_le_bytes());
    page
}

fn build_ogg_page(flags: u8, serial: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
    build_ogg_page_granule(flags, 0, serial, seq, payload)
}

fn build_valid_ogg_opus_stream() -> Vec<u8> {
    let mut head = Vec::new();
    head.extend_from_slice(b"OpusHead");
    head.push(1); // version = 1
    head.push(1); // channels = 1
    head.extend_from_slice(&312u16.to_le_bytes()); // pre-skip
    head.extend_from_slice(&48_000u32.to_le_bytes()); // sample rate
    head.extend_from_slice(&0u16.to_le_bytes()); // gain
    head.push(0); // mapping family 0

    let mut tags = Vec::new();
    tags.extend_from_slice(b"OpusTags");
    tags.extend_from_slice(&4u32.to_le_bytes());
    tags.extend_from_slice(b"test");
    tags.extend_from_slice(&0u32.to_le_bytes()); // 0 user comments

    let audio = [0xF8u8, 0xFF, 0xFE]; // valid 3-byte RFC 6716 CELT 20ms mono Opus silence frame

    let mut stream = Vec::new();
    stream.extend_from_slice(&build_ogg_page_granule(0x02, 0, 42, 0, &head)); // BOS
    stream.extend_from_slice(&build_ogg_page_granule(0x00, 0, 42, 1, &tags)); // OpusTags
    stream.extend_from_slice(&build_ogg_page_granule(0x04, 1272, 42, 2, &audio)); // EOS
    stream
}

#[test]
fn validate_ogg_opus_bytes_enforces_rfc7845_header() {
    let valid = build_valid_ogg_opus_stream();
    assert!(validate_ogg_opus_bytes(&valid).is_ok());

    // Disguised shell script, PNG, truncated stream, and header-only fake must fail!
    assert!(validate_ogg_opus_bytes(b"#!/bin/sh\nrm -rf /\n").is_err());
    assert!(
        validate_ogg_opus_bytes(b"\x89PNG\r\n\x1a\n0000000000000000000000000000000000000000")
            .is_err()
    );
    assert!(validate_ogg_opus_bytes(&valid[..30]).is_err());
    assert!(
        validate_ogg_opus_bytes(b"OggS\x00\x02OpusHead-fake-short-placeholder-bytes-000000000000000")
            .is_err()
    );

    // P1 #4: Polyglot attack — valid Ogg Opus header/stream with trailing non-Ogg bytes MUST FAIL!
    let mut with_trailing = valid.clone();
    with_trailing.extend_from_slice(b"#!/bin/sh\necho smuggled-payload\n");
    assert!(
        validate_ogg_opus_bytes(&with_trailing).is_err(),
        "trailing junk after EOS must be rejected"
    );

    // Corrupted Ogg CRC-32 anywhere in the stream MUST FAIL!
    let mut bad_crc = valid.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0x01;
    assert!(
        validate_ogg_opus_bytes(&bad_crc).is_err(),
        "bit flip breaking Ogg CRC-32 must be rejected"
    );

    // Header-only (missing OpusTags and EOS) MUST FAIL!
    let head_only = build_ogg_page(0x02, 42, 0, &valid[28..47]);
    assert!(
        validate_ogg_opus_bytes(&head_only).is_err(),
        "header-only Ogg page without OpusTags & EOS must be rejected"
    );

    // Missing EOS flag MUST FAIL!
    let mut no_eos = Vec::new();
    no_eos.extend_from_slice(&build_ogg_page(0x02, 42, 0, &valid[28..47]));
    let mut tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00".to_vec();
    no_eos.extend_from_slice(&build_ogg_page(0x00, 42, 1, &tags));
    assert!(
        validate_ogg_opus_bytes(&no_eos).is_err(),
        "stream missing EOS terminator must be rejected"
    );

    // Chained extra BOS bitstream MUST FAIL!
    let mut chained = valid.clone();
    chained.extend_from_slice(&valid);
    assert!(validate_ogg_opus_bytes(&chained).is_err());

    // Zero channels or bad major version in OpusHead MUST FAIL!
    let mut bad_head = valid[28..47].to_vec();
    bad_head[9] = 0; // channels = 0
    let mut bad_ch_stream = build_ogg_page(0x02, 42, 0, &bad_head);
    bad_ch_stream.extend_from_slice(&build_ogg_page(0x04, 42, 1, &tags));
    assert!(validate_ogg_opus_bytes(&bad_ch_stream).is_err());

    // Non-Opus (Vorbis) MUST FAIL!
    tags[0..8].copy_from_slice(b"\x01vorbis\x00");
    let mut vorbis_stream = build_ogg_page(0x02, 42, 0, &tags);
    vorbis_stream.extend_from_slice(&build_ogg_page(0x04, 42, 1, &tags));
    assert!(validate_ogg_opus_bytes(&vorbis_stream).is_err());

    // Header-only (OpusHead + OpusTags with zero audio packets) MUST FAIL!
    let mut head = Vec::new();
    head.extend_from_slice(b"OpusHead");
    head.extend_from_slice(&[1, 1, 56, 1, 0x80, 0xBB, 0, 0, 0, 0, 0]);
    let clean_tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00";
    let no_audio = [
        build_ogg_page_granule(0x02, 0, 9, 0, &head),
        build_ogg_page_granule(0x04, 0, 9, 1, clean_tags),
    ]
    .concat();
    assert!(validate_ogg_opus_bytes(&no_audio).is_err());

    // Invalid Opus code-3 packet (non-zero padding bytes) inside valid Ogg MUST FAIL!
    let bad_opus_pkt = [0xFFu8, 0x41, 0x02, 0x11, 0x22, 0x99];
    let bad_audio = [
        build_ogg_page_granule(0x02, 0, 9, 0, &head),
        build_ogg_page_granule(0x00, 0, 9, 1, clean_tags),
        build_ogg_page_granule(0x04, 1272, 9, 2, &bad_opus_pkt),
    ]
    .concat();
    assert!(validate_ogg_opus_bytes(&bad_audio).is_err());

    // Smuggled trailing payload inside OpusTags MUST FAIL!
    let smuggled_tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00#!/bin/sh\necho smuggled";
    let smuggled = [
        build_ogg_page_granule(0x02, 0, 9, 0, &head),
        build_ogg_page_granule(0x00, 0, 9, 1, smuggled_tags),
        build_ogg_page_granule(0x04, 1272, 9, 2, &[0xF8, 0xFF, 0xFE]),
    ]
    .concat();
    assert!(validate_ogg_opus_bytes(&smuggled).is_err());
}
