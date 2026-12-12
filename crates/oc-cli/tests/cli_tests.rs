use std::path::Path;

use oc_cli::invite_compose::{
    ComposeOutcome, handoff_invite, handoff_mailto_draft, mailto_uri, mailto_uri_parts,
    parse_invite_eml,
};
use oc_cli::systemd::{render_daemon_unit, render_server_unit};
use oc_cli::tui::{ComposerAction, FocusPane, TuiState, resolve_unique_conversation};
use oc_proto::*;

#[test]
fn tui_type_to_filter_picker_slash_commands_and_live_events() {
    let mut state = TuiState::new();
    let bob_cid = ConversationId::new_v4();
    let sister_cid = ConversationId::new_v4();

    state.conversations = vec![
        ConversationView {
            mailbox_id: MailboxId::primary(),
            conversation_id: bob_cid,
            kind: ConversationKind::Dm,
            title: "bob".into(),
            members: vec![Address::parse("alice").unwrap(), Address::parse("bob").unwrap()],
            email: Some(EmailAddress::parse("bob@example.com").unwrap()),
            active: true,
            verified: true,
            unread_count: 2,
            last_message_preview: Some("Hey!".into()),
            last_event_at_ms: Some(1_796_574_000_000),
        },
        ConversationView {
            mailbox_id: MailboxId::primary(),
            conversation_id: sister_cid,
            kind: ConversationKind::Dm,
            title: "sister".into(),
            members: vec![
                Address::parse("alice").unwrap(),
                Address::parse("sister").unwrap(),
            ],
            email: None,
            active: true,
            verified: true,
            unread_count: 0,
            last_message_preview: None,
            last_event_at_ms: None,
        },
    ];

    // Live type-to-filter by handle prefix & by contact email.
    state.filter = "sis".into();
    assert_eq!(state.filtered_conversations().len(), 1);
    assert_eq!(state.filtered_conversations()[0].conversation_id, sister_cid);

    state.filter = "bob@example".into();
    assert_eq!(state.filtered_conversations().len(), 1);
    assert_eq!(state.filtered_conversations()[0].conversation_id, bob_cid);

    // Direct jump (`oc bob`) selects bob & focuses Composer.
    assert_eq!(state.select_by_target("bob"), Some(bob_cid));
    assert_eq!(state.focus, FocusPane::Composer);

    // Plain message -> SendText
    assert_eq!(
        state.parse_composer_action("Hello Bob!").unwrap(),
        ComposerAction::Ipc(IpcCommand::SendText {
            conversation_id: bob_cid,
            text: "Hello Bob!".into(),
            reply_to: None,
        })
    );

    // `/invite` without arg uses Bob's saved contact email!
    assert_eq!(
        state.parse_composer_action("/invite").unwrap(),
        ComposerAction::Ipc(IpcCommand::InviteEmail {
            email: EmailAddress::parse("bob@example.com").unwrap(),
        })
    );

    // `/accept <token>` and `/invite-code`
    assert_eq!(
        state.parse_composer_action("/invite-code").unwrap(),
        ComposerAction::Ipc(IpcCommand::IssueInviteCode)
    );
    assert_eq!(
        state.parse_composer_action("/accept tok123").unwrap(),
        ComposerAction::Ipc(IpcCommand::AcceptInvite {
            token: "tok123".into(),
        })
    );

    // `/quit`
    assert_eq!(
        state.parse_composer_action("/quit").unwrap(),
        ComposerAction::Quit
    );

    // Live events update messages, statuses, and DeviceAlert banner!
    let mid = MessageId::new_v4();
    state.apply_event(IpcEvent::MessageReceived {
        mailbox_id: None,
        conversation_id: bob_cid,
        message: MessageView {
            seq: 1,
            id: mid,
            conversation_id: bob_cid,
            sender: Address::parse("alice").unwrap(),
            outgoing: true,
            kind: MessageKind::Text,
            body: "Hello Bob!".into(),
            status: DeliveryStatus::Queued,
            timestamp_ms: 1_796_574_001_000,
            reply_to: None,
        },
    });
    assert_eq!(state.messages.len(), 1);
    assert_eq!(state.messages[0].status, DeliveryStatus::Queued);

    state.apply_event(IpcEvent::MessageStatus {
        mailbox_id: None,
        conversation_id: bob_cid,
        id: mid,
        status: DeliveryStatus::Delivered,
    });
    assert_eq!(state.messages[0].status, DeliveryStatus::Delivered);

    state.apply_event(IpcEvent::DeviceAlert {
        peer: ProfileName::parse("bob").unwrap(),
        reason: "unverified_new_device".into(),
        device_id: DeviceId::new_v4(),
        fingerprint: Sha256Hex::from_bytes(&[0x55; 32]),
    });
    assert!(state.notice.as_deref().unwrap().contains("unverified_new_device"));
}

#[test]
fn invite_eml_parsing_and_overlook_optional_handoff() {
    let token = "A".repeat(43);
    let raw = format!(
        "From: host@example.test\r\n\
         To: bob@example.test\r\n\
         Subject: OC contact invitation\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n\
         alice invites you to chat.\r\n\r\n\
         /accept {token}\r\n"
    );

    let parsed = parse_invite_eml(&raw).unwrap();
    assert_eq!(parsed.from.as_str(), "host@example.test");
    assert_eq!(parsed.to.as_str(), "bob@example.test");
    assert_eq!(parsed.token, token);

    let uri = mailto_uri(&parsed);
    assert!(uri.starts_with("mailto:bob@example.test?subject=OC%20contact%20invitation"));
    assert_eq!(handoff_invite(&parsed, true), ComposeOutcome::PrintedOnly);

    // Reject missing token and oversized email.
    let missing = "From: a@b.co\nTo: c@d.co\nSubject: Hi\n\nno token here\n";
    assert!(parse_invite_eml(missing).is_err());
    assert!(parse_invite_eml(&"x".repeat(9000)).is_err());
}

#[test]
fn systemd_unit_rendering_includes_security_hardening() {
    let srv = render_server_unit(
        Path::new("/usr/local/bin/oc-server"),
        Path::new("/home/alice/.local/state/oc-server"),
        "100.64.0.1:8443",
        Some("tailscale0"),
        Some("mailbox.tail1234.ts.net"),
    );
    assert!(srv.contains(
        "ExecStart=\"/usr/local/bin/oc-server\" --state \"/home/alice/.local/state/oc-server\" serve --bind \"100.64.0.1:8443\" --interface \"tailscale0\" --dns-name \"mailbox.tail1234.ts.net\""
    ));
    assert!(srv.contains("UMask=0077"));
    assert!(srv.contains("NoNewPrivileges=yes"));
    assert!(!srv.contains("network-online.target"));
    assert!(!srv.contains("ProtectSystem="));

    let daemon = render_daemon_unit(
        Path::new("/usr/local/bin/ocd"),
        Path::new("/home/alice/.local/state/oc"),
        true,
    );
    assert!(daemon.contains(
        "ExecStart=\"/usr/local/bin/ocd\" --state \"/home/alice/.local/state/oc\" --file-keystore"
    ));
    assert!(daemon.contains("UMask=0077"));
    assert!(!daemon.contains("PrivateTmp="));
}

#[test]
fn pre_1f_tui_empty_composer_verify_group_guard_and_active_dm_preference() {
    // 1. Fresh account with 0 conversations can enter Composer and run /accept or /help!
    let mut empty = TuiState::new();
    assert!(empty.conversations.is_empty());
    empty.enter_composer();
    assert_eq!(empty.focus, FocusPane::Composer);
    assert_eq!(
        empty.parse_composer_action("/accept fresh_token").unwrap(),
        ComposerAction::Ipc(IpcCommand::AcceptInvite {
            token: "fresh_token".into(),
        })
    );

    // 2. Active conversation preference & lowercase group guard on /email + /verify!
    let mut state = TuiState::new();
    let old_dm = ConversationId::new_v4();
    let active_dm = ConversationId::new_v4();
    let grp_id = ConversationId::new_v4();

    state.conversations = vec![
        ConversationView {
            mailbox_id: MailboxId::primary(),
            conversation_id: old_dm,
            kind: ConversationKind::Dm,
            title: "bob".into(),
            members: vec![Address::parse("alice").unwrap(), Address::parse("bob").unwrap()],
            email: None,
            active: false,
            verified: true,
            unread_count: 0,
            last_message_preview: None,
            last_event_at_ms: None,
        },
        ConversationView {
            mailbox_id: MailboxId::primary(),
            conversation_id: active_dm,
            kind: ConversationKind::Dm,
            title: "bob".into(),
            members: vec![Address::parse("alice").unwrap(), Address::parse("bob").unwrap()],
            email: None,
            active: true,
            verified: true,
            unread_count: 0,
            last_message_preview: None,
            last_event_at_ms: None,
        },
        ConversationView {
            mailbox_id: MailboxId::primary(),
            conversation_id: grp_id,
            kind: ConversationKind::Group,
            title: "family".into(), // lowercase, looks like a valid ProfileName!
            members: vec![Address::parse("alice").unwrap(), Address::parse("bob").unwrap()],
            email: None,
            active: true,
            verified: true,
            unread_count: 0,
            last_message_preview: None,
            last_event_at_ms: None,
        },
    ];

    // select_by_target("bob") must pick the ACTIVE DM, not the inactive old one!
    assert_eq!(state.select_by_target("bob"), Some(active_dm));

    // `/verify` with no arg lists devices for active DM peer `bob`
    assert_eq!(
        state.parse_composer_action("/verify").unwrap(),
        ComposerAction::Ipc(IpcCommand::ListPeerDevices {
            peer: ProfileName::parse("bob").unwrap(),
        })
    );
    let dev = DeviceId::new_v4();
    assert_eq!(
        state
            .parse_composer_action(&format!("/verify bob {dev}"))
            .unwrap(),
        ComposerAction::Ipc(IpcCommand::VerifyDevice {
            peer: ProfileName::parse("bob").unwrap(),
            device_id: dev,
            expected_fingerprint: None,
        })
    );
    // Prefix & #index selectors parse into VerifyPrefix and resolve unambiguously!
    assert_eq!(
        state.parse_composer_action("/verify bob #1").unwrap(),
        ComposerAction::VerifyPrefix {
            peer: ProfileName::parse("bob").unwrap(),
            selector: "#1".into(),
        }
    );
    let dev_a: DeviceId = "aaaa1111-1111-4111-8111-111111111111".parse().unwrap();
    let dev_b: DeviceId = "aaaa2222-2222-4222-8222-222222222222".parse().unwrap();
    let peer_devs = vec![
        PeerDeviceStatus {
            device_id: dev_a,
            fingerprint: Sha256Hex::from_bytes(&[0x11; 32]),
            trusted: true,
            alert_reason: None,
        },
        PeerDeviceStatus {
            device_id: dev_b,
            fingerprint: Sha256Hex::from_bytes(&[0x22; 32]),
            trusted: false,
            alert_reason: Some("unverified_new_device".into()),
        },
    ];
    assert_eq!(
        TuiState::resolve_verify_selector(&peer_devs, "#2").unwrap().device_id,
        dev_b
    );
    assert_eq!(
        TuiState::resolve_verify_selector(&peer_devs, "aaaa1111").unwrap().device_id,
        dev_a
    );
    // Ambiguous prefix "aaaa" must be rejected!
    assert!(TuiState::resolve_verify_selector(&peer_devs, "aaaa").is_err());
    // Out-of-range index must be rejected!
    assert!(TuiState::resolve_verify_selector(&peer_devs, "#3").is_err());

    // Incoming message while viewing active_dm in Composer returns Some(active_dm) for MarkRead!
    let mark = state.apply_event(IpcEvent::MessageReceived {
        mailbox_id: None,
        conversation_id: active_dm,
        message: MessageView {
            seq: 2,
            id: MessageId::new_v4(),
            conversation_id: active_dm,
            sender: Address::parse("bob").unwrap(),
            outgoing: false,
            kind: MessageKind::Text,
            body: "live ping".into(),
            status: DeliveryStatus::Delivered,
            timestamp_ms: 1_796_574_999_000,
            reply_to: None,
        },
    });
    assert_eq!(mark, Some(active_dm));

    // Switching to lowercase group "family": `/email` and `/approve` (without arg) must reject group!
    assert_eq!(state.select_by_target("family"), Some(grp_id));
    assert!(state.parse_composer_action("/email fam@example.com").is_err());
    assert!(state.parse_composer_action("/verify").is_err());

    // Phase 1G group slash commands: `/group create`, `/group add`, `/group remove`, `/group info`!
    assert_eq!(
        state
            .parse_composer_action("/group create Squad bob charlie")
            .unwrap(),
        ComposerAction::Ipc(IpcCommand::CreateGroup {
            name: "Squad".into(),
            members: vec![
                ProfileName::parse("bob").unwrap(),
                ProfileName::parse("charlie").unwrap(),
            ],
        })
    );
    assert_eq!(
        state.parse_composer_action("/group add dave").unwrap(),
        ComposerAction::Ipc(IpcCommand::AddGroupMember {
            group_id: grp_id,
            member: ProfileName::parse("dave").unwrap(),
        })
    );
    assert_eq!(
        state.parse_composer_action("/group remove bob").unwrap(),
        ComposerAction::Ipc(IpcCommand::RemoveGroupMember {
            group_id: grp_id,
            member: ProfileName::parse("bob").unwrap(),
        })
    );
    assert!(matches!(
        state.parse_composer_action("/group info").unwrap(),
        ComposerAction::Notice(ref s) if s.contains("family") && s.contains("2 members")
    ));

    // Phase 2B `/mailbox <id>` switching
    assert_eq!(
        state.parse_composer_action("/mailbox work").unwrap(),
        ComposerAction::SetMailbox(MailboxId::parse("work").unwrap())
    );

    // Phase 2C `/permit`, `/send-file`, `/send-voice`, `/save`
    assert_eq!(
        state.parse_composer_action("/permit grant bob online").unwrap(),
        ComposerAction::Ipc(IpcCommand::GrantMediaPermit {
            sender: ProfileName::parse("bob").unwrap(),
            allow_file: true,
            allow_voice: true,
            online_only: true,
            max_bytes: None,
        })
    );
    assert_eq!(
        state.parse_composer_action("/permit revoke bob").unwrap(),
        ComposerAction::Ipc(IpcCommand::RevokeMediaPermit {
            sender: ProfileName::parse("bob").unwrap(),
        })
    );
    let save_id = MessageId::new_v4();
    assert_eq!(
        state
            .parse_composer_action(&format!("/save {save_id}"))
            .unwrap(),
        ComposerAction::Ipc(IpcCommand::DownloadMedia {
            message_id: save_id,
            output_dir: None,
        })
    );
}

#[test]
fn phase_2_review_regressions_ambiguous_recipient_email_draft_and_tui_save() {
    // 1. P1 #2: Ambiguous recipient across two mailboxes (`primary` and `work`) must be refused
    //    unless explicitly qualified with `--mailbox <id>`!
    let primary_mb = MailboxId::primary();
    let work_mb = MailboxId::parse("work").unwrap();
    let bob_primary_cid = ConversationId::new_v4();
    let bob_work_cid = ConversationId::new_v4();

    let convs = vec![
        ConversationView {
            mailbox_id: primary_mb.clone(),
            conversation_id: bob_primary_cid,
            kind: ConversationKind::Dm,
            title: "bob".into(),
            members: vec![Address::parse("alice").unwrap(), Address::parse("bob").unwrap()],
            email: None,
            active: true,
            verified: true,
            unread_count: 0,
            last_message_preview: Some("home msg".into()),
            last_event_at_ms: Some(1_000),
        },
        ConversationView {
            mailbox_id: work_mb.clone(),
            conversation_id: bob_work_cid,
            kind: ConversationKind::Dm,
            title: "bob".into(),
            members: vec![Address::parse("alice").unwrap(), Address::parse("bob").unwrap()],
            email: None,
            active: true,
            verified: true,
            unread_count: 0,
            last_message_preview: Some("work msg (more recent!)".into()),
            last_event_at_ms: Some(9_999),
        },
    ];

    let ambig_err = resolve_unique_conversation(&convs, "bob", None, true)
        .unwrap_err()
        .to_string();
    assert!(
        ambig_err.to_ascii_lowercase().contains("ambiguous")
            && ambig_err.contains("primary")
            && ambig_err.contains("work"),
        "expected explicit ambiguity error listing both mailboxes, got: {ambig_err}"
    );
    assert_eq!(
        resolve_unique_conversation(&convs, "bob", Some(&primary_mb), true)
            .unwrap()
            .conversation_id,
        bob_primary_cid
    );
    assert_eq!(
        resolve_unique_conversation(&convs, "bob", Some(&work_mb), true)
            .unwrap()
            .conversation_id,
        bob_work_cid
    );

    // 2. Sister-test #1: `invite-code --email <addr>` draft handoff works WITHOUT `noreply@localhost`!
    let to = EmailAddress::parse("sister@example.com").unwrap();
    let uri = mailto_uri_parts(&to, "OC invite", "/accept abc123");
    assert!(uri.starts_with("mailto:sister@example.com?subject=OC%20invite"));
    assert!(!uri.contains("noreply@localhost"));
    assert_eq!(
        handoff_mailto_draft(&to, "OC invite", "/accept abc123", true),
        ComposeOutcome::PrintedOnly
    );

    // 3. Sister-test #2: TUI `/save` works with no argument (latest media) AND with short 8-hex prefix!
    let mut state = TuiState::new();
    state.conversations = convs;
    state.active_mailbox = Some(primary_mb.clone());
    state.active_conversation = Some(bob_primary_cid);
    let media_id_1: MessageId = "1111aaaa-1111-4111-8111-111111111111".parse().unwrap();
    let media_id_2: MessageId = "2222bbbb-2222-4222-8222-222222222222".parse().unwrap();
    state.messages = vec![
        MessageView {
            seq: 1,
            id: media_id_1,
            conversation_id: bob_primary_cid,
            sender: Address::parse("bob").unwrap(),
            outgoing: false,
            kind: MessageKind::File,
            body: "[Photo: pic1.jpg (1024 B)]".into(),
            status: DeliveryStatus::Delivered,
            timestamp_ms: 1_000,
            reply_to: None,
        },
        MessageView {
            seq: 2,
            id: media_id_2,
            conversation_id: bob_primary_cid,
            sender: Address::parse("bob").unwrap(),
            outgoing: false,
            kind: MessageKind::Voice,
            body: "[Voice: note.ogg (2048 B)]".into(),
            status: DeliveryStatus::Delivered,
            timestamp_ms: 2_000,
            reply_to: None,
        },
    ];

    // `/save` with no args picks the latest media message (media_id_2)!
    assert_eq!(
        state.parse_composer_action("/save").unwrap(),
        ComposerAction::Ipc(IpcCommand::DownloadMedia {
            message_id: media_id_2,
            output_dir: None,
        })
    );
    // `/save 1111aaaa` resolves the short prefix shown in the TUI!
    assert_eq!(
        state.parse_composer_action("/save 1111aaaa").unwrap(),
        ComposerAction::Ipc(IpcCommand::DownloadMedia {
            message_id: media_id_1,
            output_dir: None,
        })
    );
    // `/save 1111aaaa /tmp` preserves optional output directory!
    assert_eq!(
        state.parse_composer_action("/save 1111aaaa /tmp").unwrap(),
        ComposerAction::Ipc(IpcCommand::DownloadMedia {
            message_id: media_id_1,
            output_dir: Some("/tmp".into()),
        })
    );
}

#[tokio::test]
async fn phase_2_review_regression_host_setup_second_mailbox_preserves_primary() {
    use ocd::{KeyStore, KeyStoreMode, LocalStore};

    let work_dir = std::env::temp_dir().join(format!("oc-cli-host-mb-{}", uuid::Uuid::new_v4()));
    let client_state = work_dir.join("client");
    let srv_primary = work_dir.join("srv_primary");
    let srv_work = work_dir.join("srv_work");
    std::fs::create_dir_all(&work_dir).unwrap();

    let ochat_bin = env!("CARGO_BIN_EXE_ochat");
    let sock_path = work_dir.join("test.sock");

    // 1. Host setup for `primary`
    let out1 = std::process::Command::new(ochat_bin)
        .args([
            "--state",
            client_state.to_str().unwrap(),
            "--server-state",
            srv_primary.to_str().unwrap(),
            "--socket",
            sock_path.to_str().unwrap(),
            "--mailbox",
            "primary",
            "--file-keystore",
            "setup",
            "--mode",
            "host",
            "--profile",
            "alice",
            "--bind",
            "127.0.0.1:8443",
            "--url",
            "https://127.0.0.1:8443",
            "--no-systemd",
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "primary host setup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );

    let ks = KeyStore::new(&client_state, KeyStoreMode::FileOnly);
    let primary_before = ks.load(&MailboxId::primary()).await.unwrap().unwrap();
    assert_eq!(primary_before.device_secrets.profile.as_str(), "alice");

    // 2. Host setup for `work` WITHOUT --force must succeed AND preserve `primary` untouched!
    let out2 = std::process::Command::new(ochat_bin)
        .args([
            "--state",
            client_state.to_str().unwrap(),
            "--server-state",
            srv_work.to_str().unwrap(),
            "--socket",
            sock_path.to_str().unwrap(),
            "--mailbox",
            "work",
            "--file-keystore",
            "setup",
            "--mode",
            "host",
            "--profile",
            "alice_work",
            "--bind",
            "127.0.0.1:8444",
            "--url",
            "https://127.0.0.1:8444",
            "--no-systemd",
        ])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "work host setup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );

    let primary_after = ks.load(&MailboxId::primary()).await.unwrap().unwrap();
    let work_id = MailboxId::parse("work").unwrap();
    let work_after = ks.load(&work_id).await.unwrap().unwrap();

    assert_eq!(
        primary_after.device_secrets.device_id, primary_before.device_secrets.device_id,
        "setting up `work` MUST NEVER overwrite `primary`!"
    );
    assert_eq!(primary_after.device_secrets.profile.as_str(), "alice");
    assert_eq!(work_after.device_secrets.profile.as_str(), "alice_work");
    assert_ne!(
        primary_after.device_secrets.device_id,
        work_after.device_secrets.device_id
    );

    let store = LocalStore::open(&client_state.join("client.db")).unwrap();
    let accounts = store.list_accounts().unwrap();
    assert_eq!(accounts.len(), 2, "both primary and work must exist in client.db");
    assert!(accounts.iter().any(|a| a.mailbox_id == MailboxId::primary() && a.profile.as_str() == "alice"));
    assert!(accounts.iter().any(|a| a.mailbox_id == work_id && a.profile.as_str() == "alice_work"));

    // 3. Running `work` host setup a second time WITHOUT --force must be refused!
    let out3 = std::process::Command::new(ochat_bin)
        .args([
            "--state",
            client_state.to_str().unwrap(),
            "--server-state",
            srv_work.to_str().unwrap(),
            "--socket",
            sock_path.to_str().unwrap(),
            "--mailbox",
            "work",
            "--file-keystore",
            "setup",
            "--mode",
            "host",
            "--profile",
            "alice_work2",
            "--bind",
            "127.0.0.1:8445",
            "--url",
            "https://127.0.0.1:8445",
            "--no-systemd",
        ])
        .output()
        .unwrap();
    assert!(
        !out3.status.success(),
        "re-running host setup on existing `work` without --force must fail"
    );

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn tui_erase_confirmation_guard_and_ocbackup_and_ochat_erase_binaries() {
    use ocd::LocalStore;

    // 1. TUI `/erase` and `/erase-all` require explicit `confirm` word to prevent accidental wipes!
    let mut state = TuiState::new();
    let cid = ConversationId::new_v4();
    state.conversations = vec![ConversationView {
        mailbox_id: MailboxId::primary(),
        conversation_id: cid,
        kind: ConversationKind::Dm,
        title: "bob".into(),
        members: vec![Address::parse("alice").unwrap(), Address::parse("bob").unwrap()],
        email: None,
        active: true,
        verified: true,
        unread_count: 1,
        last_message_preview: Some("secret".into()),
        last_event_at_ms: Some(1_000),
    }];
    state.active_mailbox = Some(MailboxId::primary());
    state.active_conversation = Some(cid);
    state.messages = vec![MessageView {
        seq: 1,
        id: MessageId::new_v4(),
        conversation_id: cid,
        sender: Address::parse("bob").unwrap(),
        outgoing: false,
        kind: MessageKind::Text,
        body: "secret".into(),
        status: DeliveryStatus::Delivered,
        timestamp_ms: 1_000,
        reply_to: None,
    }];

    assert!(matches!(
        state.parse_composer_action("/erase").unwrap(),
        ComposerAction::Notice(ref s) if s.contains("/erase confirm")
    ));
    assert_eq!(
        state.parse_composer_action("/erase confirm").unwrap(),
        ComposerAction::Ipc(IpcCommand::EraseConversation {
            conversation_id: cid,
        })
    );
    assert!(matches!(
        state.parse_composer_action("/erase-all").unwrap(),
        ComposerAction::Notice(ref s) if s.contains("/erase-all confirm")
    ));
    assert_eq!(
        state.parse_composer_action("/erase-all confirm").unwrap(),
        ComposerAction::Ipc(IpcCommand::EraseAll)
    );

    // Live ConversationErased clears state.messages & unread preview cleanly!
    state.apply_event(IpcEvent::ConversationErased {
        mailbox_id: Some(MailboxId::primary()),
        conversation_id: cid,
    });
    assert!(state.messages.is_empty());
    assert_eq!(state.conversations[0].unread_count, 0);
    assert!(state.conversations[0].last_message_preview.is_none());

    // 2. End-to-end `ocbackup` CLI binary (`export` to directory, `inspect`, `import`) + `ochat erase`!
    let work_dir = std::env::temp_dir().join(format!("oc-cli-backup-{}", uuid::Uuid::new_v4()));
    let src_state = work_dir.join("src_state");
    let backup_dir = work_dir.join("usb_drive");
    let restored_state = work_dir.join("restored_state");
    std::fs::create_dir_all(&src_state).unwrap();
    std::fs::create_dir_all(&backup_dir).unwrap();

    let store = LocalStore::open(src_state.join("client.db")).unwrap();
    store
        .set_contact_email(
            &MailboxId::primary(),
            &ProfileName::parse("bob").unwrap(),
            &EmailAddress::parse("bob@example.com").unwrap(),
        )
        .unwrap();
    store
        .sync_conversations(
            &MailboxId::primary(),
            &ProfileName::parse("alice").unwrap(),
            &[ConversationSummaryWire {
                conversation_id: cid,
                kind: ConversationKind::Dm,
                epoch: EpochId::new_v4(),
                peer: Some(ProfileName::parse("bob").unwrap()),
                group_roster: None,
            }],
        )
        .unwrap();

    let ocbackup_bin = env!("CARGO_BIN_EXE_ocbackup");
    let ochat_bin = env!("CARGO_BIN_EXE_ochat");

    let exp = std::process::Command::new(ocbackup_bin)
        .env("OC_TEST_PASS", "super-secret-passphrase")
        .args([
            "--state",
            src_state.to_str().unwrap(),
            "--passphrase-env",
            "OC_TEST_PASS",
            "export",
            backup_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "ocbackup export failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let archive = std::fs::read_dir(&backup_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("ocbackup"))
        .expect("timestamped .ocbackup file created in destination directory");

    let insp = std::process::Command::new(ocbackup_bin)
        .env("OC_TEST_PASS", "super-secret-passphrase")
        .args([
            "--passphrase-env",
            "OC_TEST_PASS",
            "inspect",
            archive.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(insp.status.success());
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(insp_out.contains("Contacts: 1") && insp_out.contains("Conversations: 1"));

    let imp = std::process::Command::new(ocbackup_bin)
        .env("OC_TEST_PASS", "super-secret-passphrase")
        .args([
            "--state",
            restored_state.to_str().unwrap(),
            "--passphrase-env",
            "OC_TEST_PASS",
            "import",
            archive.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        imp.status.success(),
        "ocbackup import failed: {}",
        String::from_utf8_lossy(&imp.stderr)
    );
    let restored_store = LocalStore::open(restored_state.join("client.db")).unwrap();
    assert_eq!(restored_store.list_conversation_views().unwrap().len(), 1);

    // Panic wipe (`ochat erase --all --nuke-identity --yes`) shreds `restored_state/client.db`!
    let sock_none = work_dir.join("none.sock");
    let nuke = std::process::Command::new(ochat_bin)
        .args([
            "--state",
            restored_state.to_str().unwrap(),
            "--socket",
            sock_none.to_str().unwrap(),
            "--file-keystore",
            "erase",
            "--all",
            "--nuke-identity",
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(
        nuke.status.success(),
        "ochat erase --all --nuke-identity failed: {}",
        String::from_utf8_lossy(&nuke.stderr)
    );
    assert!(!restored_state.join("client.db").exists());

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn third_eye_regressions_erase_refuses_mismatched_daemon_and_panic_wipe_stops_ocd() {
    use ocd::{DaemonConfig, DaemonHub, KeyStore, KeyStoreMode, LocalStore, serve_ipc_hub};
    use std::sync::Arc;
    use tokio::sync::oneshot;

    let work_dir = std::env::temp_dir().join(format!("oc-cli-erase-safe-{}", uuid::Uuid::new_v4()));
    let state_a = work_dir.join("profile_a");
    let srv_a = work_dir.join("srv_a");
    let sock_a = work_dir.join("a.sock");
    let state_b = work_dir.join("profile_b");
    let srv_b = work_dir.join("srv_b");
    let sock_b = work_dir.join("b.sock");
    std::fs::create_dir_all(&work_dir).unwrap();

    let ochat_bin = env!("CARGO_BIN_EXE_ochat");

    // Initialize two completely independent local profiles: profile_a and profile_b!
    for (st, srv, sock, prof, port) in [
        (&state_a, &srv_a, &sock_a, "alice_a", 18511),
        (&state_b, &srv_b, &sock_b, "bob_b", 18512),
    ] {
        let out = std::process::Command::new(ochat_bin)
            .args([
                "--state",
                st.to_str().unwrap(),
                "--server-state",
                srv.to_str().unwrap(),
                "--socket",
                sock.to_str().unwrap(),
                "--file-keystore",
                "setup",
                "--mode",
                "host",
                "--profile",
                prof,
                "--bind",
                &format!("127.0.0.1:{port}"),
                "--url",
                &format!("https://127.0.0.1:{port}"),
                "--no-systemd",
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    // Seed a message in BOTH profile_a and profile_b so we can verify isolation!
    let cid_a = ConversationId::new_v4();
    let cid_b = ConversationId::new_v4();
    for (st, prof, cid, body) in [
        (&state_a, "alice_a", cid_a, "profile A precious chat"),
        (&state_b, "bob_b", cid_b, "profile B disposable chat"),
    ] {
        let store = LocalStore::open(st.join("client.db")).unwrap();
        store
            .sync_conversations(
                &MailboxId::primary(),
                &ProfileName::parse(prof).unwrap(),
                &[ConversationSummaryWire {
                    conversation_id: cid,
                    kind: ConversationKind::Dm,
                    epoch: EpochId::new_v4(),
                    peer: Some(ProfileName::parse("peer").unwrap()),
                    group_roster: None,
                }],
            )
            .unwrap();
        let seed_json = serde_json::json!({
            "schema_version": 1,
            "exported_at_ms": 1000,
            "mailboxes": [{
                "mailbox_id": "primary",
                "profile": prof,
                "mailbox_url": "https://127.0.0.1:8443"
            }],
            "contacts": [],
            "conversations": [],
            "messages": [{
                "mailbox_id": "primary",
                "conversation_id": cid,
                "id": MessageId::new_v4(),
                "sender": prof,
                "outgoing": true,
                "kind": "text",
                "body": body,
                "status": "delivered",
                "timestamp_ms": 1000
            }],
            "downloads": []
        });
        let seed_blob = oc_crypto::seal_backup_blob_with_iterations(
            seed_json.to_string().as_bytes(),
            "seed-test-pass",
            10_000,
        )
        .unwrap();
        let seed_file = work_dir.join(format!("seed-{prof}.ocbackup"));
        std::fs::write(&seed_file, seed_blob).unwrap();
        ocd::import_encrypted_backup(st, &seed_file, "seed-test-pass").unwrap();
    }

    // Start a real live DaemonHub IPC socket for `profile_a`!
    let mut cfg_a = DaemonConfig::new(&state_a);
    cfg_a.keystore_mode = KeyStoreMode::FileOnly;
    let hub_a = DaemonHub::open_all(cfg_a).await.unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let hub_ipc = Arc::clone(&hub_a);
    let sock_a_srv = sock_a.clone();
    let ipc_task = tokio::spawn(async move { serve_ipc_hub(&sock_a_srv, hub_ipc, stop_rx).await });
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    // 1. P1 #2: Passing `--state profile_b --socket a.sock` MUST BE REFUSED (mismatched daemon!)
    //    and leave BOTH profile_a and profile_b completely untouched!
    let mismatch = tokio::process::Command::new(ochat_bin)
        .args([
            "--state",
            state_b.to_str().unwrap(),
            "--socket",
            sock_a.to_str().unwrap(),
            "--file-keystore",
            "erase",
            "--all",
            "--yes",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !mismatch.status.success(),
        "erase with mismatched --state and --socket MUST fail!"
    );
    let stderr = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        stderr.contains("refusing destructive command"),
        "expected refusal message, got: {stderr}"
    );
    assert_eq!(
        LocalStore::open(state_a.join("client.db"))
            .unwrap()
            .get_messages(cid_a, None, 10)
            .unwrap()
            .len(),
        1,
        "profile_a MUST retain its history after mismatched erase attempt"
    );

    // 2. P1 #2: Passing `--state profile_b` WITHOUT `--socket` erases ONLY `profile_b` offline,
    //    never touching `profile_a`!
    let erase_b = tokio::process::Command::new(ochat_bin)
        .args([
            "--state",
            state_b.to_str().unwrap(),
            "--file-keystore",
            "erase",
            "--all",
            "--yes",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        erase_b.status.success(),
        "offline erase of profile_b failed: {}",
        String::from_utf8_lossy(&erase_b.stderr)
    );
    assert!(
        LocalStore::open(state_b.join("client.db"))
            .unwrap()
            .get_messages(cid_b, None, 10)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        LocalStore::open(state_a.join("client.db"))
            .unwrap()
            .get_messages(cid_a, None, 10)
            .unwrap()
            .len(),
        1,
        "profile_a MUST retain its history when profile_b is erased"
    );

    // 3. P1 #3: Running `--all --nuke-identity --yes` against `profile_a`'s matching socket
    //    cleanly shuts down `hub_a`'s IPC server (dropping in-memory keys) AND shreds disk files!
    let nuke_a = tokio::process::Command::new(ochat_bin)
        .args([
            "--state",
            state_a.to_str().unwrap(),
            "--socket",
            sock_a.to_str().unwrap(),
            "--file-keystore",
            "erase",
            "--all",
            "--nuke-identity",
            "--yes",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        nuke_a.status.success(),
        "panic wipe on matching daemon failed: stdout={} stderr={}",
        String::from_utf8_lossy(&nuke_a.stdout),
        String::from_utf8_lossy(&nuke_a.stderr)
    );
    // IPC task MUST have exited cleanly on Shutdown (without us sending stop_tx)!
    let ipc_res = tokio::time::timeout(std::time::Duration::from_secs(2), ipc_task)
        .await
        .expect("serve_ipc_hub must exit cleanly on IpcCommand::Shutdown");
    assert!(ipc_res.is_ok());
    assert!(!sock_a.exists());
    assert!(!state_a.join("client.db").exists());
    assert!(!state_a.join("secrets.primary.json").exists());
    let _ = stop_tx.send(());

    // 4. P1 #3: If a mailbox's recorded backend is `oo7` and the OS keyring is unreachable,
    //    `wipe_mailboxes` MUST return Err (never silently claim success!).
    let oo7_state = work_dir.join("oo7_fail_check");
    std::fs::create_dir_all(&oo7_state).unwrap();
    std::fs::write(oo7_state.join("keystore.primary.backend"), b"oo7\n").unwrap();
    let ks = KeyStore::new(&oo7_state, KeyStoreMode::AutoKeyring);
    // Point DBUS_SESSION_BUS_ADDRESS at a dead socket only inside a subprocess or test wipe_mailboxes:
    // Verify via real `ochat --state <oo7_state> erase --all --nuke-identity --yes` with invalid DBUS!
    let bad_oo7 = tokio::process::Command::new(ochat_bin)
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/dbus.sock")
        .args([
            "--state",
            oo7_state.to_str().unwrap(),
            "erase",
            "--all",
            "--nuke-identity",
            "--yes",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !bad_oo7.status.success(),
        "panic wipe MUST fail when an oo7-backed keyring cannot be deleted!"
    );
    assert!(
        oo7_state.join("keystore.primary.backend").exists(),
        "backend marker must remain so user can retry after unlocking keyring"
    );
    let _ = ks;

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn phase_3b_3c_bar_status_privacy_wakeup_and_qr_verification() {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use oc_server::{
        AppState, MailboxStore, RateLimiter, StreamHub, bind_tcp_listener, build_router,
        build_server_tls_config, generate_server_cert, serve_tls,
    };
    use ocd::{DaemonConfig, DaemonEngine, DaemonHub, KeyStoreMode, serve_ipc_hub};

    let work_dir = std::env::temp_dir().join(format!("oc-cli-3bc-{}", uuid::Uuid::new_v4()));
    let srv_dir = work_dir.join("srv");
    let state_alice = work_dir.join("alice");
    let state_bob = work_dir.join("bob");
    std::fs::create_dir_all(&srv_dir).unwrap();
    std::fs::create_dir_all(&state_alice).unwrap();
    std::fs::create_dir_all(&state_bob).unwrap();

    let store = Arc::new(MailboxStore::open(srv_dir.join("mailbox.db")).unwrap());
    let cert = generate_server_cert(
        "127.0.0.1",
        &["localhost".into()],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
    )
    .unwrap();
    let pin = cert.fingerprint;
    let tls_cfg = build_server_tls_config(&cert.cert_pem, &cert.key_pem).unwrap();
    let listener = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), None).unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(AppState {
        store: Arc::clone(&store),
        hub: Arc::new(StreamHub::new()),
        mail_wake: Arc::new(tokio::sync::Notify::new()),
        server_cert_pem: cert.cert_pem,
        proxy_mode: false,
        rate_limiter: Arc::new(RateLimiter::default()),
    });
    let (_srv_stop_tx, srv_stop_rx) = tokio::sync::oneshot::channel();
    let _srv_task = tokio::spawn(async move {
        let _ = serve_tls(listener, tls_cfg, router, srv_stop_rx).await;
    });
    let url = url::Url::parse(&format!("https://{addr}")).unwrap();

    let p_alice = ProfileName::parse("alice").unwrap();
    let p_bob = ProfileName::parse("bob").unwrap();

    let code_a = store.create_enroll_code(&p_alice).unwrap();
    let uri_a = EnrollUri::new(url.clone(), pin.clone(), code_a).unwrap();
    let mut cfg_a = DaemonConfig::new(&state_alice);
    cfg_a.keystore_mode = KeyStoreMode::FileOnly;
    cfg_a.notifications_enabled = false;
    let alice = DaemonEngine::enroll_with_uri(cfg_a, p_alice.clone(), &uri_a)
        .await
        .unwrap();

    let code_b = store.create_enroll_code(&p_bob).unwrap();
    let uri_b = EnrollUri::new(url.clone(), pin, code_b).unwrap();
    let mut cfg_b = DaemonConfig::new(&state_bob);
    cfg_b.keystore_mode = KeyStoreMode::FileOnly;
    cfg_b.notifications_enabled = false;
    cfg_b.low_power = true;
    let bob = DaemonEngine::enroll_with_uri(cfg_b, p_bob.clone(), &uri_b)
        .await
        .unwrap();

    alice.approve_contact(&p_bob).await.unwrap();
    bob.approve_contact(&p_alice).await.unwrap();
    alice.sync_once().await.unwrap();
    bob.sync_once().await.unwrap();

    // Start Bob's IPC socket.
    let sock_bob = work_dir.join("bob.sock");
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let hub_bob = DaemonHub::from_single(Arc::clone(&bob));
    let sock_clone = sock_bob.clone();
    let ipc_task = tokio::spawn(async move { serve_ipc_hub(&sock_clone, hub_bob, stop_rx).await });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let ochat_bin = env!("CARGO_BIN_EXE_ochat");

    // 1. Phase 3C QR verification: verify Alice's device on Bob via `--from-qr oc-fp:...`
    //    First ensure tampered QR fingerprint is strictly rejected!
    let alice_entry = alice.own_roster_entry().await;
    let alice_fp = oc_crypto::safety_fingerprint(
        &p_alice,
        alice_entry.device_id,
        &alice_entry.ik_sign_pub,
        &alice_entry.ik_dh_pub,
    );
    let bad_qr = format!("oc-fp:alice:{}:{}", alice_entry.device_id, "0".repeat(64));
    let bad_verify = tokio::process::Command::new(ochat_bin)
        .args([
            "--socket",
            sock_bob.to_str().unwrap(),
            "verify",
            "--from-qr",
            &bad_qr,
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !bad_verify.status.success(),
        "tampered safety QR fingerprint must be rejected"
    );

    let good_qr = format!("oc-fp:alice:{}:{alice_fp}", alice_entry.device_id);
    let good_verify = tokio::process::Command::new(ochat_bin)
        .args([
            "--socket",
            sock_bob.to_str().unwrap(),
            "verify",
            "--from-qr",
            &good_qr,
        ])
        .output()
        .await
        .unwrap();
    assert!(
        good_verify.status.success(),
        "valid safety QR verification failed: {}",
        String::from_utf8_lossy(&good_verify.stderr)
    );

    // Pin Bob on Alice and send a secret message.
    alice
        .pin_trusted_device(&p_bob, bob.own_roster_entry().await)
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
    let secret_body = "TOP-SECRET-BAR-PRIVACY-CHECK-9911";
    alice
        .send_text(dm_id, secret_body.into(), None)
        .await
        .unwrap();

    // 2. Phase 3C `ochat wakeup` triggers SyncNow over IPC and pulls Alice's queued message!
    let wake = tokio::process::Command::new(ochat_bin)
        .args(["--socket", sock_bob.to_str().unwrap(), "wakeup"])
        .output()
        .await
        .unwrap();
    assert!(
        wake.status.success(),
        "ochat wakeup failed: {}",
        String::from_utf8_lossy(&wake.stderr)
    );

    // 3. Phase 3B `ochat bar-status` returns privacy-safe JSON: unread count = 1, title = alice,
    //    and ZERO plaintext message body!
    let bar = tokio::process::Command::new(ochat_bin)
        .args(["--socket", sock_bob.to_str().unwrap(), "bar-status"])
        .output()
        .await
        .unwrap();
    assert!(bar.status.success());
    let bar_stdout = String::from_utf8_lossy(&bar.stdout);
    assert!(
        !bar_stdout.contains(secret_body),
        "bar-status MUST NEVER leak message plaintext! got: {bar_stdout}"
    );
    let parsed: serde_json::Value = serde_json::from_str(bar_stdout.trim()).unwrap();
    assert_eq!(parsed["connected"], true);
    assert_eq!(parsed["total_unread"], 1);
    assert_eq!(parsed["conversations"][0]["title"], "alice");
    assert_eq!(parsed["conversations"][0]["unread_count"], 1);

    // 4. Phase 3B Third-Eye Regression: `ochat bar-status --watch` MUST immediately emit
    //    a fresh JSON snapshot (`total_unread: 0`) when the conversation is marked read!
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut watcher = tokio::process::Command::new(ochat_bin)
        .args(["--socket", sock_bob.to_str().unwrap(), "bar-status", "--watch"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(watcher.stdout.take().unwrap());
    let mut line1 = String::new();
    tokio::time::timeout(std::time::Duration::from_secs(3), reader.read_line(&mut line1))
        .await
        .expect("timed out waiting for initial bar-status --watch snapshot")
        .unwrap();
    let snap1: serde_json::Value = serde_json::from_str(line1.trim()).unwrap();
    assert_eq!(snap1["total_unread"], 1);

    // Mark Bob's conversation read over IPC -> running watcher MUST wake up and emit 0!
    let mut bob_ipc = oc_cli::ipc_client::IpcClient::connect(&sock_bob).await.unwrap();
    bob_ipc
        .request(IpcCommand::MarkRead {
            conversation_id: dm_id,
        })
        .await
        .unwrap();

    let mut line2 = String::new();
    tokio::time::timeout(std::time::Duration::from_secs(3), reader.read_line(&mut line2))
        .await
        .expect("bar-status --watch did NOT wake up after MarkRead!")
        .unwrap();
    let snap2: serde_json::Value = serde_json::from_str(line2.trim()).unwrap();
    assert_eq!(snap2["total_unread"], 0);
    assert!(snap2["conversations"].as_array().unwrap().is_empty());
    let _ = watcher.kill().await;

    let _ = stop_tx.send(());
    let _ = ipc_task.await;
    let _ = std::fs::remove_dir_all(&work_dir);
}
