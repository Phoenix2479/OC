use std::path::Path;

use oc_cli::invite_compose::{ComposeOutcome, handoff_invite, mailto_uri, parse_invite_eml};
use oc_cli::systemd::{render_daemon_unit, render_server_unit};
use oc_cli::tui::{ComposerAction, FocusPane, TuiState};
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
