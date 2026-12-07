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

    // `/accept <token>`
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
    assert!(srv.contains("ExecStart=/usr/local/bin/oc-server --state /home/alice/.local/state/oc-server serve --bind 100.64.0.1:8443 --interface tailscale0 --dns-name mailbox.tail1234.ts.net"));
    assert!(srv.contains("UMask=0077"));
    assert!(srv.contains("NoNewPrivileges=yes"));

    let daemon = render_daemon_unit(
        Path::new("/usr/local/bin/ocd"),
        Path::new("/home/alice/.local/state/oc"),
    );
    assert!(daemon.contains("ExecStart=/usr/local/bin/ocd --state /home/alice/.local/state/oc"));
    assert!(daemon.contains("ProtectSystem=full"));
}
