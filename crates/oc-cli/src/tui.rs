use std::path::Path;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use oc_crypto::format_safety_blocks;
use oc_proto::{
    ConnectionState, ConversationId, ConversationKind, ConversationView, DeliveryStatus,
    EmailAddress, IpcCommand, IpcEvent, IpcResponseData, MailboxId, MessageView, PeerDeviceStatus,
    ProfileName, StatusSnapshot,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::ipc_client::LiveIpcSession;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    Picker,
    Composer,
}

/// Interactive modal opened by `/verify [peer]` so Alice can see each device's full ID and
/// full 16-block Safety Fingerprint, select one with ↑/↓, and confirm that exact fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOverlay {
    pub peer: ProfileName,
    pub roster_seq: u64,
    pub devices: Vec<PeerDeviceStatus>,
    pub selected_idx: usize,
}

/// Pure, testable UI state for the `oc` interactive terminal chat.
pub struct TuiState {
    pub status: Option<StatusSnapshot>,
    pub mailboxes: Vec<StatusSnapshot>,
    pub default_mailbox: Option<MailboxId>,
    pub conversations: Vec<ConversationView>,
    pub filter: String,
    pub selected_idx: usize,
    pub active_mailbox: Option<MailboxId>,
    pub active_conversation: Option<ConversationId>,
    pub messages: Vec<MessageView>,
    /// Lines scrolled up from the bottom of the message pane (0 = auto-pinned to latest).
    pub scroll_from_bottom: u16,
    pub composer: String,
    pub focus: FocusPane,
    pub verify_overlay: Option<VerifyOverlay>,
    pub notice: Option<String>,
    pub should_quit: bool,
}

impl Default for TuiState {
    fn default() -> Self {
        Self::new()
    }
}

impl TuiState {
    pub fn new() -> Self {
        Self {
            status: None,
            mailboxes: Vec::new(),
            default_mailbox: None,
            conversations: Vec::new(),
            filter: String::new(),
            selected_idx: 0,
            active_mailbox: None,
            active_conversation: None,
            messages: Vec::new(),
            scroll_from_bottom: 0,
            composer: String::new(),
            focus: FocusPane::Picker,
            verify_overlay: None,
            notice: None,
            should_quit: false,
        }
    }

    /// Returns conversations matching the live type-to-filter query (case-insensitive substring
    /// on title, member handles, or saved email address).
    pub fn filtered_conversations(&self) -> Vec<&ConversationView> {
        let q = self.filter.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.conversations.iter().collect();
        }
        self.conversations
            .iter()
            .filter(|c| {
                c.title.to_ascii_lowercase().contains(&q)
                    || c.members
                        .iter()
                        .any(|m| m.to_string().to_ascii_lowercase().contains(&q))
                    || c.email
                        .as_ref()
                        .map(|e| e.as_str().contains(&q))
                        .unwrap_or(false)
            })
            .collect()
    }

    pub fn clamp_selection(&mut self) {
        let len = self.filtered_conversations().len();
        if len == 0 {
            self.selected_idx = 0;
        } else if self.selected_idx >= len {
            self.selected_idx = len - 1;
        }
    }

    pub fn selected_conversation(&self) -> Option<&ConversationView> {
        let list = self.filtered_conversations();
        list.get(self.selected_idx).copied()
    }

    pub fn select_by_target(&mut self, target: &str) -> Option<ConversationId> {
        let lower = target.to_ascii_lowercase();
        let found = self
            .conversations
            .iter()
            .enumerate()
            .find(|(_, c)| c.active && c.title.to_ascii_lowercase() == lower)
            .or_else(|| {
                self.conversations
                    .iter()
                    .enumerate()
                    .find(|(_, c)| c.title.to_ascii_lowercase() == lower)
            });
        if let Some((idx, conv)) = found {
            self.filter.clear();
            self.selected_idx = idx;
            self.active_mailbox = Some(conv.mailbox_id.clone());
            self.active_conversation = Some(conv.conversation_id);
            self.scroll_from_bottom = 0;
            self.focus = FocusPane::Composer;
            return Some(conv.conversation_id);
        }
        // Fallback: pre-fill filter with target so the picker narrows immediately.
        self.filter = target.to_owned();
        self.clamp_selection();
        None
    }

    fn matches_active_conv(&self, mailbox_id: Option<&MailboxId>, cid: ConversationId) -> bool {
        if self.active_conversation != Some(cid) {
            return false;
        }
        match (mailbox_id, self.active_mailbox.as_ref()) {
            (Some(ev_mb), Some(act_mb)) => ev_mb == act_mb,
            _ => true,
        }
    }

    fn active_conversation_view(&self) -> Option<&ConversationView> {
        let cid = self.active_conversation?;
        if let Some(ref mb) = self.active_mailbox {
            self.conversations
                .iter()
                .find(|c| c.conversation_id == cid && &c.mailbox_id == mb)
        } else {
            self.conversations.iter().find(|c| c.conversation_id == cid)
        }
    }

    /// Applies an incoming live `IpcEvent` from `ocd` to the TUI state.
    /// Returns `Some(conversation_id)` when an incoming message arrived directly in the
    /// currently open composer chat so the caller can send `MarkRead` to `ocd`.
    pub fn apply_event(&mut self, event: IpcEvent) -> Option<ConversationId> {
        match event {
            IpcEvent::MessageReceived {
                mailbox_id,
                conversation_id,
                message,
            } => {
                let viewing_live = self.matches_active_conv(mailbox_id.as_ref(), conversation_id)
                    && self.focus == FocusPane::Composer;
                let incoming_in_live_chat = viewing_live && !message.outgoing;
                if let Some(conv) = self.conversations.iter_mut().find(|c| {
                    c.conversation_id == conversation_id
                        && mailbox_id
                            .as_ref()
                            .map(|mb| &c.mailbox_id == mb)
                            .unwrap_or(true)
                }) {
                    conv.last_message_preview = Some(message.body.clone());
                    conv.last_event_at_ms = Some(message.timestamp_ms);
                    if !viewing_live && !message.outgoing {
                        conv.unread_count += 1;
                    }
                }
                if self.matches_active_conv(mailbox_id.as_ref(), conversation_id)
                    && !self.messages.iter().any(|m| m.id == message.id)
                {
                    self.messages.push(message);
                }
                incoming_in_live_chat.then_some(conversation_id)
            }
            IpcEvent::MessageStatus {
                mailbox_id,
                conversation_id,
                id,
                status,
            } => {
                if self.matches_active_conv(mailbox_id.as_ref(), conversation_id)
                    && let Some(msg) = self.messages.iter_mut().find(|m| m.id == id)
                {
                    msg.status = status;
                }
                None
            }
            IpcEvent::ContactUpdated { conversation } => {
                if let Some(existing) = self.conversations.iter_mut().find(|c| {
                    c.conversation_id == conversation.conversation_id
                        && c.mailbox_id == conversation.mailbox_id
                }) {
                    *existing = conversation;
                } else {
                    self.conversations.push(conversation);
                }
                self.clamp_selection();
                None
            }
            IpcEvent::DeviceAlert {
                peer,
                reason,
                device_id,
                fingerprint,
            } => {
                self.notice = Some(format!(
                    "ALERT ({peer}): {reason} for device {} (fp: {}…) — inspect with `/verify {peer}` or `ochat verify {peer} {device_id}`",
                    &device_id.to_string()[..8],
                    &fingerprint.as_str()[..12]
                ));
                None
            }
            IpcEvent::ConnectionChanged {
                mailbox_id,
                state,
                detail,
            } => {
                if let Some(ref mid) = mailbox_id {
                    if let Some(mb) = self.mailboxes.iter_mut().find(|m| &m.mailbox_id == mid) {
                        mb.connection = state;
                    }
                    if let Some(ref mut st) = self.status
                        && &st.mailbox_id == mid
                    {
                        st.connection = state;
                    }
                } else if let Some(ref mut st) = self.status {
                    st.connection = state;
                }
                if let Some(d) = detail {
                    self.notice = Some(format!("Connection: {d}"));
                }
                None
            }
            IpcEvent::ConversationErased {
                mailbox_id,
                conversation_id,
            } => {
                if let Some(conv) = self.conversations.iter_mut().find(|c| {
                    c.conversation_id == conversation_id
                        && mailbox_id
                            .as_ref()
                            .map(|m| &c.mailbox_id == m)
                            .unwrap_or(true)
                }) {
                    conv.unread_count = 0;
                    conv.last_message_preview = None;
                    conv.last_event_at_ms = None;
                }
                if self.matches_active_conv(mailbox_id.as_ref(), conversation_id) {
                    self.messages.clear();
                    self.scroll_from_bottom = 0;
                }
                None
            }
            IpcEvent::AllHistoryErased { mailbox_id } => {
                for conv in &mut self.conversations {
                    if mailbox_id
                        .as_ref()
                        .map(|m| &conv.mailbox_id == m)
                        .unwrap_or(true)
                    {
                        conv.unread_count = 0;
                        conv.last_message_preview = None;
                        conv.last_event_at_ms = None;
                    }
                }
                if mailbox_id
                    .as_ref()
                    .map(|m| self.active_mailbox.as_ref() == Some(m))
                    .unwrap_or(true)
                {
                    self.messages.clear();
                    self.scroll_from_bottom = 0;
                }
                None
            }
        }
    }

    /// Parses a submitted composer line into an IPC command (or local action).
    pub fn parse_composer_action(&self, line: &str) -> Result<ComposerAction, String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(ComposerAction::Noop);
        }
        if !trimmed.starts_with('/') {
            let conv_id = self
                .active_conversation
                .ok_or_else(|| "Select a conversation first (Esc -> pick -> Enter)".to_owned())?;
            return Ok(ComposerAction::Ipc(IpcCommand::SendText {
                conversation_id: conv_id,
                text: trimmed.to_owned(),
                reply_to: None,
            }));
        }

        let mut parts = trimmed.splitn(2, ' ');
        let cmd = parts.next().unwrap_or("");
        let arg = parts.next().map(str::trim).unwrap_or("");

        match cmd {
            "/quit" | "/q" => Ok(ComposerAction::Quit),
            "/invite" => {
                let email = if !arg.is_empty() {
                    EmailAddress::parse(arg).map_err(|e| e.to_string())?
                } else {
                    self.active_conversation
                        .and_then(|cid| self.conversations.iter().find(|c| c.conversation_id == cid))
                        .and_then(|c| c.email.clone())
                        .ok_or_else(|| {
                            "Usage: /invite <email> (or use /invite-code for a copy-paste code)"
                                .to_owned()
                        })?
                };
                Ok(ComposerAction::Ipc(IpcCommand::InviteEmail { email }))
            }
            "/invite-code" => Ok(ComposerAction::Ipc(IpcCommand::IssueInviteCode)),
            "/accept" => {
                if arg.is_empty() {
                    return Err("Usage: /accept <token>".into());
                }
                Ok(ComposerAction::Ipc(IpcCommand::AcceptInvite {
                    token: arg.to_owned(),
                }))
            }
            "/email" => {
                let peer = self.active_dm_peer()?;
                let email = EmailAddress::parse(arg).map_err(|e| e.to_string())?;
                Ok(ComposerAction::Ipc(IpcCommand::SetContactEmail {
                    peer,
                    email,
                }))
            }
            "/approve" => {
                let peer = if !arg.is_empty() {
                    ProfileName::parse(arg).map_err(|e| e.to_string())?
                } else {
                    self.active_dm_peer()?
                };
                Ok(ComposerAction::Ipc(IpcCommand::ApproveContact { peer }))
            }
            "/remove" => {
                let peer = if !arg.is_empty() {
                    ProfileName::parse(arg).map_err(|e| e.to_string())?
                } else {
                    self.active_dm_peer()?
                };
                Ok(ComposerAction::Ipc(IpcCommand::RemoveContact { peer }))
            }
            "/verify" => {
                let mut tokens = arg.split_whitespace();
                match (tokens.next(), tokens.next()) {
                    (None, _) => {
                        let peer = self.active_dm_peer()?;
                        Ok(ComposerAction::Ipc(IpcCommand::ListPeerDevices { peer }))
                    }
                    (Some(peer_str), None) => {
                        let peer = ProfileName::parse(peer_str).map_err(|e| e.to_string())?;
                        Ok(ComposerAction::Ipc(IpcCommand::ListPeerDevices { peer }))
                    }
                    (Some(peer_str), Some(dev_str)) => {
                        let peer = ProfileName::parse(peer_str).map_err(|e| e.to_string())?;
                        if let Ok(device_id) = dev_str.parse() {
                            Ok(ComposerAction::Ipc(IpcCommand::VerifyDevice {
                                peer,
                                device_id,
                                expected_fingerprint: None,
                            }))
                        } else {
                            Ok(ComposerAction::VerifyPrefix {
                                peer,
                                selector: dev_str.to_owned(),
                            })
                        }
                    }
                }
            }
            "/group" => {
                let mut tokens = arg.split_whitespace();
                match tokens.next() {
                    Some("create") => {
                        let Some(name) = tokens.next() else {
                            return Err("Usage: /group create <name> <member1> [member2...]".into());
                        };
                        let rest: Vec<&str> = tokens.collect();
                        if rest.is_empty() {
                            return Err("Usage: /group create <name> <member1> [member2...]".into());
                        }
                        let mut members = Vec::with_capacity(rest.len());
                        for m in rest {
                            members.push(ProfileName::parse(m).map_err(|e| e.to_string())?);
                        }
                        Ok(ComposerAction::Ipc(IpcCommand::CreateGroup {
                            name: name.to_owned(),
                            members,
                        }))
                    }
                    Some("add") => {
                        let group_id = self.active_group_id()?;
                        let Some(m) = tokens.next() else {
                            return Err("Usage: /group add <member>".into());
                        };
                        let member = ProfileName::parse(m).map_err(|e| e.to_string())?;
                        Ok(ComposerAction::Ipc(IpcCommand::AddGroupMember {
                            group_id,
                            member,
                        }))
                    }
                    Some("remove") => {
                        let group_id = self.active_group_id()?;
                        let Some(m) = tokens.next() else {
                            return Err("Usage: /group remove <member>".into());
                        };
                        let member = ProfileName::parse(m).map_err(|e| e.to_string())?;
                        Ok(ComposerAction::Ipc(IpcCommand::RemoveGroupMember {
                            group_id,
                            member,
                        }))
                    }
                    Some("info") | None => {
                        let conv = self
                            .active_conversation
                            .and_then(|cid| {
                                self.conversations.iter().find(|c| c.conversation_id == cid)
                            })
                            .ok_or_else(|| "Select a group conversation first".to_owned())?;
                        if conv.kind != ConversationKind::Group {
                            return Err("Active conversation is not a group".to_owned());
                        }
                        let members: Vec<String> =
                            conv.members.iter().map(ToString::to_string).collect();
                        Ok(ComposerAction::Notice(format!(
                            "Group '{}' ({} members): {}",
                            conv.title,
                            members.len(),
                            members.join(", ")
                        )))
                    }
                    Some(other) => Err(format!(
                        "Unknown /group subcommand '{other}'. Try: create, add, remove, info"
                    )),
                }
            }
            "/permit" => {
                let mut tokens = arg.split_whitespace();
                match tokens.next() {
                    Some("grant") => {
                        let rest: Vec<&str> = tokens.collect();
                        let online_only = rest.contains(&"online") || rest.contains(&"--online-only");
                        let peer_opt = rest
                            .iter()
                            .copied()
                            .find(|t| *t != "online" && *t != "--online-only");
                        let sender = match peer_opt {
                            Some(p) => ProfileName::parse(p).map_err(|e| e.to_string())?,
                            None => self.active_dm_peer()?,
                        };
                        Ok(ComposerAction::Ipc(IpcCommand::GrantMediaPermit {
                            sender,
                            allow_file: true,
                            allow_voice: true,
                            online_only,
                            max_bytes: None,
                        }))
                    }
                    Some("revoke") => {
                        let sender = match tokens.next() {
                            Some(p) => ProfileName::parse(p).map_err(|e| e.to_string())?,
                            None => self.active_dm_peer()?,
                        };
                        Ok(ComposerAction::Ipc(IpcCommand::RevokeMediaPermit { sender }))
                    }
                    Some("list") | None => Ok(ComposerAction::Ipc(IpcCommand::ListMediaPermits)),
                    Some(other) => Err(format!(
                        "Unknown /permit subcommand '{other}'. Try: grant [peer] [online], revoke [peer], list"
                    )),
                }
            }
            "/send-file" => {
                let conv_id = self
                    .active_conversation
                    .ok_or_else(|| "Select a DM conversation first".to_owned())?;
                if arg.is_empty() {
                    return Err("Usage: /send-file <path>".into());
                }
                Ok(ComposerAction::Ipc(IpcCommand::SendMedia {
                    conversation_id: conv_id,
                    kind: oc_proto::MessageKind::File,
                    path: arg.to_owned(),
                    duration_ms: None,
                    caption: None,
                    reply_to: None,
                }))
            }
            "/send-voice" => {
                let conv_id = self
                    .active_conversation
                    .ok_or_else(|| "Select a DM conversation first".to_owned())?;
                if arg.is_empty() {
                    return Err("Usage: /send-voice <opus-path>".into());
                }
                Ok(ComposerAction::Ipc(IpcCommand::SendMedia {
                    conversation_id: conv_id,
                    kind: oc_proto::MessageKind::Voice,
                    path: arg.to_owned(),
                    duration_ms: None,
                    caption: None,
                    reply_to: None,
                }))
            }
            "/save" => {
                let mut parts = arg.splitn(2, char::is_whitespace);
                let selector = parts.next().unwrap_or("").trim();
                let output_dir = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let message_id = if selector.is_empty() {
                    self.messages
                        .iter()
                        .rev()
                        .find(|m| m.kind != oc_proto::MessageKind::Text)
                        .map(|m| m.id)
                        .ok_or_else(|| {
                            "No media attachment in this conversation (or pass `/save <id-prefix>`)"
                                .to_owned()
                        })?
                } else if let Ok(full) = selector.parse::<oc_proto::MessageId>() {
                    full
                } else {
                    let lower = selector.to_ascii_lowercase();
                    let matches: Vec<_> = self
                        .messages
                        .iter()
                        .filter(|m| {
                            m.kind != oc_proto::MessageKind::Text
                                && m.id.to_string().to_ascii_lowercase().starts_with(&lower)
                        })
                        .collect();
                    match matches.len() {
                        0 => {
                            return Err(format!(
                                "No media attachment matching '{selector}' in this conversation"
                            ));
                        }
                        1 => matches[0].id,
                        n => {
                            return Err(format!(
                                "Prefix '{selector}' is ambiguous ({n} attachments match); enter more characters"
                            ));
                        }
                    }
                };
                Ok(ComposerAction::Ipc(IpcCommand::DownloadMedia {
                    message_id,
                    output_dir,
                }))
            }
            "/mailbox" => {
                if arg.is_empty() {
                    if self.mailboxes.is_empty() {
                        Ok(ComposerAction::Notice("No mailboxes loaded.".into()))
                    } else {
                        let list: Vec<String> = self
                            .mailboxes
                            .iter()
                            .map(|m| format!("{} ({} · {:?})", m.mailbox_id, m.profile, m.connection))
                            .collect();
                        Ok(ComposerAction::Notice(format!(
                            "Mailboxes: {} — switch target with `/mailbox <id>`",
                            list.join(", ")
                        )))
                    }
                } else {
                    let mid = MailboxId::parse(arg).map_err(|e| e.to_string())?;
                    if !self.mailboxes.is_empty()
                        && !self.mailboxes.iter().any(|m| m.mailbox_id == mid)
                    {
                        return Err(format!("Unknown mailbox '{mid}'. Run `/mailbox` to list."));
                    }
                    Ok(ComposerAction::SetMailbox(mid))
                }
            }
            "/erase" => {
                let conv_id = self
                    .active_conversation
                    .ok_or_else(|| "Select a conversation first.".to_owned())?;
                if arg.eq_ignore_ascii_case("confirm") {
                    Ok(ComposerAction::Ipc(IpcCommand::EraseConversation {
                        conversation_id: conv_id,
                    }))
                } else {
                    Ok(ComposerAction::Notice(
                        "Confirm local erase: type `/erase confirm` to permanently wipe this chat & its downloads on THIS device."
                            .into(),
                    ))
                }
            }
            "/erase-all" => {
                if arg.eq_ignore_ascii_case("confirm") {
                    Ok(ComposerAction::Ipc(IpcCommand::EraseAll))
                } else {
                    Ok(ComposerAction::Notice(
                        "Confirm FULL erase: type `/erase-all confirm` to permanently wipe ALL local chat history & downloads on THIS device."
                            .into(),
                    ))
                }
            }
            "/help" => Ok(ComposerAction::Notice(
                "Commands: /invite-code  /accept <tok>  /approve  /remove  /verify  /group <create|add|remove|info>  /permit <grant|revoke|list>  /send-file <path>  /send-voice <path>  /save [id] [dir]  /erase  /erase-all  /mailbox [id]  /quit"
                    .into(),
            )),
            other => Err(format!("Unknown command '{other}'. Type /help for commands.")),
        }
    }

    /// Resolves a user-supplied device selector (`#1`, `1`, UUID prefix like `8188e330`, or full
    /// UUID) against `devices`, refusing ambiguous prefixes.
    pub fn resolve_verify_selector<'a>(
        devices: &'a [PeerDeviceStatus],
        selector: &str,
    ) -> Result<&'a PeerDeviceStatus, String> {
        let trimmed = selector.trim();
        if let Some(num_str) = trimmed.strip_prefix('#').or_else(|| {
            if trimmed.len() <= 3 && trimmed.chars().all(|c| c.is_ascii_digit()) {
                Some(trimmed)
            } else {
                None
            }
        }) {
            let idx: usize = num_str
                .parse()
                .map_err(|_| format!("Invalid device index '{trimmed}'"))?;
            if idx == 0 || idx > devices.len() {
                return Err(format!(
                    "Device index #{idx} out of range (1..={})",
                    devices.len()
                ));
            }
            return Ok(&devices[idx - 1]);
        }
        let lower = trimmed.to_ascii_lowercase();
        let matches: Vec<&PeerDeviceStatus> = devices
            .iter()
            .filter(|d| d.device_id.to_string().to_ascii_lowercase().starts_with(&lower))
            .collect();
        match matches.len() {
            0 => Err(format!("No device matching '{trimmed}'")),
            1 => Ok(matches[0]),
            n => Err(format!(
                "Prefix '{trimmed}' is ambiguous ({n} devices match); enter more characters or open `/verify`"
            )),
        }
    }

    /// Returns the mailbox to target for mailbox-scoped slash commands (active conversation's
    /// mailbox if one is selected, otherwise the user's explicit `/mailbox` selection).
    pub fn command_mailbox_id(&self) -> Option<MailboxId> {
        self.active_mailbox
            .clone()
            .or_else(|| self.active_conversation_view().map(|c| c.mailbox_id.clone()))
            .or_else(|| self.default_mailbox.clone())
    }

    pub fn has_multiple_mailboxes(&self) -> bool {
        if self.mailboxes.len() > 1 {
            return true;
        }
        if let Some(first) = self.conversations.first() {
            return self
                .conversations
                .iter()
                .any(|c| c.mailbox_id != first.mailbox_id);
        }
        false
    }

    /// Switches focus from Picker to Composer (works even when the conversation list is empty
    /// so fresh accounts can immediately run `/accept`, `/approve`, or `/invite`).
    pub fn enter_composer(&mut self) {
        self.focus = FocusPane::Composer;
    }

    fn active_dm_peer(&self) -> Result<ProfileName, String> {
        let conv = self
            .active_conversation_view()
            .ok_or_else(|| "Select a DM conversation first".to_owned())?;
        if conv.kind != ConversationKind::Dm {
            return Err("Active conversation is a group, not a DM".to_owned());
        }
        ProfileName::parse(&conv.title).map_err(|_| "Active conversation is not a DM".to_owned())
    }

    fn active_group_id(&self) -> Result<ConversationId, String> {
        let conv = self
            .active_conversation_view()
            .ok_or_else(|| "Select a group conversation first".to_owned())?;
        if conv.kind != ConversationKind::Group {
            return Err("Active conversation is a DM, not a group".to_owned());
        }
        Ok(conv.conversation_id)
    }
}

/// Resolves a conversation target name cleanly across 1..N mailboxes, refusing to guess when
/// multiple active conversations share the same title across different mailboxes.
pub fn resolve_unique_conversation<'a>(
    conversations: &'a [ConversationView],
    target: &str,
    selected_mailbox: Option<&MailboxId>,
    require_active: bool,
) -> Result<&'a ConversationView, String> {
    let active_matches: Vec<&ConversationView> = conversations
        .iter()
        .filter(|c| {
            c.active
                && c.title.eq_ignore_ascii_case(target)
                && selected_mailbox
                    .map(|m| &c.mailbox_id == m)
                    .unwrap_or(true)
        })
        .collect();

    let candidates = if !active_matches.is_empty() || require_active {
        active_matches
    } else {
        conversations
            .iter()
            .filter(|c| {
                c.title.eq_ignore_ascii_case(target)
                    && selected_mailbox
                        .map(|m| &c.mailbox_id == m)
                        .unwrap_or(true)
            })
            .collect()
    };

    match candidates.len() {
        0 => Err(format!("no conversation matching '{target}'")),
        1 => Ok(candidates[0]),
        _ => {
            let mbs: Vec<String> = candidates
                .iter()
                .map(|c| format!("[{}]", c.mailbox_id))
                .collect();
            Err(format!(
                "ambiguous recipient '{target}' matches multiple mailboxes ({}) — pass `--mailbox <id>`",
                mbs.join(", ")
            ))
        }
    }
}

/// RAII guard restoring cooked mode, normal screen, and cursor even on early return or panic.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            std::io::stdout(),
            LeaveAlternateScreen,
            crossterm::cursor::Show
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComposerAction {
    Noop,
    Quit,
    Notice(String),
    SetMailbox(MailboxId),
    Ipc(IpcCommand),
    VerifyPrefix {
        peer: ProfileName,
        selector: String,
    },
}

/// Runs the live interactive `oc` terminal UI connected to `ocd` over `socket_path`.
pub async fn run_tui(socket_path: &Path, initial_target: Option<&str>) -> anyhow::Result<()> {
    let mut ipc = LiveIpcSession::connect(socket_path).await?;
    let mut state = TuiState::new();

    if let Ok(IpcResponseData::Status(st)) = ipc.request(IpcCommand::Status).await {
        state.status = Some(st);
    }
    if let Ok(IpcResponseData::Mailboxes { mailboxes }) =
        ipc.request(IpcCommand::ListMailboxes).await
    {
        state.mailboxes = mailboxes;
    }
    if let Ok(IpcResponseData::Conversations { conversations }) =
        ipc.request(IpcCommand::ListConversations).await
    {
        state.conversations = conversations;
    }

    if let Some(target) = initial_target {
        if let Some(cid) = state.select_by_target(target) {
            let mb = state.active_mailbox.clone();
            open_conversation(&ipc, &mut state, mb, cid).await;
        }
    } else if let Some(first) = state.selected_conversation() {
        let cid = first.conversation_id;
        let mb = Some(first.mailbox_id.clone());
        load_conversation_preview(&ipc, &mut state, mb, cid).await;
    }

    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _terminal_guard = TerminalGuard;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    run_event_loop(&mut terminal, &mut ipc, &mut state).await
}

/// Loads messages into the right pane for preview WITHOUT clearing unread counters.
async fn load_conversation_preview(
    ipc: &LiveIpcSession,
    state: &mut TuiState,
    mb: Option<MailboxId>,
    cid: ConversationId,
) {
    state.active_mailbox = mb.clone();
    state.active_conversation = Some(cid);
    state.scroll_from_bottom = 0;
    if let Ok(IpcResponseData::Messages { messages }) = ipc
        .request_for_mailbox(
            mb,
            IpcCommand::GetMessages {
                conversation_id: cid,
                before_seq: None,
                limit: 100,
            },
        )
        .await
    {
        state.messages = messages;
    }
}

/// Explicitly opens a conversation for reading/replying and marks it read in `ocd`.
async fn open_conversation(
    ipc: &LiveIpcSession,
    state: &mut TuiState,
    mb: Option<MailboxId>,
    cid: ConversationId,
) {
    load_conversation_preview(ipc, state, mb.clone(), cid).await;
    let _ = ipc
        .request_for_mailbox(
            mb.clone(),
            IpcCommand::MarkRead {
                conversation_id: cid,
            },
        )
        .await;
    if let Some(c) = state.conversations.iter_mut().find(|c| {
        c.conversation_id == cid
            && mb.as_ref().map(|m| &c.mailbox_id == m).unwrap_or(true)
    }) {
        c.unread_count = 0;
    }
}

async fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    ipc: &mut LiveIpcSession,
    state: &mut TuiState,
) -> anyhow::Result<()> {
    while !state.should_quit {
        while let Ok(ev) = ipc.events_rx.try_recv() {
            if let Some(cid_to_mark) = state.apply_event(ev) {
                let _ = ipc
                    .request_for_mailbox(
                        state.active_mailbox.clone(),
                        IpcCommand::MarkRead {
                            conversation_id: cid_to_mark,
                        },
                    )
                    .await;
            }
        }

        terminal.draw(|f| render_ui(f, state))?;

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if key.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('q'))
                {
                    state.should_quit = true;
                    continue;
                }

                if state.verify_overlay.is_some() {
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('q') => {
                            state.verify_overlay = None;
                        }
                        KeyCode::Up => {
                            if let Some(ref mut ov) = state.verify_overlay
                                && ov.selected_idx > 0
                            {
                                ov.selected_idx -= 1;
                            }
                        }
                        KeyCode::Down => {
                            if let Some(ref mut ov) = state.verify_overlay
                                && ov.selected_idx + 1 < ov.devices.len()
                            {
                                ov.selected_idx += 1;
                            }
                        }
                        KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                            let target = state.verify_overlay.as_ref().and_then(|ov| {
                                ov.devices.get(ov.selected_idx).map(|d| {
                                    (ov.peer.clone(), d.device_id, d.fingerprint.clone())
                                })
                            });
                            if let Some((peer, device_id, expected_fp)) = target {
                                match ipc
                                    .request_for_mailbox(
                                        state.command_mailbox_id(),
                                        IpcCommand::VerifyDevice {
                                            peer: peer.clone(),
                                            device_id,
                                            expected_fingerprint: Some(expected_fp),
                                        },
                                    )
                                    .await
                                {
                                    Ok(IpcResponseData::DeviceFingerprint {
                                        peer,
                                        device_id,
                                        fingerprint,
                                        trusted,
                                    }) => {
                                        state.verify_overlay = None;
                                        state.notice = Some(format!(
                                            "Verified {peer} {device_id} (trusted={trusted}): {}",
                                            format_safety_blocks(&fingerprint)
                                        ));
                                        if let Some(cid) = state.active_conversation {
                                            let mb = state.active_mailbox.clone();
                                            open_conversation(ipc, state, mb, cid).await;
                                        }
                                    }
                                    Ok(_) => {
                                        state.verify_overlay = None;
                                    }
                                    Err(err) => {
                                        state.notice = Some(format!("Verify error: {err}"));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                match key.code {
                    KeyCode::PageUp => {
                        state.scroll_from_bottom = state.scroll_from_bottom.saturating_add(5);
                        continue;
                    }
                    KeyCode::PageDown => {
                        state.scroll_from_bottom = state.scroll_from_bottom.saturating_sub(5);
                        continue;
                    }
                    _ => {}
                }

                match state.focus {
                    FocusPane::Picker => match key.code {
                        KeyCode::Esc => {
                            if state.filter.is_empty() {
                                state.should_quit = true;
                            } else {
                                state.filter.clear();
                                state.clamp_selection();
                                if let Some(c) = state.selected_conversation() {
                                    let mb = Some(c.mailbox_id.clone());
                                    let cid = c.conversation_id;
                                    load_conversation_preview(ipc, state, mb, cid).await;
                                }
                            }
                        }
                        KeyCode::Up => {
                            if state.selected_idx > 0 {
                                state.selected_idx -= 1;
                                if let Some(c) = state.selected_conversation() {
                                    let mb = Some(c.mailbox_id.clone());
                                    let cid = c.conversation_id;
                                    load_conversation_preview(ipc, state, mb, cid).await;
                                }
                            }
                        }
                        KeyCode::Down => {
                            let len = state.filtered_conversations().len();
                            if state.selected_idx + 1 < len {
                                state.selected_idx += 1;
                                if let Some(c) = state.selected_conversation() {
                                    let mb = Some(c.mailbox_id.clone());
                                    let cid = c.conversation_id;
                                    load_conversation_preview(ipc, state, mb, cid).await;
                                }
                            }
                        }
                        KeyCode::Enter | KeyCode::Tab => {
                            if let Some(c) = state.selected_conversation() {
                                let mb = Some(c.mailbox_id.clone());
                                let cid = c.conversation_id;
                                open_conversation(ipc, state, mb, cid).await;
                            }
                            state.enter_composer();
                        }
                        KeyCode::Backspace => {
                            state.filter.pop();
                            state.clamp_selection();
                            if let Some(c) = state.selected_conversation() {
                                let mb = Some(c.mailbox_id.clone());
                                let cid = c.conversation_id;
                                load_conversation_preview(ipc, state, mb, cid).await;
                            }
                        }
                        KeyCode::Char('/') if state.filter.is_empty() => {
                            state.enter_composer();
                            state.composer.push('/');
                        }
                        KeyCode::Char(ch) => {
                            state.filter.push(ch);
                            state.clamp_selection();
                            if let Some(c) = state.selected_conversation() {
                                let mb = Some(c.mailbox_id.clone());
                                let cid = c.conversation_id;
                                load_conversation_preview(ipc, state, mb, cid).await;
                            }
                        }
                        _ => {}
                    },
                    FocusPane::Composer => match key.code {
                        KeyCode::Esc | KeyCode::Tab => {
                            state.focus = FocusPane::Picker;
                        }
                        KeyCode::Backspace => {
                            state.composer.pop();
                        }
                        KeyCode::Enter => {
                            let line = std::mem::take(&mut state.composer);
                            match state.parse_composer_action(&line) {
                                Ok(ComposerAction::Noop) => {}
                                Ok(ComposerAction::Quit) => state.should_quit = true,
                                Ok(ComposerAction::Notice(msg)) => state.notice = Some(msg),
                                Ok(ComposerAction::SetMailbox(mid)) => {
                                    state.default_mailbox = Some(mid.clone());
                                    state.notice = Some(format!(
                                        "Target mailbox set to '{mid}' (used for /invite-code, /accept, /approve, /group create)."
                                    ));
                                }
                                Ok(ComposerAction::VerifyPrefix { peer, selector }) => {
                                    let target_mb = state.command_mailbox_id();
                                    match ipc
                                        .request_for_mailbox(
                                            target_mb.clone(),
                                            IpcCommand::ListPeerDevices { peer: peer.clone() },
                                        )
                                        .await
                                    {
                                        Ok(IpcResponseData::PeerDevices { devices, .. }) => {
                                            match TuiState::resolve_verify_selector(
                                                &devices, &selector,
                                            ) {
                                                Ok(dev) => {
                                                    let device_id = dev.device_id;
                                                    let fp = dev.fingerprint.clone();
                                                    match ipc
                                                        .request_for_mailbox(
                                                            target_mb,
                                                            IpcCommand::VerifyDevice {
                                                                peer: peer.clone(),
                                                                device_id,
                                                                expected_fingerprint: Some(fp),
                                                            },
                                                        )
                                                        .await
                                                    {
                                                        Ok(IpcResponseData::DeviceFingerprint {
                                                            peer,
                                                            device_id,
                                                            fingerprint,
                                                            trusted,
                                                        }) => {
                                                            state.notice = Some(format!(
                                                                "Verified {peer} {device_id} (trusted={trusted}): {}",
                                                                format_safety_blocks(&fingerprint)
                                                            ));
                                                            if let Some(cid) =
                                                                state.active_conversation
                                                            {
                                                                let mb =
                                                                    state.active_mailbox.clone();
                                                                open_conversation(
                                                                    ipc, state, mb, cid,
                                                                )
                                                                .await;
                                                            }
                                                        }
                                                        Ok(_) => state.notice = None,
                                                        Err(err) => {
                                                            state.composer = line;
                                                            state.notice =
                                                                Some(format!("Error: {err}"));
                                                        }
                                                    }
                                                }
                                                Err(msg) => {
                                                    state.composer = line;
                                                    state.notice = Some(msg);
                                                }
                                            }
                                        }
                                        Ok(_) => {
                                            state.composer = line;
                                            state.notice =
                                                Some("Unexpected response from ocd".into());
                                        }
                                        Err(err) => {
                                            state.composer = line;
                                            state.notice = Some(format!("Error: {err}"));
                                        }
                                    }
                                }
                                Ok(ComposerAction::Ipc(cmd)) => {
                                    let reload_cid = state.active_conversation;
                                    let target_mb = match &cmd {
                                        IpcCommand::EraseAll => None,
                                        IpcCommand::AcceptInvite { .. }
                                        | IpcCommand::IssueInviteCode
                                        | IpcCommand::CreateGroup { .. } => state
                                            .default_mailbox
                                            .clone()
                                            .or_else(|| state.command_mailbox_id()),
                                        _ => state.command_mailbox_id(),
                                    };
                                    match ipc.request_for_mailbox(target_mb, cmd).await {
                                        Ok(IpcResponseData::PeerDevices {
                                            peer,
                                            roster_seq,
                                            devices,
                                        }) => {
                                            if devices.is_empty() {
                                                state.notice = Some(format!(
                                                    "No devices recorded for {peer}."
                                                ));
                                            } else {
                                                state.verify_overlay = Some(VerifyOverlay {
                                                    peer,
                                                    roster_seq,
                                                    devices,
                                                    selected_idx: 0,
                                                });
                                                state.notice = Some(
                                                    "Compare the full Safety Fingerprint with your contact, then press Enter/y to confirm (Esc to cancel)."
                                                        .into(),
                                                );
                                            }
                                        }
                                        Ok(IpcResponseData::DeviceFingerprint {
                                            peer,
                                            device_id,
                                            fingerprint,
                                            trusted,
                                        }) => {
                                            state.notice = Some(format!(
                                                "Verified {peer} {device_id} (trusted={trusted}): {}",
                                                format_safety_blocks(&fingerprint)
                                            ));
                                        }
                                        Ok(IpcResponseData::InviteCode { token, .. }) => {
                                            state.notice = Some(format!(
                                                "Copy & share within 24h: /accept {token}"
                                            ));
                                        }
                                        Ok(IpcResponseData::Permit(p)) => {
                                            state.notice = Some(format!(
                                                "Granted media permit to {} (file={} voice={} online_only={})",
                                                p.sender, p.allow_file, p.allow_voice, p.online_only
                                            ));
                                        }
                                        Ok(IpcResponseData::Permits(p)) => {
                                            state.notice = Some(format!(
                                                "Permits: {} granted by you, {} granted to you",
                                                p.granted_by_me.len(),
                                                p.granted_to_me.len()
                                            ));
                                        }
                                        Ok(IpcResponseData::MediaSaved {
                                            path,
                                            filename,
                                            size_bytes,
                                            ..
                                        }) => {
                                            state.notice = Some(format!(
                                                "Saved '{filename}' ({size_bytes}B, mode 0600) to {path}"
                                            ));
                                        }
                                        Ok(IpcResponseData::Erased {
                                            messages_deleted,
                                            files_shredded,
                                        }) => {
                                            state.messages.clear();
                                            state.scroll_from_bottom = 0;
                                            state.notice = Some(format!(
                                                "Erased locally: {messages_deleted} message(s) wiped, {files_shredded} file(s) shredded."
                                            ));
                                        }
                                        Ok(_) => {
                                            state.notice = None;
                                            state.scroll_from_bottom = 0;
                                            if let Some(cid) = reload_cid {
                                                let mb = state.active_mailbox.clone();
                                                open_conversation(ipc, state, mb, cid).await;
                                            }
                                        }
                                        Err(err) => {
                                            // Preserve the user's typed text on any send/command failure!
                                            state.composer = line;
                                            state.notice = Some(format!("Error: {err}"));
                                        }
                                    }
                                }
                                Err(msg) => {
                                    state.composer = line;
                                    state.notice = Some(msg);
                                }
                            }
                        }
                        KeyCode::Char(ch) => {
                            state.composer.push(ch);
                        }
                        _ => {}
                    },
                }
            }
        }
    }
    Ok(())
}

fn render_ui(f: &mut Frame<'_>, state: &TuiState) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(f.area());

    // Header bar
    let header_text = match &state.status {
        Some(st) => {
            let conn = match st.connection {
                ConnectionState::Connected => "connected",
                ConnectionState::Reconnecting => "reconnecting",
                ConnectionState::Offline => "offline",
            };
            format!(" OC ({} · {conn})  [Tab/Esc: switch pane · Ctrl-C: quit]", st.profile)
        }
        None => " OC (connecting…)".into(),
    };
    f.render_widget(
        Paragraph::new(header_text).style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        root[0],
    );

    // Two-pane body: Left = Type-to-filter Picker, Right = Messages + Composer
    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(30), Constraint::Min(30)])
        .split(root[1]);

    let left_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(3)])
        .split(body[0]);

    let picker_border = if state.focus == FocusPane::Picker {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let filter_box = Paragraph::new(format!("Find: {}", state.filter)).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Contacts")
            .border_style(picker_border),
    );
    f.render_widget(filter_box, left_chunks[0]);

    let multi_mb = state.has_multiple_mailboxes();
    let filtered = state.filtered_conversations();
    let items: Vec<ListItem<'_>> = filtered
        .iter()
        .enumerate()
        .map(|(i, conv)| {
            let marker = if i == state.selected_idx { ">" } else { " " };
            let dot = if conv.unread_count > 0 { "●" } else { "○" };
            let mb_tag = if multi_mb {
                format!(" [{}]", conv.mailbox_id)
            } else {
                String::new()
            };
            let badge = if conv.unread_count > 0 {
                format!(" ({})", conv.unread_count)
            } else if !conv.active {
                " [inactive]".into()
            } else {
                String::new()
            };
            let preview = conv
                .last_message_preview
                .as_deref()
                .map(|p| {
                    let short: String = p.chars().take(20).collect();
                    format!("   {short}")
                })
                .unwrap_or_default();
            let style = if i == state.selected_idx {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let prefix = if conv.kind == ConversationKind::Group {
                "# "
            } else {
                ""
            };
            ListItem::new(vec![
                Line::from(Span::styled(
                    format!("{marker} {dot} {prefix}{}{mb_tag}{badge}", conv.title),
                    style,
                )),
                Line::from(Span::styled(preview, Style::default().fg(Color::DarkGray))),
            ])
        })
        .collect();

    f.render_widget(
        List::new(items).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(picker_border),
        ),
        left_chunks[1],
    );

    // Right pane: messages + composer
    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(3)])
        .split(body[1]);

    let conv_title = state
        .active_conversation_view()
        .map(|c| {
            let mb = if multi_mb {
                format!(" [{}]", c.mailbox_id)
            } else {
                String::new()
            };
            if c.kind == ConversationKind::Group {
                format!("# {}{mb}  [Group · {} members]", c.title, c.members.len())
            } else {
                let email = c
                    .email
                    .as_ref()
                    .map(|e| format!(" <{e}>"))
                    .unwrap_or_default();
                let trust = if c.verified { "Verified" } else { "Unverified" };
                format!("{}{}{mb}  [{trust}]", c.title, email)
            }
        })
        .unwrap_or_else(|| "No conversation selected".into());

    let mut msg_lines: Vec<Line<'_>> = Vec::new();
    for m in &state.messages {
        let who = if m.outgoing {
            "you".to_owned()
        } else {
            m.sender.to_string()
        };
        let status_tag = if m.outgoing {
            let lbl = match m.status {
                DeliveryStatus::Queued => "Queued",
                DeliveryStatus::Sent => "At mailbox",
                DeliveryStatus::Delivered => "Delivered",
                DeliveryStatus::Rejected => "Rejected",
                DeliveryStatus::Cancelled => "Cancelled",
                DeliveryStatus::Expired => "Expired",
            };
            format!("  [{lbl} {}]", &m.id.to_string()[..8])
        } else if m.kind != oc_proto::MessageKind::Text {
            format!("  [/save {}]", &m.id.to_string()[..8])
        } else {
            String::new()
        };
        let body_lines: Vec<&str> = m.body.split('\n').collect();
        let last_idx = body_lines.len().saturating_sub(1);
        for (i, part) in body_lines.into_iter().enumerate() {
            let mut spans = Vec::new();
            if i == 0 {
                spans.push(Span::styled(
                    format!("{who}: "),
                    Style::default()
                        .fg(if m.outgoing { Color::Green } else { Color::Yellow })
                        .add_modifier(Modifier::BOLD),
                ));
            } else {
                spans.push(Span::raw("  "));
            }
            spans.push(Span::raw(part.to_owned()));
            if i == last_idx && !status_tag.is_empty() {
                spans.push(Span::styled(
                    status_tag.clone(),
                    Style::default().fg(Color::DarkGray),
                ));
            }
            msg_lines.push(Line::from(spans));
        }
    }

    let inner_width = right_chunks[0].width.saturating_sub(2).max(1) as usize;
    let inner_height = right_chunks[0].height.saturating_sub(2);
    let total_lines: u16 = msg_lines
        .iter()
        .map(|l| l.width().max(1).div_ceil(inner_width))
        .sum::<usize>()
        .min(u16::MAX as usize) as u16;
    let max_scroll = total_lines.saturating_sub(inner_height);
    let scroll_y = max_scroll.saturating_sub(state.scroll_from_bottom);
    let msg_paragraph = Paragraph::new(msg_lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(conv_title));
    f.render_widget(msg_paragraph.scroll((scroll_y, 0)), right_chunks[0]);

    let comp_border = if state.focus == FocusPane::Composer {
        Style::default().fg(Color::Green)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    f.render_widget(
        Paragraph::new(format!("> {}", state.composer)).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Message (/help for commands)")
                .border_style(comp_border),
        ),
        right_chunks[1],
    );

    // Footer status / alerts
    let footer = state
        .notice
        .as_deref()
        .unwrap_or("↑/↓ Pick · Type to filter · Enter to chat · /verify to check keys · Esc to switch/quit");
    f.render_widget(
        Paragraph::new(format!(" {footer}")).style(Style::default().fg(Color::Yellow)),
        root[2],
    );

    if let Some(ref ov) = state.verify_overlay {
        render_verify_overlay(f, ov);
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

fn render_verify_overlay(f: &mut Frame<'_>, ov: &VerifyOverlay) {
    let popup = centered_rect(84, 70, f.area());
    f.render_widget(Clear, popup);

    let mut lines: Vec<Line<'_>> = Vec::new();
    lines.push(Line::from(Span::styled(
        "Compare the full 16-block Safety Fingerprint out-of-band before confirming:",
        Style::default().fg(Color::Gray),
    )));
    lines.push(Line::from(""));

    for (idx, dev) in ov.devices.iter().enumerate() {
        let selected = idx == ov.selected_idx;
        let marker = if selected { ">" } else { " " };
        let (tag, tag_color) = if dev.trusted {
            ("TRUSTED".to_owned(), Color::Green)
        } else {
            (
                format!(
                    "UNVERIFIED: {}",
                    dev.alert_reason.as_deref().unwrap_or("unverified")
                ),
                Color::Yellow,
            )
        };
        let header_style = if selected {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{marker} #{}  {}  ", idx + 1, dev.device_id), header_style),
            Span::styled(format!("[{tag}]"), Style::default().fg(tag_color)),
        ]));
        let blocks = format_safety_blocks(&dev.fingerprint);
        let parts: Vec<&str> = blocks.split(' ').collect();
        if parts.len() == 16 {
            lines.push(Line::from(format!("      {}", parts[..8].join(" "))));
            lines.push(Line::from(format!("      {}", parts[8..].join(" "))));
        } else {
            lines.push(Line::from(format!("      {blocks}")));
        }
        lines.push(Line::from(""));
    }

    lines.push(Line::from(Span::styled(
        "↑/↓ Select device · Enter / y Confirm exact fingerprint · Esc Close",
        Style::default().fg(Color::Cyan),
    )));

    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(
                    " Verify '{}' devices (signed roster #{}) ",
                    ov.peer, ov.roster_seq
                ))
                .border_style(Style::default().fg(Color::Cyan)),
        ),
        popup,
    );
}
