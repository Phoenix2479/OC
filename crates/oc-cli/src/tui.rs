use std::path::Path;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use oc_proto::{
    ConnectionState, ConversationId, ConversationView, DeliveryStatus, EmailAddress, IpcCommand,
    IpcEvent, IpcResponseData, MessageView, ProfileName, StatusSnapshot,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::ipc_client::LiveIpcSession;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    Picker,
    Composer,
}

/// Pure, testable UI state for the `oc` interactive terminal chat.
pub struct TuiState {
    pub status: Option<StatusSnapshot>,
    pub conversations: Vec<ConversationView>,
    pub filter: String,
    pub selected_idx: usize,
    pub active_conversation: Option<ConversationId>,
    pub messages: Vec<MessageView>,
    pub composer: String,
    pub focus: FocusPane,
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
            conversations: Vec::new(),
            filter: String::new(),
            selected_idx: 0,
            active_conversation: None,
            messages: Vec::new(),
            composer: String::new(),
            focus: FocusPane::Picker,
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
        if let Some((idx, conv)) = self
            .conversations
            .iter()
            .enumerate()
            .find(|(_, c)| c.title.to_ascii_lowercase() == lower)
        {
            self.filter.clear();
            self.selected_idx = idx;
            self.active_conversation = Some(conv.conversation_id);
            self.focus = FocusPane::Composer;
            return Some(conv.conversation_id);
        }
        // Fallback: pre-fill filter with target so the picker narrows immediately.
        self.filter = target.to_owned();
        self.clamp_selection();
        None
    }

    /// Applies an incoming live `IpcEvent` from `ocd` to the TUI state.
    pub fn apply_event(&mut self, event: IpcEvent) {
        match event {
            IpcEvent::MessageReceived {
                conversation_id,
                message,
            } => {
                if let Some(conv) = self
                    .conversations
                    .iter_mut()
                    .find(|c| c.conversation_id == conversation_id)
                {
                    conv.last_message_preview = Some(message.body.clone());
                    conv.last_event_at_ms = Some(message.timestamp_ms);
                    if self.active_conversation != Some(conversation_id) && !message.outgoing {
                        conv.unread_count += 1;
                    }
                }
                if self.active_conversation == Some(conversation_id) {
                    if !self.messages.iter().any(|m| m.id == message.id) {
                        self.messages.push(message);
                    }
                }
            }
            IpcEvent::MessageStatus {
                conversation_id,
                id,
                status,
            } => {
                if self.active_conversation == Some(conversation_id)
                    && let Some(msg) = self.messages.iter_mut().find(|m| m.id == id)
                {
                    msg.status = status;
                }
            }
            IpcEvent::ContactUpdated { conversation } => {
                if let Some(existing) = self
                    .conversations
                    .iter_mut()
                    .find(|c| c.conversation_id == conversation.conversation_id)
                {
                    *existing = conversation;
                } else {
                    self.conversations.push(conversation);
                }
                self.clamp_selection();
            }
            IpcEvent::DeviceAlert {
                peer,
                reason,
                device_id,
                fingerprint,
            } => {
                self.notice = Some(format!(
                    "ALERT ({peer}): {reason} for device {} (fp: {}…) — inspect with `ochat verify {peer} {device_id}`",
                    &device_id.to_string()[..8],
                    &fingerprint.as_str()[..12]
                ));
            }
            IpcEvent::ConnectionChanged { state, detail } => {
                if let Some(ref mut st) = self.status {
                    st.connection = state;
                }
                if let Some(d) = detail {
                    self.notice = Some(format!("Connection: {d}"));
                }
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
                            "Usage: /invite <email> (or set a contact email with /email <addr>)"
                                .to_owned()
                        })?
                };
                Ok(ComposerAction::Ipc(IpcCommand::InviteEmail { email }))
            }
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
            "/help" => Ok(ComposerAction::Notice(
                "Commands: /invite [email]  /accept <token>  /email <addr>  /approve  /remove  /quit"
                    .into(),
            )),
            other => Err(format!("Unknown command '{other}'. Type /help for commands.")),
        }
    }

    fn active_dm_peer(&self) -> Result<ProfileName, String> {
        let conv = self
            .active_conversation
            .and_then(|cid| self.conversations.iter().find(|c| c.conversation_id == cid))
            .ok_or_else(|| "Select a DM conversation first".to_owned())?;
        ProfileName::parse(&conv.title).map_err(|_| "Active conversation is not a DM".to_owned())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComposerAction {
    Noop,
    Quit,
    Notice(String),
    Ipc(IpcCommand),
}

/// Runs the live interactive `oc` terminal UI connected to `ocd` over `socket_path`.
pub async fn run_tui(socket_path: &Path, initial_target: Option<&str>) -> anyhow::Result<()> {
    let mut ipc = LiveIpcSession::connect(socket_path).await?;
    let mut state = TuiState::new();

    if let Ok(IpcResponseData::Status(st)) = ipc.request(IpcCommand::Status).await {
        state.status = Some(st);
    }
    if let Ok(IpcResponseData::Conversations { conversations }) =
        ipc.request(IpcCommand::ListConversations).await
    {
        state.conversations = conversations;
    }

    if let Some(target) = initial_target {
        if let Some(cid) = state.select_by_target(target) {
            load_conversation(&ipc, &mut state, cid).await;
        }
    } else if let Some(first) = state.selected_conversation() {
        let cid = first.conversation_id;
        state.active_conversation = Some(cid);
        load_conversation(&ipc, &mut state, cid).await;
    }

    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let run_res = run_event_loop(&mut terminal, &mut ipc, &mut state).await;

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    run_res
}

async fn load_conversation(
    ipc: &LiveIpcSession,
    state: &mut TuiState,
    cid: ConversationId,
) {
    state.active_conversation = Some(cid);
    if let Ok(IpcResponseData::Messages { messages }) = ipc
        .request(IpcCommand::GetMessages {
            conversation_id: cid,
            before_seq: None,
            limit: 100,
        })
        .await
    {
        state.messages = messages;
    }
    let _ = ipc
        .request(IpcCommand::MarkRead {
            conversation_id: cid,
        })
        .await;
    if let Some(c) = state
        .conversations
        .iter_mut()
        .find(|c| c.conversation_id == cid)
    {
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
            state.apply_event(ev);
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

                match state.focus {
                    FocusPane::Picker => match key.code {
                        KeyCode::Esc => {
                            if state.filter.is_empty() {
                                state.should_quit = true;
                            } else {
                                state.filter.clear();
                                state.clamp_selection();
                            }
                        }
                        KeyCode::Up => {
                            if state.selected_idx > 0 {
                                state.selected_idx -= 1;
                                if let Some(c) = state.selected_conversation() {
                                    let cid = c.conversation_id;
                                    load_conversation(ipc, state, cid).await;
                                }
                            }
                        }
                        KeyCode::Down => {
                            let len = state.filtered_conversations().len();
                            if state.selected_idx + 1 < len {
                                state.selected_idx += 1;
                                if let Some(c) = state.selected_conversation() {
                                    let cid = c.conversation_id;
                                    load_conversation(ipc, state, cid).await;
                                }
                            }
                        }
                        KeyCode::Enter | KeyCode::Tab => {
                            if let Some(c) = state.selected_conversation() {
                                let cid = c.conversation_id;
                                load_conversation(ipc, state, cid).await;
                                state.focus = FocusPane::Composer;
                            }
                        }
                        KeyCode::Backspace => {
                            state.filter.pop();
                            state.clamp_selection();
                        }
                        KeyCode::Char(ch) => {
                            state.filter.push(ch);
                            state.clamp_selection();
                            if let Some(c) = state.selected_conversation() {
                                let cid = c.conversation_id;
                                load_conversation(ipc, state, cid).await;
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
                                Ok(ComposerAction::Ipc(cmd)) => {
                                    let reload_cid = state.active_conversation;
                                    match ipc.request(cmd).await {
                                        Ok(_) => {
                                            state.notice = None;
                                            if let Some(cid) = reload_cid {
                                                load_conversation(ipc, state, cid).await;
                                            }
                                        }
                                        Err(err) => {
                                            state.notice = Some(format!("Error: {err}"));
                                        }
                                    }
                                }
                                Err(msg) => state.notice = Some(msg),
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

    let filtered = state.filtered_conversations();
    let items: Vec<ListItem<'_>> = filtered
        .iter()
        .enumerate()
        .map(|(i, conv)| {
            let marker = if i == state.selected_idx { ">" } else { " " };
            let dot = if conv.unread_count > 0 { "●" } else { "○" };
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
            ListItem::new(vec![
                Line::from(Span::styled(format!("{marker} {dot} {}{badge}", conv.title), style)),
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
        .active_conversation
        .and_then(|cid| state.conversations.iter().find(|c| c.conversation_id == cid))
        .map(|c| {
            let email = c
                .email
                .as_ref()
                .map(|e| format!(" <{e}>"))
                .unwrap_or_default();
            let trust = if c.verified { "Verified" } else { "Unverified" };
            format!("{}{}  [{trust}]", c.title, email)
        })
        .unwrap_or_else(|| "No conversation selected".into());

    let msg_lines: Vec<Line<'_>> = state
        .messages
        .iter()
        .map(|m| {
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
            } else {
                String::new()
            };
            Line::from(vec![
                Span::styled(
                    format!("{who}: "),
                    Style::default()
                        .fg(if m.outgoing { Color::Green } else { Color::Yellow })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(m.body.clone()),
                Span::styled(status_tag, Style::default().fg(Color::DarkGray)),
            ])
        })
        .collect();

    f.render_widget(
        Paragraph::new(msg_lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(conv_title)),
        right_chunks[0],
    );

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
        .unwrap_or("↑/↓ Pick · Type to filter · Enter to chat · Esc to switch/quit");
    f.render_widget(
        Paragraph::new(format!(" {footer}")).style(Style::default().fg(Color::Yellow)),
        root[2],
    );
}
