use serde::{Deserialize, Serialize};

use crate::id::{
    Address, ConversationId, DeviceId, EmailAddress, MailboxId, MessageId, ProfileName, Sha256Hex,
};
use crate::roster::RosterDeviceEntry;
use crate::validate::{ConversationKind, DeliveryStatus, MessageKind};
use crate::wire::{MediaPermitWire, PermitsResponse};

/// Maximum single NDJSON line accepted over `$XDG_RUNTIME_DIR/oc/daemon.sock` (1 MiB).
pub const IPC_MAX_LINE_BYTES: usize = 1024 * 1024;

/// Client-to-daemon NDJSON request wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRequest {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_id: Option<MailboxId>,
    #[serde(flatten)]
    pub command: IpcCommand,
}

impl IpcRequest {
    pub fn new(id: u64, command: IpcCommand) -> Self {
        Self {
            id,
            mailbox_id: None,
            command,
        }
    }

    pub fn for_mailbox(id: u64, mailbox_id: Option<MailboxId>, command: IpcCommand) -> Self {
        Self {
            id,
            mailbox_id,
            command,
        }
    }
}

/// Commands exposed by `ocd` over the local same-user Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcCommand {
    Status,
    ListMailboxes,
    ReloadMailboxes,
    ListConversations,
    GetMessages {
        conversation_id: ConversationId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_seq: Option<i64>,
        #[serde(default = "default_page_limit")]
        limit: u32,
    },
    SendText {
        conversation_id: ConversationId,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<MessageId>,
    },
    MarkRead {
        conversation_id: ConversationId,
    },
    CreateGroup {
        name: String,
        members: Vec<ProfileName>,
    },
    AddGroupMember {
        group_id: ConversationId,
        member: ProfileName,
    },
    RemoveGroupMember {
        group_id: ConversationId,
        member: ProfileName,
    },
    ApproveContact {
        peer: ProfileName,
    },
    RemoveContact {
        peer: ProfileName,
    },
    InviteEmail {
        email: EmailAddress,
    },
    IssueInviteCode,
    AcceptInvite {
        token: String,
    },
    SetContactEmail {
        peer: ProfileName,
        email: EmailAddress,
    },
    VerifyDevice {
        peer: ProfileName,
        device_id: DeviceId,
        /// Optional expected Safety Fingerprint (SHA-256 hex) confirmed by the user; if set,
        /// `ocd` refuses to trust the device unless the exact fingerprint matches.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_fingerprint: Option<Sha256Hex>,
    },
    ListPeerDevices {
        peer: ProfileName,
    },
    PinDevice {
        peer: ProfileName,
        entry: RosterDeviceEntry,
    },
    AuthorizeOwnDevice {
        entry: RosterDeviceEntry,
    },
    RevokeOwnDevice {
        device_id: DeviceId,
    },
    GrantMediaPermit {
        sender: ProfileName,
        allow_file: bool,
        allow_voice: bool,
        #[serde(default)]
        online_only: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    RevokeMediaPermit {
        sender: ProfileName,
    },
    ListMediaPermits,
    SendMedia {
        conversation_id: ConversationId,
        kind: MessageKind,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caption: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<MessageId>,
    },
    DownloadMedia {
        message_id: MessageId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_dir: Option<String>,
    },
    /// Zero-downtime rotation of this device's client mTLS certificate and signed prekey (SPK).
    RotateCert,
    /// Permanently erases all local messages, drafts, and downloaded media for a single conversation
    /// on this device (`PRAGMA secure_delete = ON; VACUUM;`), leaving the encrypted session intact.
    EraseConversation {
        conversation_id: ConversationId,
    },
    /// Permanently erases ALL local chat history, drafts, outbox, and downloaded media on this
    /// device (optionally scoped to the request's `mailbox_id` when set).
    EraseAll,
    /// Triggers an immediate catch-up sync & outbox flush across mailboxes (used by mobile
    /// wakeup hooks, UnifiedPush receivers, and `ochat wakeup`).
    SyncNow,
    /// Gracefully stops the running `ocd` daemon and drops all in-memory key material (used by
    /// `ochat erase --all --nuke-identity` so panic wipe never leaves live keys in RAM).
    Shutdown,
    Subscribe,
}

fn default_page_limit() -> u32 {
    50
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Connected,
    Reconnecting,
    Offline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub mailbox_id: MailboxId,
    pub profile: ProfileName,
    pub device_id: DeviceId,
    pub mailbox_url: String,
    pub connection: ConnectionState,
    pub total_unread: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_days_remaining: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_warning: Option<String>,
    /// Canonicalized local state directory owned by this daemon (used by destructive CLI commands
    /// such as `ochat erase` to verify they are targeting the intended profile's daemon).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationView {
    pub mailbox_id: MailboxId,
    pub conversation_id: ConversationId,
    pub kind: ConversationKind,
    pub title: String,
    pub members: Vec<Address>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<EmailAddress>,
    pub active: bool,
    pub verified: bool,
    pub unread_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageView {
    pub seq: i64,
    pub id: MessageId,
    pub conversation_id: ConversationId,
    pub sender: Address,
    pub outgoing: bool,
    pub kind: MessageKind,
    pub body: String,
    pub status: DeliveryStatus,
    pub timestamp_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<MessageId>,
}

/// Daemon-to-client NDJSON response wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<IpcResponseData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDeviceStatus {
    pub device_id: DeviceId,
    pub fingerprint: Sha256Hex,
    pub trusted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponseData {
    Status(StatusSnapshot),
    Mailboxes {
        mailboxes: Vec<StatusSnapshot>,
    },
    Conversations {
        conversations: Vec<ConversationView>,
    },
    Messages {
        messages: Vec<MessageView>,
    },
    Queued {
        id: MessageId,
    },
    Ok,
    DeviceFingerprint {
        peer: ProfileName,
        device_id: DeviceId,
        fingerprint: Sha256Hex,
        trusted: bool,
    },
    PeerDevices {
        peer: ProfileName,
        roster_seq: u64,
        devices: Vec<PeerDeviceStatus>,
    },
    InviteCode {
        token: String,
        expires_at: i64,
    },
    Permit(MediaPermitWire),
    Permits(PermitsResponse),
    MediaSaved {
        message_id: MessageId,
        path: String,
        filename: String,
        mime_type: String,
        size_bytes: u64,
    },
    CertRotated {
        device_id: DeviceId,
        new_tls_cert_fp: Sha256Hex,
        spk_id: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_days_remaining: Option<i64>,
    },
    Erased {
        messages_deleted: u64,
        files_shredded: u64,
    },
}

/// Live push events emitted by `ocd` to subscribed clients (`oc` TUI & future Qt Quick GUI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum IpcEvent {
    MessageReceived {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mailbox_id: Option<MailboxId>,
        conversation_id: ConversationId,
        message: MessageView,
    },
    MessageStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mailbox_id: Option<MailboxId>,
        conversation_id: ConversationId,
        id: MessageId,
        status: DeliveryStatus,
    },
    ContactUpdated {
        conversation: ConversationView,
    },
    DeviceAlert {
        peer: ProfileName,
        reason: String,
        device_id: DeviceId,
        fingerprint: Sha256Hex,
    },
    ConnectionChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mailbox_id: Option<MailboxId>,
        state: ConnectionState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    ConversationErased {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mailbox_id: Option<MailboxId>,
        conversation_id: ConversationId,
    },
    AllHistoryErased {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mailbox_id: Option<MailboxId>,
    },
}
