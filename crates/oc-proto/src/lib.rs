//! Shared protocol types, boundary validation, signed roster schemas, wire DTOs,
//! and local daemon NDJSON IPC contracts for `OC`.

pub mod error;
pub mod id;
pub mod ipc;
pub mod roster;
pub mod validate;
pub mod wire;

pub use error::ProtoError;
pub use id::{
    Address, BlobId, ClaimId, ConversationId, DeviceId, EmailAddress, EnrollUri, EpochId,
    MailboxId, MessageId, PermitId, ProfileName, Sha256Hex, validate_mailbox_origin,
};
pub use ipc::{
    ConnectionState, ConversationView, IPC_MAX_LINE_BYTES, IpcCommand, IpcEvent, IpcRequest,
    IpcResponse, IpcResponseData, MessageView, PeerDeviceStatus, StatusSnapshot,
};
pub use roster::{DeviceRoster, GroupRoster, OneTimePrekey, PrekeyBundle, RosterDeviceEntry};
pub use validate::{
    ConversationKind, DeliveryStatus, MAX_GROUP_MEMBERS, MAX_MEDIA_BLOB_BYTES,
    MAX_MEDIA_FILENAME_BYTES, MAX_TEXT_BYTES, MAX_WRAPPED_KEYS, MessageKind, SuiteId,
    ogg_page_crc32, sanitize_media_filename, validate_chat_text, validate_media_filename,
    validate_ogg_opus_bytes,
};
pub use wire::{
    AcceptInviteRequest, AcceptInviteResponse, BodyAadContext, CERT_EXPIRY_WARN_DAYS,
    ContactsResponse, ConversationSummaryWire, DeviceBundlesResponse, EnrollClaimRequest,
    EnrollClaimResponse, GrantPermitRequest, HTTP_AUTH_DEVICE_HEADER, HTTP_AUTH_MAX_SKEW_SECS,
    HTTP_AUTH_SIGNATURE_HEADER, HTTP_AUTH_TIMESTAMP_HEADER, HTTP_MEDIA_PERMIT_HEADER,
    InboxEnvelope, InboxResponse, InviteRequest, IssueInviteCodeResponse, MAX_RECEIPT_BATCH,
    ML_KEM_768_CT_BYTES, MediaAttachmentMeta, MediaPermitRevocationWire, MediaPermitWire,
    PermitsResponse, PlaintextFrame, PqxdhInitHeader, RatchetHeader, ReceiptItem, ReceiptsRequest,
    ReceiptsResponse, RevokePermitRequest, RotateCertRequest, RotateCertResponse,
    SendMessageRequest, SendMessageResponse, ServerStreamEvent, StaleDevicesError,
    UploadBlobResponse, WRAPPED_KEY_CT_BYTES, WrappedKeyEntry, WrapperAadContext,
    canonical_http_auth_bytes, canonical_media_permit_bytes,
    canonical_media_permit_revocation_bytes, canonical_rotate_cert_bytes,
};
