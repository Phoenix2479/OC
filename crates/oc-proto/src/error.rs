use thiserror::Error;

/// Domain and protocol validation errors in `oc-proto`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("invalid profile name '{0}': must match [a-z][a-z0-9_-]{{0,31}}")]
    InvalidProfileName(String),

    #[error("invalid address '{0}': expected '<profile>' or '<profile>@<host>'")]
    InvalidAddress(String),

    #[error("invalid email address '{0}'")]
    InvalidEmail(String),

    #[error("invalid mailbox id '{0}': must match [a-z][a-z0-9_-]{{0,31}}")]
    InvalidMailboxId(String),

    #[error("invalid sha256 hex digest: expected 64 lowercase hex characters")]
    InvalidSha256Hex,

    #[error("invalid enrollment uri: {0}")]
    InvalidEnrollUri(String),

    #[error("invalid chat text: {0}")]
    InvalidChatText(String),

    #[error("unsupported cipher suite id: {0}")]
    UnsupportedSuiteId(u16),

    #[error("invalid roster: {0}")]
    InvalidRoster(String),

    #[error("invalid message envelope: {0}")]
    InvalidEnvelope(String),

    #[error("invalid base64 payload: {0}")]
    InvalidBase64(String),
}
