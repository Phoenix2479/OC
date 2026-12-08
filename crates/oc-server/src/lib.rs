//! Store-and-forward encrypted mailbox server for `OC`.

pub mod db;
pub mod error;
pub mod http;
pub mod hub;
pub mod mail;
pub mod ratelimit;
pub mod tls;

pub const DEFAULT_PORT: u16 = 8443;

pub use db::{
    AuthenticatedDevice, ContactNotifyTargets, DEFAULT_PROFILE_QUOTA_BYTES, ENROLL_CODE_TTL_SECS,
    ENROLL_RETRY_WINDOW_SECS, INVITE_COOLDOWN_SECS, INVITE_TTL_SECS, MAX_OPKS_PER_UPLOAD,
    MAX_UNCONSUMED_OPKS_PER_DEVICE, MESSAGE_TTL_SECS, MailJob, MailboxStore,
    TOMBSTONE_RETENTION_SECS, now_unix,
};
pub use error::ServerError;
pub use http::{
    AppState, bind_tcp_listener, build_router, serve_proxy_http, serve_tls, spawn_expiry_worker,
};
pub use hub::StreamHub;
pub use mail::{MailTransport, drain_pending_jobs, format_eml, spawn_mail_worker};
pub use ratelimit::{RateLimitConfig, RateLimiter};
pub use tls::{
    GeneratedCert, PinnedServerCertVerifier, build_server_tls_config, cert_pem_fingerprint,
    generate_client_cert, generate_server_cert, load_or_create_server_cert, ring_provider,
};
