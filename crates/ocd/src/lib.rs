//! Local user background daemon (`ocd`) for `OC`.

pub mod backup;
pub mod engine;
pub mod hub;
pub mod ipc;
pub mod net;
pub mod notify;
pub mod secrets;
pub mod store;
pub mod tls;

pub const DEFAULT_SOCKET_RELPATH: &str = "oc/daemon.sock";

pub use backup::{
    BackupImportReport, BackupSummary, NukeReport, export_encrypted_backup,
    export_encrypted_backup_with_iterations, import_encrypted_backup, inspect_encrypted_backup,
    nuke_local_state, shred_directory_files, shred_file,
};
pub use engine::{DaemonConfig, DaemonEngine};
pub use hub::DaemonHub;
pub use ipc::{serve_ipc_hub, serve_ipc_socket};
pub use net::{MailboxClient, SendOutcome};
pub use secrets::{
    AccountSecretBundle, KeyStore, KeyStoreMode, PendingCertRotation, PendingEnrollment,
};
pub use store::{
    AccountRow, DeviceAlertRow, LocalConversation, LocalGrantedPermit, LocalStore,
    MediaAttachmentRow, OutboxRow,
};
pub use tls::{build_client_tls_config, generate_client_tls_cert};
