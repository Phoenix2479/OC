//! Shared modules for the `oc` interactive TUI and `ochat` guided setup & management CLI.

pub mod backup_cli;
pub mod invite_compose;
pub mod ipc_client;
pub mod paths;
pub mod systemd;
pub mod tui;

pub const APP_NAME: &str = "OC";
