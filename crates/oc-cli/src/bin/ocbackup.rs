//! `ocbackup`: simple, zero-knowledge encrypted backup & restore tool for OC chat history.
//!
//! Examples:
//!   ocbackup export ~/Backups/                 # creates timestamped .ocbackup in ~/Backups/
//!   ocbackup export /run/media/usb/chats.ocbackup --include-downloads
//!   ocbackup inspect /run/media/usb/chats.ocbackup
//!   ocbackup import /run/media/usb/chats.ocbackup

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use oc_cli::backup_cli::{run_backup_export, run_backup_import, run_backup_inspect};
use oc_cli::paths::default_client_state_dir;

#[derive(Debug, Parser)]
#[command(
    name = "ocbackup",
    version,
    about = "Passphrase-encrypted backup & restore for local OC chat history (never exports private keys)"
)]
struct Cli {
    /// Local OC client state directory (defaults to ~/.local/state/oc).
    #[arg(long, global = true)]
    state: Option<PathBuf>,

    /// Read backup passphrase from the named environment variable (non-interactive).
    #[arg(long, global = true)]
    passphrase_env: Option<String>,

    /// Read backup passphrase from a single line on stdin (non-interactive).
    #[arg(long, global = true)]
    passphrase_stdin: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Export encrypted chat history, contacts, and conversations to a destination file or folder.
    Export {
        /// Destination file path (e.g. ~/USB/my-chats.ocbackup) or existing directory.
        destination: PathBuf,
        /// Also bundle saved attachments from `<state>/downloads/` inside the encrypted archive.
        #[arg(long)]
        include_downloads: bool,
    },
    /// Decrypt and merge a `.ocbackup` archive into your local OC database (idempotent).
    Import {
        /// Path to the `.ocbackup` file to restore.
        archive: PathBuf,
    },
    /// Verify and summarize a `.ocbackup` archive without modifying local OC state.
    Inspect {
        /// Path to the `.ocbackup` file to inspect.
        archive: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let state_dir = cli.state.unwrap_or_else(default_client_state_dir);
    match cli.command {
        Command::Export {
            destination,
            include_downloads,
        } => run_backup_export(
            &state_dir,
            &destination,
            include_downloads,
            cli.passphrase_env.as_deref(),
            cli.passphrase_stdin,
        ),
        Command::Import { archive } => run_backup_import(
            &state_dir,
            &archive,
            cli.passphrase_env.as_deref(),
            cli.passphrase_stdin,
        ),
        Command::Inspect { archive } => run_backup_inspect(
            &archive,
            cli.passphrase_env.as_deref(),
            cli.passphrase_stdin,
        ),
    }
}
