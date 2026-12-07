use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "ochat",
    about = "Setup, pairing, contact/invite management, and mailbox host commands for OC"
)]
struct Cli {
    /// Local client state directory.
    #[arg(long, env = "OC_STATE")]
    state: Option<PathBuf>,

    /// Override path to ocd's Unix socket.
    #[arg(long, env = "OC_SOCKET")]
    socket: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Guided setup wizard ("Host mailbox here" or "Join existing mailbox").
    Setup {
        /// Resume an interrupted enrollment claim using saved pending state.
        #[arg(long)]
        resume: bool,
    },
    /// Pair this device using an oc-enroll:// URI or explicit ticket file.
    Pair {
        /// Pairing URI (`oc-enroll://v1?...`) or mailbox HTTPS URL.
        uri_or_url: String,
    },
    /// Show local daemon connection, profile, and unread status.
    Status,
    /// Send a single encrypted text message without opening the TUI.
    Send { target: String, message: String },
    /// Manage contacts, bundles, and contact email metadata.
    Contact {
        #[command(subcommand)]
        action: ContactAction,
    },
    /// Approve a contact (creates mutual epoch once both approve).
    Approve { peer: String },
    /// Remove a contact (cancels undelivered mail and pending invites).
    Remove { peer: String },
    /// Verify or explicitly approve a contact's device fingerprint.
    Verify { peer: String, device_id: Option<String> },
    /// Request an email invitation to an enrolled profile's email address.
    Invite { email: Option<String> },
    /// Redeem an email invitation token (/accept).
    Accept { token: String },
    /// Open a pickup invitation .eml in Overlook (if installed), xdg-open mailto:, or print it.
    ComposeInvite,
    /// Manage small encrypted group conversations (Phase 1G).
    Group {
        #[command(subcommand)]
        action: GroupAction,
    },
    /// Mailbox host owner commands (runs on the always-on mailbox machine).
    Server {
        #[command(subcommand)]
        action: ServerAction,
    },
}

#[derive(Debug, Subcommand)]
enum ContactAction {
    /// Import a peer's initial public prekey bundle.
    Import { bundle: PathBuf },
    /// Save an email address on a local contact record (accessible to user & local agents).
    SetEmail { peer: String, email: String },
    /// List known contacts and their saved email addresses.
    List,
}

#[derive(Debug, Subcommand)]
enum GroupAction {
    Create {
        name: String,
        #[arg(required = true)]
        members: Vec<String>,
    },
    Add { group_id: String, member: String },
    Remove { group_id: String, member: String },
}

#[derive(Debug, Subcommand)]
enum ServerAction {
    Serve {
        #[arg(long, default_value = "127.0.0.1:8443")]
        bind: String,
        #[arg(long)]
        interface: Option<String>,
    },
    InviteDevice { profile: String },
    Enroll {
        bundle: PathBuf,
        ticket_out: PathBuf,
    },
    Revoke { device_id: String },
    SetInviteEmail { profile: String, email: String },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    eprintln!(
        "ochat CLI scaffold (Phase 1A): command {:?} will be wired in Phases 1C–1E.",
        cli.command
    );
    Ok(())
}
