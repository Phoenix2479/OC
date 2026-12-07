use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "oc-server", about = "OC store-and-forward encrypted mailbox server")]
struct Cli {
    /// Host state directory containing mailbox.db and TLS certs.
    #[arg(long, env = "OC_SERVER_STATE")]
    state: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the HTTPS + WebSocket mailbox listener.
    Serve {
        /// Address and port to bind (e.g. 100.x.y.z:8443 or 127.0.0.1:8443).
        #[arg(long, default_value = "127.0.0.1:8443")]
        bind: String,
        /// Optional network interface restriction (e.g. tailscale0).
        #[arg(long)]
        interface: Option<String>,
    },
    /// Generate a 15-minute single-use oc-enroll:// URI for a profile's new device.
    InviteDevice { profile: String },
    /// Explicitly enroll a device from a prekey bundle file.
    Enroll {
        bundle: PathBuf,
        ticket_out: PathBuf,
    },
    /// Revoke an enrolled device UUID.
    Revoke { device_id: String },
    /// Bind an email address to an enrolled profile for contact invitations.
    SetInviteEmail { profile: String, email: String },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    eprintln!(
        "oc-server scaffold (Phase 1A): command {:?} will be implemented in Phase 1C (suite {:?}).",
        cli.command,
        oc_crypto::default_suite()
    );
    Ok(())
}
