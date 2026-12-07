use std::path::PathBuf;

use clap::Parser;
use oc_proto::Address;

#[derive(Debug, Parser)]
#[command(
    name = "oc",
    about = "Interactive OC terminal chat (type-to-filter contact & group picker)"
)]
struct Cli {
    /// Optional contact or group name to jump straight into.
    target: Option<String>,

    /// Override path to ocd's Unix socket.
    #[arg(long, env = "OC_SOCKET")]
    socket: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Some(ref target) = cli.target {
        let addr = Address::parse(target)?;
        eprintln!(
            "oc TUI scaffold (Phase 1A): would open conversation with '{addr}' (socket={:?}). Implemented in Phase 1E.",
            cli.socket
        );
    } else {
        eprintln!(
            "oc TUI scaffold (Phase 1A): would open interactive type-to-filter contact picker (socket={:?}). Implemented in Phase 1E.",
            cli.socket
        );
    }
    Ok(())
}
