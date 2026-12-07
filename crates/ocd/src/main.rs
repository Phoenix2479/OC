use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(name = "ocd", about = "OC local background messaging daemon")]
struct Cli {
    /// Local client state directory.
    #[arg(long, env = "OC_STATE")]
    state: Option<PathBuf>,

    /// Path to the local same-user Unix domain socket.
    #[arg(long, env = "OC_SOCKET")]
    socket: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    eprintln!(
        "ocd scaffold (Phase 1A): state={:?}, socket={:?}, suite={:?} — daemon runtime will be implemented in Phase 1D.",
        cli.state,
        cli.socket,
        oc_crypto::default_suite()
    );
    Ok(())
}
