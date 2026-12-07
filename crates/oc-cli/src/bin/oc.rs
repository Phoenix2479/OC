use std::path::PathBuf;

use clap::Parser;
use oc_cli::paths::default_socket_path;
use oc_cli::tui::run_tui;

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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let socket = cli.socket.unwrap_or_else(default_socket_path);
    run_tui(&socket, cli.target.as_deref()).await
}
