use std::fs::OpenOptions;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ocd::{DaemonConfig, DaemonEngine, KeyStoreMode, serve_ipc_socket};
use tokio::sync::oneshot;

#[derive(Debug, Parser)]
#[command(name = "ocd", about = "OC local background messaging daemon")]
struct Cli {
    /// Local client state directory.
    #[arg(long, env = "OC_STATE")]
    state: Option<PathBuf>,

    /// Path to the local same-user Unix domain socket.
    #[arg(long, env = "OC_SOCKET")]
    socket: Option<PathBuf>,

    /// Force private 0600 file keystore instead of OS Secret Service (oo7).
    #[arg(long)]
    file_keystore: bool,

    /// Disable desktop notifications.
    #[arg(long)]
    no_notifications: bool,
}

fn default_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(dir).join("oc");
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".local/state/oc")
}

fn default_socket_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir).join(ocd::DEFAULT_SOCKET_RELPATH);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            let runtime = PathBuf::from(format!("/run/user/{}", meta.uid()));
            if runtime.is_dir() {
                return runtime.join(ocd::DEFAULT_SOCKET_RELPATH);
            }
        }
    }
    default_state_dir().join("daemon.sock")
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let state_dir = cli.state.unwrap_or_else(default_state_dir);
    let socket_path = cli.socket.unwrap_or_else(default_socket_path);

    // Single-instance advisory file lock (safe stdlib flock, prevents two ocd daemons racing on SQLite/OPKs).
    std::fs::create_dir_all(&state_dir)?;
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
    let lock_path = state_dir.join("ocd.lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .open(&lock_path)?;
    if lock_file.try_lock().is_err() {
        anyhow::bail!(
            "another ocd instance is already running for {}",
            state_dir.display()
        );
    }

    let mut cfg = DaemonConfig::new(state_dir);
    if cli.file_keystore {
        cfg.keystore_mode = KeyStoreMode::FileOnly;
    }
    cfg.notifications_enabled = !cli.no_notifications;

    let engine = DaemonEngine::open(cfg).await?;

    let (ws_stop_tx, ws_stop_rx) = oneshot::channel();
    let (ipc_stop_tx, ipc_stop_rx) = oneshot::channel();

    let sync_handle = tokio::spawn(Arc::clone(&engine).run_sync_loop(ws_stop_rx));
    let ipc_engine = Arc::clone(&engine);
    let sock_clone = socket_path.clone();
    let ipc_handle =
        tokio::spawn(async move { serve_ipc_socket(&sock_clone, ipc_engine, ipc_stop_rx).await });

    tracing::info!(socket = %socket_path.display(), "ocd running");
    wait_for_shutdown_signal().await;

    let _ = ws_stop_tx.send(());
    let _ = ipc_stop_tx.send(());
    let _ = sync_handle.await;
    let _ = ipc_handle.await?;
    drop(lock_file);
    Ok(())
}
