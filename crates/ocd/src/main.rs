use std::fs::OpenOptions;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ocd::{DaemonConfig, DaemonHub, KeyStoreMode, serve_ipc_hub};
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

    /// Mobile / battery-friendly mode: stretches idle timers and relies on SIGUSR1 / `ochat wakeup` / UnifiedPush.
    #[arg(long, env = "OC_LOW_POWER")]
    low_power: bool,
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
    cfg.low_power = cli.low_power;

    let hub = DaemonHub::open_all(cfg).await?;

    let (ws_stop_tx, ws_stop_rx) = oneshot::channel();
    let (ipc_stop_tx, ipc_stop_rx) = oneshot::channel();

    let sync_handle = tokio::spawn(Arc::clone(&hub).run_sync_loops(ws_stop_rx));
    let ipc_hub = Arc::clone(&hub);
    let sock_clone = socket_path.clone();
    let ipc_handle =
        tokio::spawn(async move { serve_ipc_hub(&sock_clone, ipc_hub, ipc_stop_rx).await });

    // Listen for SIGUSR1 so mobile suspend/resume hooks or UnifiedPush distributors can wake
    // every mailbox sync loop immediately without polling.
    #[cfg(unix)]
    let sigusr1_handle = {
        let wake_hub = Arc::clone(&hub);
        let mut stop_rx = hub.subscribe_shutdown();
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let Ok(mut sig) = signal(SignalKind::user_defined1()) else {
                return;
            };
            loop {
                let woken = tokio::select! {
                    _ = stop_rx.wait_for(|v| *v) => false,
                    res = sig.recv() => res.is_some(),
                };
                if !woken {
                    break;
                }
                tracing::info!("ocd received SIGUSR1 mobile wakeup; syncing mailboxes");
                wake_hub.trigger_wakeup_all().await;
            }
        })
    };

    tracing::info!(socket = %socket_path.display(), low_power = cli.low_power, "ocd running");
    let mut hub_shutdown_rx = hub.subscribe_shutdown();
    tokio::select! {
        _ = wait_for_shutdown_signal() => {}
        _ = hub_shutdown_rx.wait_for(|v| *v) => {
            tracing::info!("ocd received IPC shutdown request");
        }
    }

    let _ = ws_stop_tx.send(());
    let _ = ipc_stop_tx.send(());
    #[cfg(unix)]
    sigusr1_handle.abort();
    let _ = sync_handle.await;
    let _ = ipc_handle.await?;
    drop(lock_file);
    Ok(())
}
