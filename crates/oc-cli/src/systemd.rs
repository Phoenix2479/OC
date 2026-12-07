use std::path::{Path, PathBuf};
use std::process::Command;

pub fn systemd_user_dir() -> PathBuf {
    if let Some(cfg) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(cfg).join("systemd/user");
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".config/systemd/user")
}

fn quote_systemd_arg(arg: &str) -> String {
    let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Checks whether systemd user lingering is enabled for the current `$USER` so background
/// user services (`oc-server.service`, `ocd.service`) continue running after logout.
pub fn is_linger_enabled() -> Option<bool> {
    let user = std::env::var("USER").ok()?;
    if user.is_empty() {
        return None;
    }
    Some(Path::new("/var/lib/systemd/linger").join(user).is_file())
}

/// Renders the `systemd --user` unit file for `oc-server`.
pub fn render_server_unit(
    oc_server_bin: &Path,
    server_state: &Path,
    bind: &str,
    interface: Option<&str>,
    dns_name: Option<&str>,
) -> String {
    let mut exec = format!(
        "{} --state {} serve --bind {}",
        quote_systemd_arg(&oc_server_bin.display().to_string()),
        quote_systemd_arg(&server_state.display().to_string()),
        quote_systemd_arg(bind),
    );
    if let Some(iface) = interface {
        exec.push_str(&format!(" --interface {}", quote_systemd_arg(iface)));
    }
    if let Some(dns) = dns_name {
        exec.push_str(&format!(" --dns-name {}", quote_systemd_arg(dns)));
    }

    format!(
        "[Unit]\n\
         Description=OC encrypted store-and-forward mailbox server\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Renders the `systemd --user` unit file for `ocd`.
pub fn render_daemon_unit(ocd_bin: &Path, client_state: &Path, file_keystore: bool) -> String {
    let mut exec = format!(
        "{} --state {}",
        quote_systemd_arg(&ocd_bin.display().to_string()),
        quote_systemd_arg(&client_state.display().to_string()),
    );
    if file_keystore {
        exec.push_str(" --file-keystore");
    }
    format!(
        "[Unit]\n\
         Description=OC local background messaging daemon\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Writes a `systemd --user` unit file and attempts `daemon-reload`, `enable`, and `restart`
/// (restarting guarantees re-running setup picks up updated config and keys immediately).
/// Returns `Ok(true)` if enabled and started/restarted live, or `Ok(false)` if written to disk
/// without an active systemd user manager.
pub fn install_and_enable_unit(
    unit_name: &str,
    content: &str,
    enable_now: bool,
) -> anyhow::Result<(PathBuf, bool)> {
    let dir = systemd_user_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(unit_name);
    std::fs::write(&path, content)?;

    if !enable_now {
        return Ok((path, false));
    }

    let reload = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    if reload.map(|s| s.success()).unwrap_or(false) {
        let enable = Command::new("systemctl")
            .args(["--user", "enable", unit_name])
            .status();
        let restart = Command::new("systemctl")
            .args(["--user", "restart", unit_name])
            .status();
        if enable.map(|s| s.success()).unwrap_or(false)
            && restart.map(|s| s.success()).unwrap_or(false)
        {
            return Ok((path, true));
        }
    }
    Ok((path, false))
}
