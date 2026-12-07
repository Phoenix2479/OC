use std::path::{Path, PathBuf};
use std::process::Command;

pub fn systemd_user_dir() -> PathBuf {
    if let Some(cfg) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(cfg).join("systemd/user");
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".config/systemd/user")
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
        oc_server_bin.display(),
        server_state.display(),
        bind
    );
    if let Some(iface) = interface {
        exec.push_str(&format!(" --interface {iface}"));
    }
    if let Some(dns) = dns_name {
        exec.push_str(&format!(" --dns-name {dns}"));
    }

    format!(
        "[Unit]\n\
         Description=OC encrypted store-and-forward mailbox server\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=full\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Renders the `systemd --user` unit file for `ocd`.
pub fn render_daemon_unit(ocd_bin: &Path, client_state: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=OC local background messaging daemon\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={} --state {}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=full\n\n\
         [Install]\n\
         WantedBy=default.target\n",
        ocd_bin.display(),
        client_state.display()
    )
}

/// Writes a `systemd --user` unit file and attempts `systemctl --user daemon-reload && enable --now`.
/// Returns `Ok(true)` if enabled live, or `Ok(false)` if written to disk without an active systemd session.
pub fn install_and_enable_unit(unit_name: &str, content: &str, enable_now: bool) -> anyhow::Result<(PathBuf, bool)> {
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
            .args(["--user", "enable", "--now", unit_name])
            .status();
        if enable.map(|s| s.success()).unwrap_or(false) {
            return Ok((path, true));
        }
    }
    Ok((path, false))
}
