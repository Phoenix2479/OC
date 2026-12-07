use std::path::PathBuf;

pub fn default_client_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(dir).join("oc");
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".local/state/oc")
}

pub fn default_server_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(dir).join("oc-server");
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".local/state/oc-server")
}

pub fn default_socket_path() -> PathBuf {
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
    default_client_state_dir().join("daemon.sock")
}
