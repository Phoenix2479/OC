use std::path::Path;

use tokio::process::Command;

/// Sends a privacy-safe desktop notification that NEVER places decrypted message bodies
/// or sender identities into process command-line arguments (preventing `/proc/<pid>/cmdline`
/// exposure on Linux).
pub fn notify_new_message(enabled: bool) {
    if !enabled {
        return;
    }
    tokio::spawn(async move {
        let omarchy_bin = Path::new("/usr/share/omarchy/bin/omarchy-notification-send");
        if omarchy_bin.is_file() {
            let _ = Command::new(omarchy_bin)
                .args([
                    "--app-name",
                    "OC",
                    "-i",
                    "oc-app",
                    "-g",
                    "\u{F0B79}",
                    "OC",
                    "New encrypted message",
                    "--exec",
                    "oc-app",
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        } else {
            let _ = Command::new("notify-send")
                .args([
                    "--app-name=OC",
                    "--icon=oc-app",
                    "--hint=string:desktop-entry:oc-app",
                    "OC",
                    "New encrypted message",
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        }
    });
}
