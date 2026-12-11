# OC — Native Omarchy Desktop GUI, Shell Bar & Phone Guide (Milestone 3)

`OC` keeps its entire cryptographic engine, keys, and local store inside the lightweight `ocd` background daemon (~10–15 MB RSS). Every UI—whether the terminal TUI (`oc`), the native Qt Quick app (`oc-app`), or the Omarchy top-bar unread indicator (`oc.unread`)—talks strictly over `$XDG_RUNTIME_DIR/oc/daemon.sock` (`0600`, `SO_PEERCRED`-verified NDJSON) and uses **0 MB RAM when closed**.

---

## 1. Native Qt Quick Desktop & Phone App (`oc-app`)

`oc-app` is a single C++ / Qt Quick binary built to Omarchy's native app conventions:
- Follows Omarchy's live theme (`~/.local/state/omarchy/current/theme/colors.toml`), light/dark mode, Hyprland window rounding (`configreloaded` events), and live Omarchy language (`~/.config/omarchy/language`).
- Uses `xdg-desktop-portal` (`org.freedesktop.portal.FileChooser`) over D-Bus for sending photos/files and Opus voice notes; received media is saved explicitly (`0600`, never auto-opened).
- Renders crisp QR codes natively via `libqrencode` for one-time invite codes and Safety Fingerprints (`oc-fp:<peer>:<device_id>:<sha256>`).
- Automatically adapts between a two-pane desktop layout (`>= 680 px`) and a single-pane touch layout (`< 680 px`, e.g. Omarchy Phone `390×844`) with back navigation and a compact overflow menu.

### Build & Local Install (before Arch package)

```bash
cd gui
./bin/test
cmake --install build --prefix ~/.local
```

After installation, `"OC"` appears in the Omarchy app launcher (`Super + Space`).

### Keyboard Shortcuts (`oc-app`)

| Shortcut | Action |
|---|---|
| `Ctrl+K` | Focus instant contact/chat search |
| `Ctrl+Up` / `Ctrl+Down` | Switch to previous / next conversation |
| `Ctrl+N` | Invite or accept code (copy-paste + QR) |
| `Ctrl+G` | Create new encrypted group |
| `Ctrl+I` | Verify safety fingerprints (with QR code) |
| `Ctrl+M` | Manage directional opt-in media permissions |
| `Ctrl+O` | Attach encrypted file via desktop portal |
| `F1` (or `?` when not typing) | Show / hide shortcuts overlay |
| `Escape` | Clear search, close dialog, or go back on phone width |
| `Ctrl+Q` (or `Q` when not typing) | Quit `oc-app` (keeps `ocd` running in background) |

---

## 2. Omarchy Shell Bar Widget (`oc.unread`)

The `oc.unread` bar widget streams privacy-safe unread counts from `ochat bar-status --watch` over `ocd`'s Unix socket with **zero polling** and **zero message plaintext**.

### Enable on Your Omarchy Bar

```bash
mkdir -p ~/.config/omarchy/plugins
ln -sfn /path/to/OC/omarchy/plugin/oc.unread ~/.config/omarchy/plugins/oc.unread
# (Or, if installed via Arch package: /usr/share/oc-chat/omarchy-plugin/oc.unread)

omarchy plugin validate ~/.config/omarchy/plugins/oc.unread
omarchy bar put oc.unread --section right
```

- **Left-click:** Opens a compact popup card showing connection status, unread count, unread conversation names (plain-text sanitized), and one-click **Open OC** / **Open TUI** launchers.
- **Right-click / Middle-click:** Launches `oc-app` directly.

### Privacy-Safe Desktop Notifications & Shortcuts

- Incoming message notifications invoke `omarchy-notification-send --app-name OC -i oc-app ... --exec oc-app` (falling back to `notify-send`) with **no message body and no sender name** in command-line arguments (`/proc/<pid>/cmdline` stays completely clean).
- Optional Hyprland keybindings are provided in [omarchy/bindings.lua](../omarchy/bindings.lua) and [omarchy/hypr-oc.conf](../omarchy/hypr-oc.conf) (`SUPER + SHIFT + M` for `oc-app`, `SUPER + ALT + M` for `oc` TUI).

---

## 3. ARM64 Omarchy Phone Readiness (Phase 3C)

All binaries (`oc-server`, `ocd`, `oc`, `ochat`, `ocbackup`, and `oc-app`) build and test natively on `aarch64` Linux.

### QR Pairing & Key Verification

```bash
# On mailbox host: emit a scannable pairing QR in the terminal
ochat server invite-device alice --url https://chat.example.org --webpki --qr

# Generate a contact invite code with terminal QR
ochat invite-code --qr

# Show a peer's Safety Fingerprint QR (`oc-fp:<peer>:<device_id>:<sha256>`)
ochat verify alice --qr

# Verify a scanned Safety Fingerprint QR in one command (rejects any mismatch)
ochat verify --from-qr "oc-fp:alice:<device_uuid>:<64_hex_sha256>"
```

### Low-Power Mobile Wakeup & UnifiedPush

Run `ocd` with `--low-power` (or `OC_LOW_POWER=1`) on battery-powered devices to stretch idle outbox/backoff timers to 120 s:

```bash
ocd --low-power
```

Whenever the phone resumes from suspend, switches networks, or receives a UnifiedPush wakeup ping, trigger an immediate sync & outbox flush using either:

```bash
# Instant POSIX signal wakeup (zero subprocess IPC needed)
systemctl --user kill -s USR1 ocd.service

# Or synchronous IPC wakeup (returns after catch-up sync completes)
ochat wakeup
```
