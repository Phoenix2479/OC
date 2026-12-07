# OC Architecture & Design Rationale

This document captures the architectural decisions behind `OC`, why they were made, and what lessons were carried over from earlier prototypes and Omarchy ecosystem references.

---

## 1. Core Mental Model: Store-and-Forward Mailbox

Two devices are rarely online at the exact same second (laptops sleep, phones lose signal, machines reboot). Rather than requiring both peers to be online simultaneously (pure P2P) or storing permanent chat logs on a central server (Matrix/Slack/Telegram), `OC` uses the **iMessage / Signal store-and-forward mailbox model**:

- **The mailbox server (`oc-server`) is a temporary, untrusted drop-box.** It holds sealed, end-to-end encrypted envelopes only until every target device picks them up (or until a TTL expires), then deletes the payload.
- **Readable history lives only on the user's devices.** Each device decrypts envelopes locally into its own local SQLite database owned by `ocd`.
- **Every user interacts with one local daemon (`ocd`).** Both the terminal `oc` chat TUI (and `ochat` setup CLI) and the future Qt Quick GUI are thin frontends talking to `ocd` over a local Unix socket.

---

## 2. Why Move Directly to Rust Now (Instead of Another Python Pass)

The Python pilot (`omarchy-mailbox-alpha`) already proved the store-and-forward mailbox flow, mutual-consent epochs, directional media permits, and real 3-machine Tailscale delivery. Building the next iteration in Python would mean:
- Fighting Python packaging/C bindings for Hybrid PQC (`ML-KEM-768`), Double Ratchet, `oo7` keyring, and `SO_PEERCRED` sockets, and
- Immediately throwing that code away to rewrite in Rust for low RAM and ARM64 phone deployment.

Starting `OC` directly in Rust (`rustc 1.100+` is already installed locally) means we test end-to-end in Rust from day one (`cargo test` integration harnesses + real multi-machine runs) and never build the protocol twice.

### Resource & Packaging Targets

| Component | Tech | Target Idle RAM | Platform Support |
|---|---|---|---|
| `ocd` (background daemon) | Rust (`tokio`) | ~3–6 MB | `x86_64` + `aarch64` Linux |
| `oc` / `ochat` (terminal TUI & setup CLI) | Rust (`ratatui` + `clap`) | ~5 MB (only while open) | `x86_64` + `aarch64` Linux |
| `oc-server` (mailbox) | Rust (`axum` + SQLite WAL) | ~5–10 MB | Any Linux VPS, home box, Raspberry Pi, Mac mini |
| Desktop/Phone GUI (M3) | Qt Quick / QML | 0 MB closed / ~30–50 MB open | Omarchy Desktop & Omarchy Phone |

---

## 3. Security Model & Defense in Depth

`OC` separates **network access control ("who can knock on the door")** from **message confidentiality & authenticity ("who can read or forge a letter")**:

1. **Layer 1 — Transport & Device Allowlisting (mTLS / TLS 1.3):**
   - Similar to SSH `authorized_keys` + Tailscale ACLs, every device generates a device certificate at setup and must be explicitly enrolled on the mailbox.
   - Clients pin the server's certificate (or validate standard WebPKI HTTPS on a public VPS), and the server authenticates every device with its enrolled certificate + per-device Bearer token.
2. **Layer 2 — End-to-End Hybrid Post-Quantum Encryption (Choice A):**
   - Even if the mailbox server (especially a rented VPS) is completely compromised, the attacker **cannot read** stored/in-flight messages, **cannot forge** messages from a contact, **cannot replay** old envelopes under a new relationship epoch, and **cannot decrypt past traffic** if a device key is later stolen.
3. **Layer 3 — Explicit Mutual Consent:**
   - Both people must approve each other before text messages flow (creating a shared `epoch` ID).
   - Removing a contact invalidates the `epoch` immediately, cancelling any undelivered messages in transit; re-approving creates a brand-new `epoch`.
   - File attachments and voice notes (Milestone 2) remain disabled by default and require explicit, directional, rotatable permits per contact.
4. **Layer 4 — Local Endpoint Hygiene & Same-User Trust Boundary:**
   - Private keys stored in the desktop/mobile OS keyring via `oo7` (freedesktop Secret Service), with a `0600` encrypted/protected fallback only when no keyring daemon is available.
   - Local daemon socket created under `$XDG_RUNTIME_DIR/oc/daemon.sock` with mode `0600`, `umask 0077`, and strict `SO_PEERCRED` UID verification (rejecting any process not owned by the same OS user).
   - **Explicit same-user trust decision (including local AI agents):** `SO_PEERCRED` isolates *other OS users*, not processes running under *your own* OS user account. Any local script or AI agent running as your user that connects to `daemon.sock` can look up contact emails, read decrypted chat history, and send messages as you (the same trust boundary as local files under `~/.local/state`). If tighter agent sandboxing is desired later, a separate read-only or confirmation-gated socket can be added without changing the core IPC schema.
   - Desktop notifications **never pass decrypted message text on the command line** (preventing `/proc/<pid>/cmdline` leaks discovered in earlier Omarchy plugins); notifications show generic private alerts (e.g., `"New OC message"`) or use D-Bus directly without exposing argv.

---

## 4. Phased Deployment Modes: Tailscale First (M1), Public VPS Next (M2)

Unlike the alpha (which hardcoded `.ts.net` and `tailscale0`), `OC`'s wire protocol is standard **HTTPS + WebSocket (`wss://`)** from day one, with a flexible `--bind <ip:port>` listener (and optional `--interface tailscale0` only when Tailscale-only isolation is explicitly desired):

| Phase & Mode | Where `oc-server` runs | TLS / Domain Requirement | Best For |
|---|---|---|---|
| **M1 — Private Tailnet / Direct Mode** | Home machine (e.g. `host-a`) or LAN/Tailscale box | Auto-generated TLS 1.3 cert pinned during pairing (**$0, no domain needed**) | Proving rock-solid machine-to-machine E2EE on your own machines with zero open public ports |
| **M2 — Public HTTPS VPS Mode** | Any VPS (e.g. existing 30 TB VPS) | **Option A:** No domain needed — pinned self-signed TLS 1.3 cert on raw VPS IP (`https://<ip>:8443`)<br>**Option B:** Custom domain + standard Let's Encrypt / reverse proxy (`https://chat.yourdomain.com`) | Reaching friends, other Omarchy users, mobile 5G, and users running commercial VPNs (Mullvad/Proton/Nord) that conflict with Tailscale |

Both modes share the exact same wire protocol and the exact same Hybrid PQC E2EE inside the envelopes—moving onto a VPS in M2 requires zero protocol or crypto changes.

### One-Step Guided Setup (`ochat setup`)
Users never manually edit `systemd` unit files or guess which daemon to start. Running `ochat setup` walks them through a 2-choice wizard:
1. **Host a mailbox on this machine** → generates keys & server TLS cert, initializes `oc-server` and `ocd`, enables both `systemd --user` services, pairs this device automatically, and prints an enrollment code for additional devices/friends.
2. **Join an existing mailbox** → prompts for the mailbox URL + enrollment code, enables `ocd` only, and pairs immediately.

### Who is the "Mailbox Owner" (Host)?
**Not every user needs to run a 24/7 machine.** One `oc-server` instance (running on `host-a` in M1 or on a single VPS in M2) serves an entire group, family, or circle—just like one post office serves a neighborhood.
- **Only the mailbox owner (1 machine per group)** runs `oc-server` 24/7 and decides which profiles/devices are allowed to enroll (`ochat server invite-device` / `ochat server enroll`).
- **Every other user** (and every additional device like a laptop or Omarchy Phone) only runs the tiny client (`ocd` + `oc`), which can sleep and go offline freely.
- Starting in **M2 (Multi-Mailbox)**, a single user's `ocd` can connect to **multiple mailboxes at once** (e.g., Dave's server + John's server + a shared community server) inside one unified `oc` contact list—so users are never locked into a single host.
- Even though the mailbox owner controls *access* to the server, Hybrid PQC E2EE guarantees the mailbox owner **cannot read or forge** anyone's messages.

---

## 5. Designing for Omarchy Phone (ARM64 Linux) from Day One

Because Omarchy Phone targets Linux (`aarch64`), `ocd` and `oc-cli` compile directly for it with zero rewrite—provided we respect three mobile realities in Milestone 1:

1. **Event-driven push, not 2-second polling:** `ocd` maintains a single persistent WebSocket (`wss://.../v1/stream`) with exponential backoff and ping/pong keepalives (falling back to HTTP sync only on reconnect). Idle battery impact is near zero.
2. **Multi-device self-sync & live device lists:** A user may run `OC` on both an Omarchy laptop and an Omarchy Phone. Outgoing messages are encrypted to **both** the recipient's active devices **and** the sender's other active devices so conversation history stays consistent across devices. Revoking a lost phone updates the device list without breaking messaging to the remaining laptop.
3. **Resilient offline queue:** Messages composed offline (airplane mode, train, sleeping VPS) stay safely queued in local SQLite and flush automatically when connectivity returns.

---

## 6. Lessons Imported from Reference Codebases

| Source | What We Keep | Pitfall We Explicitly Avoid |
|---|---|---|
| `omarchy-mailbox-alpha` | Mutual consent `epoch`s, directional media `permit`s, post-decryption payload validation, real end-to-end integration test suite | Static unsigned RSA keys, no forward secrecy, `BEGIN IMMEDIATE` write locks on reads/I/O, no SQLite WAL, unbounded envelope retention, hardcoded `.ts.net`/`tailscale0`, device revocation bricking sends |
| `yapperd` / `yapper` | Rust `systemd --user` daemon, `0600` `SO_PEERCRED` Unix socket, `oo7` Secret Service keyring, typed JSON-lines IPC, bounded media fetching, clean daemon-to-UI separation | Matrix UX complexity (homeservers/MXIDs/SAS), 3.4k-LOC monolithic `core.rs`, leaking plaintext into notification CLI args, un-locked synchronous file writes inside async sync loops |
| `omachat-ui` | Strict boundary validation before UI rendering, privacy-safe desktop notifications, WCAG contrast & bounded paste habits, automated headless UI/model tests | Fragile reverse-engineered third-party protocol bridges, copy-pasted per-service state machines |
