# Milestone 1 — Execution Plan

**Goal:** Ship a working, end-to-end encrypted, Rust-based messaging stack (`oc-server`, `ocd`, `ochat` guided setup/admin CLI, and `oc` interactive chat TUI) proven end-to-end on **3 real Omarchy machines over Tailscale** (**Milestone 1.0 checkpoint = Phase 1F**), with Hybrid PQC E2EE (`X25519 + ML-KEM-768 + Ed25519` + Signal Double Ratchet), cryptographically authorized device rosters, email invitations, and 1-on-1 DMs—followed immediately by **5+ member group chats (Milestone 1.1 = Phase 1G)** on the exact same wire format.

---

## 1. Scope Boundaries

### Included in Milestone 1
- **Hybrid PQC E2EE (`suite_id = 1`)** using the unified `Conversation` + `encrypted_body + wrapped_keys[]` format (authenticated, forward-secret, AAD-bound)—handles multi-device 1-on-1 DMs, self-sync, and 5+ member groups with the exact same crypto.
- **Always-on Rust mailbox (`oc-server`)** with flexible `--bind <addr:port>` TLS 1.3 (optional `--interface tailscale0`, auto-generated pinned cert—zero domain required and no hardcoded `.ts.net`), SQLite WAL, HTTP + WebSocket real-time push, auto-purge on delivery, and 30-day TTL expiry.
- **One-step guided `ochat setup` wizard:** Automatically configures & enables `systemd --user` services when users pick **"Host a mailbox on this machine"** (`oc-server` + `ocd`) or **"Join an existing mailbox"** (`ocd` only).
- **Email invitations & contact email metadata (Overlook-optional):**
  - Users can associate an email address with their profile and with any chat contact (`ochat contact set-email <peer> <email>`), stored locally in `ocd` so both the user and any local agent know which email belongs to a chat session.
  - Mailbox owner binds a contact email to an enrolled profile (`ochat server set-invite-email <profile> <email>`).
  - `/invite [email]` creates a 24h single-use SHA-256-hashed token and queues an async mail job (never holding SQLite locks during mail I/O).
  - Works with **no hard dependency on Overlook**: defaults to portable `.eml` pickup + `xdg-open mailto:...` (using Overlook automatically if installed, or printing ready-to-send text for any mail app/agent), with optional `sendmail` auto-delivery.
  - Mail-scanner-safe `/accept <token>` redeems on the intended signed-in profile and creates a fresh mutual `epoch`.
- **Local background daemon (`ocd`)** with `oo7` OS keyring (+ secure file fallback for headless/CI), local SQLite history namespaced by `mailbox_id`, WebSocket sync, offline outbox queue, `SO_PEERCRED` Unix socket, and private desktop notifications.
- **Multi-device support:** Recipient device fan-out, sender self-sync across own devices, and safe device revocation that never bricks delivery.
- **Mutual-consent epochs:** Both sides approve (or accept an email invite) before chatting; removing cancels undelivered mail & pending invites; re-approving starts a fresh epoch.
- **Two clean CLI entrypoints:**
  - **`oc`** — Interactive terminal chat TUI with an instant **type-to-filter contact & group popup**: type `oc`, start typing a name (or arrow through conversations), hit `Enter`, and send immediately (or `oc <user>` to jump straight in). Avoids colliding with Linux's legacy `chat(8)` binary.
  - **`ochat`** — Guided setup, pairing (both file-based `enroll` and one-time enrollment codes), contact/email/invite/group management, one-shot sends, and mailbox host commands (`ochat setup`, `ochat pair`, `ochat contact`, `ochat approve`, `ochat invite`, `ochat accept`, `ochat compose-invite`, `ochat group`, `ochat server ...`).
- **Small Group Chats (Phase 1G — end of M1):** 5+ member (up to ~50) encrypted group conversations with `group_epoch` rotation on member add/remove.
- **Automated integration tests:** Real crypto + real SQLite + real `oc-server` + real `ocd` tests covering 3+ users, 5-member group chats, email invite/accept/expiry/revocation, multi-device fan-out, self-sync, offline delivery, server restarts, contact removal/re-approval, device revocation, tamper/forgery rejection, and malformed-envelope quarantine.

### Explicitly Deferred to Milestones 2, 3 & 4 (see [ROADMAP.md](ROADMAP.md))
- **Milestone 2:** Public HTTPS VPS mode (VPN/5G-friendly, pinned IP *or* custom domain/Let's Encrypt), multi-mailbox support in `ocd`, directional opt-in encrypted files & Opus voice notes (+ Superwhisper dictation), cert rotation warnings, Arch `PKGBUILD`.
- **Milestone 3:** Native Qt Quick / QML iMessage-style GUI, Omarchy top-bar widget, and ARM64 Omarchy Phone layout + UnifiedPush.
- **Milestone 4:** Optional server-to-server federation (`user@mailbox-a` → `user@mailbox-b`).

---

## 2. Proposed Rust Workspace Layout

```text
/home/dinki/Projects/OC/
├── Cargo.toml                  # Workspace manifest (edition = "2024", lto = "thin", strip = true)
├── README.md
├── docs/
│   ├── ARCHITECTURE.md
│   ├── PROTOCOL.md
│   └── MILESTONE-1.md
└── crates/
    ├── oc-proto/               # Pure types: IDs, wire DTOs, IPC NDJSON messages, validation
    ├── oc-crypto/              # Identity keys, PrekeyBundle, Hybrid PQXDH (X25519+ML-KEM-768),
    │                           # Double Ratchet, ChaCha20-Poly1305 AEAD + AAD binding
    ├── oc-server/              # Mailbox binary (axum + tokio-tungstenite + rusqlite WAL + rustls)
    ├── ocd/                    # Local user daemon (keyring via oo7, local SQLite, WS client,
    │                           # Unix socket server with SO_PEERCRED, notifications)
    └── oc-cli/                 # Builds `oc` (interactive chat TUI) & `ochat` (setup/admin CLI)
```

### Key Crate Choices (All Pure Rust, Zero OpenSSL C-Build Headaches)
- **Async & HTTP/WS:** `tokio`, `axum` (with `ws`), `reqwest` / `tokio-tungstenite`, `rustls` (TLS 1.3 + mTLS)
- **Crypto:** `ml-kem` (FIPS 203 `ML-KEM-768`), `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `sha2`, `zeroize`
- **Storage & Secrets:** `rusqlite` (bundled SQLite with WAL), `oo7` (`tokio`, `native_crypto`)
- **CLI & TUI:** `clap` (derive), `ratatui` + `crossterm`
- **Logging:** `tracing` + `tracing-subscriber`

---

## 3. Terminal `oc` & `ochat` UX Target

Running `oc` with no arguments immediately pops up an interactive **type-to-filter contact picker** alongside the live chat pane:

```text
┌─ OC (alice · connected) ─────────────────────────────────────────────────────┐
│ Find: bo▌              │  bob <bob@example.com>  [Active · Verified]         │
│ ────────────────────── │                                                     │
│ > ● bob          (2)   │  14:02  bob   Hey, did the Tailscale test pass?     │
│     "Hey, did the..."  │  14:03  you   Yep! Hybrid PQC + instant WS push     │
│                        │                                    [Delivered 9f2a] │
│   ○ hostuser           │  14:04  bob   Nice, trying from the Mac mini now    │
│     "See you at 5"     │                                                     │
│                        │                                                     │
│   ○ sister    [pending]│                                                     │
│     "Awaiting approval"│                                                     │
│                        ├─────────────────────────────────────────────────────┤
│ [Type] Filter [↑/↓]    │ > Type a message...                                 │
│ [Enter] Chat  [q] Quit │   [/invite  /accept TOKEN  /email  /verify  /quit]  │
└────────────────────────┴─────────────────────────────────────────────────────┘
```

- **Instant launch & fuzzy filter:** `oc` connects to `ocd` over `$XDG_RUNTIME_DIR/oc/daemon.sock` in milliseconds. Start typing any part of a username to filter the contact popup, press `Enter` to focus the composer, type your message, and send.
- **Direct jump & one-shot:** `oc bob` jumps straight into Bob's thread; `ochat send bob "on my way"` sends a single message without opening the TUI.
- **Setup & host commands (`ochat`):**
  - Client: `ochat setup <profile>`, `ochat pair <url> ...`, `ochat contact <bundle>`, `ochat contact set-email <peer> <email>`, `ochat approve <peer>`, `ochat remove <peer>`, `ochat invite [email]`, `ochat accept <token>`, `ochat compose-invite`, `ochat status`
  - Mailbox host (only on the 1 always-on host machine): `ochat server serve`, `ochat server invite-device <profile>`, `ochat server enroll ...`, `ochat server revoke <device>`, `ochat server set-invite-email <profile> <email>`
- **Clear status indicators:** Every outgoing message shows `Queued` → `At mailbox` → `Delivered` (or `Cancelled` / `Rejected`).
- **Key verification built in:** `/verify` shows the short safety fingerprint for the contact's device(s).

---

## 4. Build Phases & Verification Gates

Each phase ends in a runnable, tested state before moving to the next.

### Phase 1A — Workspace Scaffold & `oc-proto`
- Initialize git + Cargo workspace, shared error types, validated `Address` (`user` / future `user@host`), `Conversation` (`dm` / `group`), `DeviceRoster` / `GroupRoster` structs, `mailbox_id`, two-layer envelope DTOs (`encrypted_body + wrapped_keys[]`), and local IPC NDJSON schema.
- **Gate:** `cargo test -p oc-proto` passes validation and round-trip serialization tests. *(Note: perform one final review of `PROTOCOL.md` Section 2 before freezing `suite_id = 1` in Phase 1B.)*

### Phase 1B — `oc-crypto` (Exact PQXDH + Signal Double Ratchet + Two-Layer AAD)
- Implement `IdentityKeypair`, signed `PrekeyBundle`, signed `DeviceRoster` verification, exact Signal PQXDH handshake (`X25519 + ML-KEM-768 + HKDF-SHA256`), exact Signal Double Ratchet (`X25519` + `ChaCha20-Poly1305`, bounded skipped keys), two-layer `encrypted_body` (`BodyAAD`) + `wrapped_keys[]` (`WrapperAAD` + `body_hash` binding), and `zeroize` on secret drop.
- **Gate:** Unit tests prove:
  - Offline first message + multi-turn alternating ratchet + out-of-order delivery
  - Multi-recipient `encrypted_body + wrapped_keys[]` encrypt/decrypt round-trip
  - Tampering with `encrypted_body`, `body_hash`, `BodyAAD`, `WrapperAAD`, `PrekeyBundle` sig, or `DeviceRoster` sig fails immediately
  - Forward secrecy (erased old chain keys cannot decrypt earlier ciphertexts)
  - Serialization/persistence of ratchet state across restarts

### Phase 1C — `oc-server` (Mailbox Server, Bootstrap Enrollment & Async Email Invites)
- Implement SQLite WAL schema, TLS 1.3 listener (`--bind <addr:port>`, optional `--interface tailscale0`, auto-generated self-signed cert + fingerprint, optional client-cert TLS handshake with mandatory enrolled-cert middleware on authenticated routes), idempotent `POST /v1/enroll/claim` (plus explicit `enroll`), `PUT /v1/roster`, HTTP `/v1/*` routes (including `/v1/invites` and `/v1/invites/accept`), atomic `409 StaleDevices` rejection on `/v1/messages`, durable outbound mail job queue + async mail worker (Overlook-optional), `/v1/stream` WebSocket hub, zero-device startup, and automatic payload GC + 30-day TTL `Expired` tombstones.
- **Gate:** Integration tests prove:
  - Blank-device `POST /v1/enroll/claim` flow including drop-after-redemption idempotent retry via `claim_id` and rejection of mismatched `claim_id`
  - Mutual approval epochs, removal cancelling in-flight mail & pending invites, re-approval fresh epoch
  - Email invite issuance (anti-enumeration, 60s rate limit, async delivery outside DB write lock), single-use `/accept` redemption, 24h expiry, wrong-recipient rejection
  - Idempotent `/v1/messages` (`409` on payload mismatch, `409 StaleDevices` on revoked target device), delivery ack/reject, automatic envelope purge after terminal state, and 30-day TTL expiry → `Expired` receipt
  - Real-time WebSocket delivery + catch-up after disconnect

### Phase 1D — `ocd` (Local Daemon)
- Implement `oo7` keyring storage (with opt-in file keystore for automated tests), local SQLite DB namespaced by `mailbox_id` (`accounts`, `contacts`, `rosters`, `conversations`, `sessions`, `outbox`, `inbox`, `events`), **single-transaction atomic ratchet + outbox/inbox commits**, WebSocket client with auto-reconnect + offline queue flushing, `DeviceRoster` verification (refusing unendorsed server-injected devices), multi-device fan-out + self-sync, `409 StaleDevices` automatic re-wrap, `SO_PEERCRED` Unix socket NDJSON server, and privacy-safe desktop notifications.
- **Gate:** End-to-end tests running **1 `oc-server` + 5 `ocd` daemon instances** (`alice` × 2 devices, `bob` × 2 devices, `charlie` × 1 device) prove:
  - All directions, self-sync across `alice`'s 2 devices, offline delivery across server restart
  - **Simulated crash test between saving ratchet+outbox state and network send:** restarting `ocd` retries the exact same envelope cleanly without double-advancing the ratchet
  - **Rogue-server injection test:** server injecting an unendorsed fake device into Bob's list is rejected by Alice's `ocd` and surfaces a `device_alert`
  - Revoking `bob`'s second device triggers `409 StaleDevices` → automatic re-wrap → fresh message still reaches `bob`'s first device
  - Malformed/tampered envelope is rejected once and never loops
  - Removing `alice` isolates `charlie`'s conversation cleanly

### Phase 1E — `ochat` Guided Setup & `oc` TUI
- Implement guided `ochat setup` wizard (auto-installing & enabling `systemd --user` units for either **Host mailbox here** or **Join existing mailbox** via `oc-enroll://` URI with server-cert pin verification), `ochat` management/host subcommands (`pair`, `contact`, `contact set-email`, `verify`, `approve`, `remove`, `invite`, `accept`, `compose-invite`, `status`, `send`, `server ...`), and the interactive `oc` type-to-filter TUI (`ratatui`) talking strictly over `ocd`'s Unix socket.
- **Gate:** Interactive local smoke test with two terminals (`oc` side by side), Overlook-optional `compose-invite` check, and non-interactive CLI test script.

### Phase 1F — Milestone 1.0 Release Checkpoint: Real-Machine 3-Device Pilot
- Install `OC` on your 3 real machines (`dinki` hosting `oc-server` via `ochat setup`, plus your other two machines joining via `oc-enroll://` codes).
- Exercise:
  - Verified first-device identity check directly through two live `oc` TUIs (`/verify` interactive fingerprint confirmation)
  - All 6 directions and email invitations
  - Alice sends & goes offline → mailbox reboots → Bob receives exactly one copy
  - **Offline typing + signed device revocation + reconnect:** Alice types while offline, Bob revokes his second device (`ochat device revoke <id>`), Alice reconnects → Alice's text survives, her daemon verifies Bob's updated signed `DeviceRoster`, and Bob's remaining device receives exactly one copy
  - Remove Bob → re-approve Bob → confirm any delayed old-epoch message stays closed while new-epoch messages arrive cleanly
- **Gate:** Recorded physical run checklist (mirroring `PHYSICAL-RUN.md` from the alpha). **This is the Milestone 1.0 release checkpoint.**

### Phase 1G — Milestone 1.1: Small Group Chats (5–50 Members)
- Immediately following the 1.0 checkpoint, turn on `ochat group create/add/remove` with signed `GroupRoster` authorization (`group_epoch` rotation) and group display in `oc`, reusing 100% of the `Conversation` + `encrypted_body + wrapped_keys[]` engine built in Phases 1A–1E.
- **Gate:** End-to-end 5-member encrypted group test proving live group chat, offline catch-up, authorized member addition, unauthorized server-injected member rejection, and member removal rotating `group_epoch` so removed members cannot decrypt new messages.

---

## 5. Locked-In Milestone 1 Decisions (Ready to Start Tomorrow)

- **Language & architecture:** Single Rust workspace (`oc-proto`, `oc-crypto`, `oc-server`, `ocd`, `oc-cli`).
- **Cryptography (M1):** Choice A Hybrid PQC (`X25519 + ML-KEM-768 + Ed25519` + `ChaCha20-Poly1305` Double Ratchet + AAD binding + versioned `suite_id = 1`) with unified `Conversation` + `encrypted_body + wrapped_keys[]` fan-out.
- **Network & TLS:** Flexible `--bind <addr:port>` TLS 1.3 (auto-generated pinned cert — zero domain required, no hardcoded `.ts.net`), starting on Tailscale in M1 and moving onto your Public HTTPS VPS in M2 (VPN- and 5G-friendly).
- **Hosting & Guided Setup:** One always-on `oc-server` host per group/household; guided `ochat setup` wizard auto-configures `systemd --user` units for either **Host here** or **Join existing**.
- **Onboarding & enrollment:** Supports both explicit file enrollment (`ochat server enroll`) and short one-time enrollment codes (`ochat server invite-device <profile>` → `ochat pair <url> <code>`).
- **Email invitations & metadata (M1):** Contact email stored locally in `ocd` (accessible to users and local agents), async server mail worker, Overlook-optional (`pickup` + `xdg-open mailto:` default, Overlook if installed, optional `sendmail`).
- **CLI naming:** `oc` for instant type-to-filter interactive chat TUI; `ochat` for guided setup, pairing, contacts, groups, invites, and host commands.
- **Future-proofing baked in on Day 1:** `mailbox_id` in `ocd` (for M2 multi-mailbox) and optional `user@host` in `oc-proto` (for M4 federation).
