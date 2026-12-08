# OC — Full 4-Milestone Roadmap

This document lays out the complete phase-by-phase execution plan for `OC` from initial Rust workspace to native Omarchy Desktop/Phone GUI and optional server-to-server federation.

---

## Milestone 1 — Core Encrypted Messaging (M1.0 DM Checkpoint + M1.1 Groups)

**Outcome (M1.0 = Phase 1F):** Install `OC` on 3 real machines over Tailscale, verify device identities, send offline Hybrid PQC messages across a host reboot, revoke a device without breaking delivery, and add contacts via email invite. **Outcome (M1.1 = Phase 1G):** Turn on 5–50 member encrypted group chats on the exact same wire engine.

| Phase | Name | Concrete Deliverables & Verification Gate |
|---|---|---|
| **1A** | Workspace & `oc-proto` | Git init, Cargo workspace (`oc-proto`, `oc-crypto`, `oc-server`, `ocd`, `oc-cli`), validated `Address` (`user` / future `user@host`), `Conversation`, `DeviceRoster`/`GroupRoster`, `mailbox_id`, two-layer envelope & IPC NDJSON types. **Gate:** `cargo test -p oc-proto`. *(One final `PROTOCOL.md` crypto review before freezing Phase 1B.)* |
| **1B** | `oc-crypto` (PQXDH + Double Ratchet) | `Ed25519` identity + `X25519` + `ML-KEM-768` signed `PrekeyBundle`, signed `DeviceRoster` verification, exact Signal PQXDH + Signal Double Ratchet (`ChaCha20-Poly1305`), two-layer `encrypted_body` (`BodyAAD`) + `wrapped_keys[]` (`WrapperAAD` + `body_hash`), `zeroize`. **Gate:** Offline handshake, multi-turn ratchet, out-of-order, tamper/forgery/rogue-roster rejection, forward-secrecy tests. |
| **1C** | `oc-server` (Mailbox + Bootstrap + Invites) | Async `axum` server, SQLite WAL (read-only reads, short writes), flexible TLS 1.3 (`--bind <addr:port>`, optional `--interface tailscale0`, auto-generated cert + pinning), idempotent `POST /v1/enroll/claim` + `PUT /v1/roster`, atomic `409 StaleDevices`, `/v1/stream` WebSocket hub, durable async email-invite worker (Overlook-optional), auto-purge + 30-day TTL `Expired` tombstones. **Gate:** Multi-client server + enrollment-retry integration suite. |
| **1D** | `ocd` (Background Daemon) | `systemd --user` daemon, `oo7` OS keyring (+ secure file fallback for tests), local SQLite namespaced by `mailbox_id`, atomic single-transaction ratchet + outbox/inbox commits, `DeviceRoster` verification, WebSocket sync + offline queue, multi-device fan-out & self-sync, `409 StaleDevices` re-wrap, contact email storage, `0600` `SO_PEERCRED` Unix socket, privacy-safe notifications. **Gate:** 5-daemon end-to-end suite (`alice`×2, `bob`×2, `charlie`×1) + crash-between-ratchet-and-send test + rogue-device-injection test. |
| **1E** | `ochat` Guided Setup & `oc` TUI | Interactive `ochat setup` wizard ("Host mailbox here" auto-enabling `oc-server` + `ocd`, or "Join existing mailbox" via pinned `oc-enroll://` URI), `ochat` subcommands (`pair`, `contact`, `contact set-email`, `verify`, `invite`, `accept`, `compose-invite`, `send`, `server ...`), and `oc` instant type-to-filter picker + live chat TUI (`ratatui`). **Gate:** Side-by-side terminal smoke tests + CLI test suite. |
| **1F** | **M1.0 Checkpoint:** 3-Machine DM Pilot | Run `oc-server` on `host-a` + `ocd`/`oc` on 3 real machines over Tailscale. Verify device identities, email invitations, offline delivery across host reboot, and device revocation without breaking delivery. **Gate:** Recorded physical run checklist (**Milestone 1.0 release**). |
| **1G** | **M1.1:** Small Group Chats (5–50 members) | Enable multi-member `Conversation` creation with signed `GroupRoster` authorization (`group_epoch` rotation) and group display in `oc`—reusing 100% of `encrypted_body + wrapped_keys[]` and pairwise Hybrid PQC Double Ratchet sessions. **Gate:** 5-member group test (member add/remove + rogue-member rejection). |

---

## Milestone 2 — Public VPS Mode, Multi-Mailbox, Media & Packaging

**Outcome:** Move seamlessly onto a public HTTPS VPS (VPN- and 5G-friendly, zero Tailscale requirement), let one `ocd` connect to multiple mailboxes simultaneously, add directional opt-in files & voice notes, and ship a clean Arch package.

| Phase | Name | Concrete Deliverables & Verification Gate |
|---|---|---|
| **2A** | Public HTTPS VPS Deployment & Copy-Paste Invites | Deploy `oc-server` on a public VPS supporting **both** direct pinned-cert TLS 1.3 mTLS (`:8443`) and reverse-proxy mode behind `nginx` (`:443` Let's Encrypt + Bearer + Ed25519 request-proof auth), per-device & per-IP rate limiting (`429`), strict systemd sandboxing (`ProtectSystem=strict`, `ProtectHome=true`, dedicated `oc-server` user), and zero-SMTP copy-paste `/invite-code` tokens. **Gate:** Proxy-mode + rate-limit + invite-code tests + live VPS test over commercial VPN/5G. |
| **2B** | Multi-Mailbox Support in `ocd` | Allow `ochat pair` to add a second/third mailbox (e.g., Dave's server + John's server + shared VPS) into the same `ocd` daemon and unified `oc` contact picker, using the `mailbox_id` namespace built in M1. **Gate:** Simultaneous messaging across 2 distinct `oc-server` instances from 1 `oc` TUI. |
| **2C** | Directional Opt-In Media | Original-quality photos & encrypted files (no forced downscaling; optional user-configurable size limit later) plus Opus voice notes, supporting both direct online-only transfer and store-and-forward permits; strict per-profile quotas, filename sanitization (block `..`), `0600` non-executable saves, never auto-opened, with optional local-AI pre-open inspection hook later. **Gate:** Permit grant/revoke/re-grant tests + real audio & file round-trip. |
| **2D** | Operations & Arch Packaging | Automated certificate expiry warnings & smooth zero-downtime key/cert rotation, per-profile storage quotas & rate limits, backup/restore docs, and Arch Linux `PKGBUILD` + `systemd --user` units (`x86_64` + `aarch64`). **Gate:** Clean `makepkg` build & install on Omarchy. |

---

## Milestone 3 — Native Omarchy GUI & Omarchy Phone

**Outcome:** Deliver the iMessage-like desktop and mobile experience on top of the exact same `ocd` daemon with zero backend or crypto rewrites.

| Phase | Name | Concrete Deliverables & Verification Gate |
|---|---|---|
| **3A** | Native Qt Quick / QML Desktop App | iMessage-style Omarchy desktop app (live Omarchy theme & language integration, 0 MB RAM when closed while `ocd` stays resident at ~4 MB) communicating strictly over `$XDG_RUNTIME_DIR/oc/daemon.sock`. **Gate:** Offscreen QML tests + interactive desktop review. |
| **3B** | Omarchy Shell & Bar Integration | Lightweight Omarchy top-bar unread badge/popup, privacy-safe notification actions (zero plaintext in `/proc`), and clean keyboard shortcuts matching Omarchy conventions. **Gate:** Live Omarchy shell verification. |
| **3C** | ARM64 Omarchy Phone Readiness | Cross-compiled `aarch64` builds of `ocd`/`oc`/`ochat`, touch-friendly Qt Quick mobile layout, QR-code key verification & pairing, and UnifiedPush / low-power mobile wakeup support. **Gate:** ARM64 build + mobile sleep/wakeup delivery test. |

---

## Milestone 4 — Optional Server-to-Server Federation

**Outcome:** Allow users on completely separate self-hosted `oc-server` instances (`alice@alice-vps` ↔ `john@john-vps`) to exchange encrypted envelopes like email—only if needed beyond shared/multi-mailbox hosting.

| Phase | Name | Concrete Deliverables & Verification Gate |
|---|---|---|
| **4A** | Cross-Mailbox Addressing & Key Lookup | Activate the `user@host` address format reserved in M1, authenticated remote `PrekeyBundle` lookup, and explicit contact approval across domains. **Gate:** Two-server cross-domain E2EE handshake test. |
| **4B** | Encrypted Envelope Relay & Abuse Controls | Signed server-to-server `/v1/federation/deliver` forwarding of opaque `encrypted_body + wrapped_keys[]` blobs, server allowlists/rate-limits, and offline retry queue between servers. **Gate:** Cross-server offline delivery, restart recovery, and unauthorized-server rejection tests. |
