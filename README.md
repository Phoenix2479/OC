# OC — Private Encrypted Messaging for Omarchy

> **Working name:** `OC` (neutral project name while the architecture and CLI are being proven; easy to rename later if adopted upstream by Omarchy).

## Project Status & Relationship to the Python Pilot

- **What `omarchy-mailbox-alpha` (Python) proved:** Store-and-forward offline delivery across 3 real machines over Tailscale, mutual-consent epochs, directional media permits, and email invitations (verified across 16 integration tests and a physical run).
- **What `OC` (Rust) currently is:** **Milestone 1.0 (Phases 1A–1F) & Milestone 1.1 (Phase 1G) complete!** Includes `oc-proto`, `oc-crypto` (OC v1 Hybrid PQC PQXDH/Double Ratchet profile with independently verified RFC 5869 test vector), `oc-server` (TLS 1.3 mTLS / WebSocket hub / SQLite WAL), `ocd` (background daemon / GNOME Keyring `oo7` / `SO_PEERCRED` IPC), `ochat` guided setup & `oc` interactive TUI, signed `GroupRoster` small group chats (`ochat group create/add/remove/list` + `/group`), **34/34 locked automated workspace tests** (zero warnings, zero `unsafe`), and a **recorded 3-machine cross-architecture Tailscale physical pilot** (`dinki` `x86_64`, `dinki-mac-mini` `aarch64`, `dinki-mb` `x86_64` — see [docs/PHYSICAL-RUN.md](docs/PHYSICAL-RUN.md)). Next up: **Milestone 2** (Public HTTPS VPS mode, multi-mailbox, directional opt-in media, Arch `PKGBUILD`).
- **Migration from the Python alpha:** `OC` is a clean cryptographic break (replacing static unsigned RSA-3072 with signed Hybrid PQC `X25519 + ML-KEM-768` + Double Ratchet). Existing pilot users will pair fresh `OC` identities; alpha history remains readable locally in `omarchy-mailbox-alpha`'s SQLite database.

---

`OC` is an end-to-end encrypted, store-and-forward messaging system designed specifically for the Omarchy ecosystem (desktop, laptop, and future ARM64 Omarchy Phone). It combines:

- **iMessage-like simplicity:** Clean mutual-consent contacts, native desktop/mobile feel, zero Matrix homeserver friction, and no brittle third-party bridges.
- **Terminal-first, GUI-ready:** Start by typing `oc` in any terminal to pick a contact and message them live (with `ochat` for setup/pairing/server commands); plug a native Qt Quick / QML iMessage-style GUI into the exact same local daemon next.
- **Hybrid Post-Quantum E2EE from day one:** End-to-end authenticated, forward-secret messaging using `X25519 + ML-KEM-768` + `Ed25519` + Double Ratchet, with versioned cipher suites (`suite_id`) so algorithms can evolve cleanly.
- **Self-hostable anywhere:** Starts on Tailscale (or LAN) in Milestone 1 with zero domain required, and scales cleanly to any Public HTTPS VPS (pinned IP or custom domain, VPN-friendly) in Milestone 2.
- **Minimal footprint:** Single Rust workspace for the mailbox server, background daemon (~3–6 MB idle RAM), and CLI (`x86_64` + `aarch64`), packaged cleanly for Arch Linux (`PKGBUILD`).

---

## High-Level Architecture

```text
                       ┌─────────────────────────────┐
                       │         oc-server           │
                       │  Always-on Store & Forward  │
                       │  HTTPS + WebSocket Push     │
                       │  SQLite WAL · Auto-purge    │
                       │  (Tailscale OR Public VPS)  │
                       └──────────────┬──────────────┘
                                      │ TLS 1.3 (mTLS) + Hybrid PQC E2EE Envelopes
                                      ▼
                       ┌─────────────────────────────┐
                       │       ocd (daemon)          │  <── systemd --user (~4 MB RAM)
                       │  • Keys in OS keyring (oo7) │
                       │  • Hybrid PQC Double Ratchet│
                       │  • Local SQLite history     │
                       │  • WebSocket sync & push    │
                       │  • Private notifications    │
                       └───────┬─────────────┬───────┘
                               │             │  Local Unix socket (0600, SO_PEERCRED, NDJSON)
                               ▼             ▼
                 ┌──────────────────┐   ┌──────────────────────────┐
                 │  oc / ochat CLI  │   │  OC GUI (Milestone 3)    │
                 │  `oc` = chat TUI │   │  Native Qt Quick / QML   │
                 │  `ochat` = setup │   │  iMessage-style window   │
                 └──────────────────┘   └──────────────────────────┘
```

---

## Roadmap

| Milestone | Focus | Deliverable |
|---|---|---|
| **Milestone 1.0 (Phases 1A–1F)** *(First Checkpoint)* | Core Rust workspace, Hybrid PQC E2EE, WebSocket mailbox, guided `ochat setup`, email invites, `oc` TUI, & 3-machine 1-on-1 DM pilot | Install `OC` on 3 real machines, verify device identities, send offline messages across a host reboot, revoke one device without breaking delivery, and add contacts via email invite |
| **Milestone 1.1 (Phase 1G)** | Small Group Chats (5–50 members) | Signed `GroupRoster` membership + `group_epoch` rotation built on the same `Conversation` + `encrypted_body/wrapped_keys[]` format |
| **Milestone 2** | Public VPS mode, multi-mailbox, media & Arch packaging | Public HTTPS VPS deployment (pinned IP or custom domain, works over Proton/Mullvad/NordVPN & 5G), multi-mailbox support in `ocd`, directional opt-in encrypted files & Opus voice notes, cert rotation, Arch `PKGBUILD` |
| **Milestone 3** | Native Omarchy GUI & Phone readiness | Qt Quick / QML iMessage-style desktop app + Omarchy top-bar widget + ARM64 Omarchy Phone mobile layout & UnifiedPush, talking directly to `ocd` |
| **Milestone 4** | Optional Server-to-Server Federation | Email-style encrypted envelope forwarding (`alice@server-a` ↔ `john@server-b`) between independent self-hosted mailboxes |

See [docs/ROADMAP.md](docs/ROADMAP.md) for the full phase-by-phase plan across all four milestones.

---

## Documentation Index

- [Full 4-Milestone Roadmap](docs/ROADMAP.md) — Phase-by-phase deliverables and verification gates for Milestones 1 through 4.
- [Architecture & Design Rationale](docs/ARCHITECTURE.md) — Store-and-forward model, Rust + Qt Quick rationale, Tailscale vs. Public VPS (with or without a domain), VPN compatibility, Omarchy Phone constraints, and lessons from reference codebases.
- [Protocol & Cryptography Specification](docs/PROTOCOL.md) — Identity keys, Hybrid PQC (`X25519 + ML-KEM-768`), Double Ratchet, unified `Conversation` + `encrypted_body/wrapped_keys[]` format, `mailbox_id`, HTTP/WebSocket API, email invites, and local daemon IPC schema.
- [Milestone 1 Execution Plan](docs/MILESTONE-1.md) — Detailed M1 build plan (Phases 1A–1G), Cargo workspace layout, guided `ochat setup` & `oc` TUI UX, and locked-in decisions ready for Phase 1A.
