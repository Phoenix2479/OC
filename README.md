# OC — Private Encrypted Messaging for Omarchy

> **Working name:** `OC` (neutral project name while the architecture and CLI are being proven; easy to rename later if adopted upstream by Omarchy).

## Project Status

- **Milestone 1.0 & 1.1 (Phases 1A–1G) — Complete:** Hybrid Post-Quantum E2EE (`X25519 + ML-KEM-768` + `Ed25519` + Double Ratchet), `oc-server` (TLS 1.3 mTLS, WebSocket push, SQLite WAL, auto-purge), `ocd` (background daemon, `oo7` OS keyring, `SO_PEERCRED` IPC), `ochat` guided setup & `oc` interactive TUI, and signed `GroupRoster` small group chats.
- **Milestone 2 (Phases 2A–2D + Hardening) — Complete:**
  - **Public HTTPS VPS mode (`--proxy-mode` + `pin=webpki`):** Works behind nginx + Let's Encrypt over VPNs and 5G, with per-device Ed25519 request authentication, rate limiting, and zero-SMTP copy-paste invite codes (`/invite-code`).
  - **Multi-mailbox single daemon:** One `ocd` manages multiple independent mailboxes (`primary`, `work`, etc.) with hot reload and strict per-mailbox DB/IPC isolation.
  - **Directional opt-in media & voice notes:** Off by default; recipient-controlled permits (`--voice-only`, `--files-only`, `--online-only`), original-quality files/photos, strict RFC 7845 Ogg Opus validation on send & download, `0600` non-executable downloads, 30-day store-and-forward TTL, and zero-orphan offline rejection.
  - **Zero-downtime credential rotation & packaging:** Crash-safe write-ahead client cert + SPK rotation (`ochat device rotate-cert`), X.509 expiry warnings, Arch Linux / Omarchy `PKGBUILD` (`x86_64` + `aarch64`), encrypted local history backups (`ocbackup`), and local secure erase (`ochat erase` / TUI `/erase` & `/erase-all`).
- **Verification:** **47/47 locked workspace tests passing** (`RUSTFLAGS="-D warnings"`, `#![forbid(unsafe_code)]`), verified Arch `makepkg` build, and verified live across 3 physical Omarchy machines (`x86_64` + `aarch64`) at ~10–15 MB RSS RAM.

---

`OC` is an end-to-end encrypted, store-and-forward messaging system designed for the Omarchy ecosystem (desktop, laptop, and future ARM64 Omarchy Phone):

- **Minimal & low-RAM:** Single Rust workspace (`oc-server`, `ocd`, `oc`, `ochat`, `ocbackup`), ~10–15 MB RSS RAM, zero bloat.
- **Hybrid Post-Quantum E2EE from day one:** End-to-end authenticated, forward-secret messaging using `X25519 + ML-KEM-768` + `Ed25519` + Double Ratchet, with versioned cipher suites (`suite_id`).
- **Zero server message archive:** `oc-server` never holds decryption keys and purges delivered ciphertext immediately after delivery ACK.
- **Terminal-first, GUI-ready:** Chat live with `oc`, manage setup/permits/groups/erase with `ochat`, back up/restore local history with `ocbackup` — and plug a native Qt Quick / QML GUI into the exact same `ocd` Unix socket in Milestone 3.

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
                                      │ TLS 1.3 (mTLS or WebPKI Proxy) + Hybrid PQC E2EE
                                      ▼
                       ┌─────────────────────────────┐
                       │       ocd (daemon)          │  <── systemd --user (~14 MB RAM)
                       │  • Multi-mailbox hub        │
                       │  • Keys in OS keyring (oo7) │
                       │  • Hybrid PQC Double Ratchet│
                       │  • Local SQLite history     │
                       │  • Private notifications    │
                       └───────┬─────────────┬───────┘
                               │             │  Local Unix socket (0600, SO_PEERCRED, NDJSON)
                               ▼             ▼
                 ┌──────────────────┐   ┌──────────────────────────┐
                 │  oc / ochat /    │   │  OC GUI (Milestone 3)    │
                 │  ocbackup CLI    │   │  Native Qt Quick / QML   │
                 └──────────────────┘   └──────────────────────────┘
```

---

## Quick Start

```bash
# Build & test (requires Rust 1.96+ / Cargo)
cargo test --workspace --locked
cargo build --release --locked --bins

# Or build the Arch / Omarchy package
cd packaging/arch && makepkg -si
```

Common commands:
- `ochat setup` — guided setup wizard ("Host mailbox here" or "Join existing mailbox")
- `oc` — open the interactive terminal chat TUI (`/invite-code`, `/accept`, `/verify`, `/group`, `/permit`, `/send-file`, `/send-voice`, `/save`, `/erase`, `/erase-all`)
- `ocbackup export ~/Backups/` / `ocbackup import <file>.ocbackup` — passphrase-encrypted local chat history backup & restore
- `ochat erase --chat <target>` / `ochat erase --all [--nuke-identity]` — local secure erase

---

## Roadmap

| Milestone | Focus | Status |
|---|---|---|
| **Milestone 1.0 (Phases 1A–1F)** | Core Rust workspace, Hybrid PQC E2EE, WebSocket mailbox, guided `ochat setup`, email invites, `oc` TUI, & 3-machine physical pilot | Complete |
| **Milestone 1.1 (Phase 1G)** | Small encrypted group chats (`GroupRoster` + `group_epoch` rotation) | Complete |
| **Milestone 2 (Phases 2A–2D)** | Public HTTPS VPS mode, multi-mailbox `ocd`, directional opt-in media & Opus voice, zero-downtime cert rotation, `ocbackup`, secure erase, Arch `PKGBUILD` | Complete |
| **Milestone 3** | Native Omarchy Qt Quick / QML GUI + top-bar widget + ARM64 Omarchy Phone readiness | Planned |
| **Milestone 4** | Optional Server-to-Server Federation (`alice@server-a` ↔ `john@server-b`) | Planned |

---

## Documentation Index

- [Full 4-Milestone Roadmap](docs/ROADMAP.md) — Phase-by-phase deliverables and verification gates.
- [Architecture & Design Rationale](docs/ARCHITECTURE.md) — Store-and-forward model, Rust + Qt Quick rationale, Tailscale vs. Public VPS, VPN compatibility, and Omarchy Phone constraints.
- [Protocol & Cryptography Specification](docs/PROTOCOL.md) — Identity keys, Hybrid PQC (`X25519 + ML-KEM-768`), Double Ratchet, unified `Conversation` format, `mailbox_id`, HTTP/WebSocket API, and IPC schema.
- [VPS Deployment Guide](docs/VPS-DEPLOY.md) — Production `oc-server --proxy-mode` behind nginx + Let's Encrypt with strict systemd sandboxing.
- [Operations Runbook](docs/OPERATIONS.md) — Certificate rotation, quotas, `ocbackup` restore, local secure erase, and Arch `PKGBUILD` instructions.
- [Physical Pilot Record](docs/PHYSICAL-RUN.md) — Recorded cross-architecture (`x86_64` + `aarch64`) Tailscale pilot results.
- [Milestone 1 Execution Plan](docs/MILESTONE-1.md) — Original M1 implementation specification.
