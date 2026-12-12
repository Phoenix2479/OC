# OC — Private Encrypted Messaging for Omarchy

[![CI](https://github.com/Phoenix2479/OC/actions/workflows/ci.yml/badge.svg)](https://github.com/Phoenix2479/OC/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**`OC` is a lightweight (~10–15 MB RAM), self-hosted, Hybrid Post-Quantum end-to-end encrypted messenger built natively for Omarchy.** It pairs a blind store-and-forward Rust mailbox server (`oc-server`, zero server-side chat history) with a tiny local daemon (`ocd`) that powers both the terminal TUI (`oc`) and the native C++/Qt Quick desktop & phone app (`oc-app`).

> **Working name:** `OC` (neutral project name while the architecture and CLI are being proven; easy to rename later if adopted upstream by Omarchy).

![OC native Qt Quick desktop app following the active Omarchy theme](docs/oc-app-preview.png)

[![Watch the 58-second OC Demo](docs/demo-poster.jpg)](https://github.com/Phoenix2479/OC/releases/tag/v0.1.0)

*Demo walkthrough (58s): [View release & video](https://github.com/Phoenix2479/OC/releases/tag/v0.1.0) · [Download 720p MP4 (8.1 MB)](https://github.com/Phoenix2479/OC/releases/download/v0.1.0/oc-omarchy-demo-720p.mp4) · [Download 1080p MP4 (19 MB)](https://github.com/Phoenix2479/OC/releases/download/v0.1.0/oc-omarchy-demo-1080p.mp4)*

> **Security & Cryptography Status:** `suite_id = 1` implements an OC v1 Hybrid PQXDH (`X25519 + ML-KEM-768`) + Double Ratchet profile with an independently verified RFC 5869 HKDF test vector, zeroized secrets, and `#![forbid(unsafe_code)]`, **not yet independently audited**. See [docs/PROTOCOL.md](docs/PROTOCOL.md) for exact guarantees and threat boundaries.

## Project Status

- **Milestone 1.0 & 1.1 (Phases 1A–1G) — Complete:** Hybrid Post-Quantum E2EE (`X25519 + ML-KEM-768` + `Ed25519` + Double Ratchet), `oc-server` (TLS 1.3 mTLS, WebSocket push, SQLite WAL, auto-purge), `ocd` (background daemon, `oo7` OS keyring, `SO_PEERCRED` IPC), `ochat` guided setup & `oc` interactive TUI, and signed `GroupRoster` small group chats.
- **Milestone 2 (Phases 2A–2D + Hardening) — Complete:**
  - **Public HTTPS VPS mode (`--proxy-mode` + `pin=webpki`):** Works behind nginx + Let's Encrypt over VPNs and 5G, with per-device Ed25519 request authentication, rate limiting, and zero-SMTP copy-paste invite codes (`/invite-code`).
  - **Multi-mailbox single daemon:** One `ocd` manages multiple independent mailboxes (`primary`, `work`, etc.) with hot reload and strict per-mailbox DB/IPC isolation.
  - **Directional opt-in media & voice notes:** Off by default; recipient-controlled permits (`--voice-only`, `--files-only`, `--online-only`), original-quality files/photos, strict RFC 7845 Ogg Opus validation on send & download, `0600` non-executable downloads, 30-day store-and-forward TTL, and zero-orphan offline rejection.
  - **Zero-downtime credential rotation & packaging:** Crash-safe write-ahead client cert + SPK rotation (`ochat device rotate-cert`), X.509 expiry warnings, Arch Linux / Omarchy `PKGBUILD` (`x86_64` + `aarch64`), encrypted local history backups (`ocbackup`), and local secure erase (`ochat erase` / TUI `/erase` & `/erase-all`).
- **Milestone 3 (Phases 3A–3C) — Complete:**
  - **Native Omarchy Qt Quick Desktop & Phone App (`oc-app`):** Single C++ / Qt Quick binary talking strictly over `$XDG_RUNTIME_DIR/oc/daemon.sock` (0 MB RAM when closed), live Omarchy theme & Hyprland rounding, live Omarchy language switching, `xdg-desktop-portal` file picker, built-in QR codes (`libqrencode`), and responsive desktop/phone (`390×844`) layout.
  - **Omarchy Shell & Bar Integration (`oc.unread`):** Event-driven top-bar unread widget & popup card (`ochat bar-status --watch`, zero polling, zero message plaintext), privacy-safe click-to-open notifications, and Hyprland shortcut templates.
  - **ARM64 Omarchy Phone Readiness:** Native `aarch64` Rust + Qt6 builds, QR pairing & Safety Fingerprint verification (`--qr` / `--from-qr`), and battery-friendly `ocd --low-power` with instant `SIGUSR1` / `ochat wakeup` resume & UnifiedPush sync *(automatic delivery to a physically suspended phone remains unverified until tested on phone hardware)*.
- **Verification:** **52/52 locked Rust workspace tests** (`RUSTFLAGS="-D warnings"`, `#![forbid(unsafe_code)]`) + **16/16 offscreen Qt6 C++/QML tests** (zero warnings) + live GNOME Keyring (`oo7`) multi-profile isolation + validated Omarchy shell bar plugin, verified across 3 physical Omarchy machines (`x86_64` + `aarch64`) and a hardened public HTTPS VPS.

---

### Core Design Highlights

- **Minimal & low-RAM:** Single Rust workspace (`oc-server`, `ocd`, `oc`, `ochat`, `ocbackup`), ~10–15 MB RSS RAM, zero Electron or browser wrappers.
- **Hybrid Post-Quantum E2EE from day one:** End-to-end authenticated, forward-secret messaging using `X25519 + ML-KEM-768` + `Ed25519` + Double Ratchet, with versioned cipher suites (`suite_id`).
- **Zero server message archive:** `oc-server` never holds decryption keys and purges delivered ciphertext immediately after delivery ACK.
- **Terminal-first, native GUI included:** Chat in the terminal with `oc`, launch the native Qt Quick app `oc-app` (0 MB RAM when closed), monitor unread counts via the `oc.unread` Omarchy bar widget, manage setup/permits/groups/erase with `ochat`, and back up/restore local history with `ocbackup`.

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
                 │  oc / ochat /    │   │  oc-app + oc.unread bar  │
                 │  ocbackup CLI    │   │  Native Qt Quick / QML   │
                 └──────────────────┘   └──────────────────────────┘
```

---

## Quick Start

```bash
git clone https://github.com/Phoenix2479/OC.git && cd OC

# Build & test (requires Rust 1.96+ / Cargo)
cargo test --workspace --locked
cargo build --release --locked --bins

# Or build & install the Arch / Omarchy package
cd packaging/arch && makepkg -si
```

Common commands:
- `oc-app` — launch the native Omarchy Qt Quick desktop & phone GUI
- `ochat setup` — guided setup wizard ("Host mailbox here" or "Join existing mailbox")
- `oc` — open the interactive terminal chat TUI (`/invite-code`, `/accept`, `/verify`, `/group`, `/permit`, `/send-file`, `/send-voice`, `/save`, `/erase`, `/erase-all`)
- `ochat bar-status --watch` / `ochat wakeup` — event-driven Omarchy bar status stream & mobile low-power wakeup
- `ocbackup export ~/Backups/` / `ocbackup import <file>.ocbackup` — passphrase-encrypted local chat history backup & restore
- `ochat erase --chat <target>` / `ochat erase --all [--nuke-identity]` — local secure erase

---

## Roadmap

| Milestone | Focus | Status |
|---|---|---|
| **Milestone 1.0 (Phases 1A–1F)** | Core Rust workspace, Hybrid PQC E2EE, WebSocket mailbox, guided `ochat setup`, email invites, `oc` TUI, & 3-machine physical pilot | Complete |
| **Milestone 1.1 (Phase 1G)** | Small encrypted group chats (`GroupRoster` + `group_epoch` rotation) | Complete |
| **Milestone 2 (Phases 2A–2D)** | Public HTTPS VPS mode, multi-mailbox `ocd`, directional opt-in media & Opus voice, zero-downtime cert rotation, `ocbackup`, secure erase, Arch `PKGBUILD` | Complete |
| **Milestone 3 (Phases 3A–3C)** | Native Omarchy Qt Quick / QML GUI (`oc-app`) + top-bar widget (`oc.unread`) + ARM64 Omarchy Phone readiness | Complete |
| **Milestone 4** | Optional Server-to-Server Federation (`alice@server-a` ↔ `john@server-b`) | Planned |

---

## Documentation Index

- [Full 4-Milestone Roadmap](docs/ROADMAP.md) — Phase-by-phase deliverables and verification gates.
- [Architecture & Design Rationale](docs/ARCHITECTURE.md) — Store-and-forward model, Rust + Qt Quick rationale, Tailscale vs. Public VPS, VPN compatibility, and Omarchy Phone constraints.
- [Protocol & Cryptography Specification](docs/PROTOCOL.md) — Identity keys, Hybrid PQC (`X25519 + ML-KEM-768`), Double Ratchet, unified `Conversation` format, `mailbox_id`, HTTP/WebSocket API, and IPC schema.
- [VPS Deployment Guide](docs/VPS-DEPLOY.md) — Production `oc-server --proxy-mode` behind nginx + Let's Encrypt with strict systemd sandboxing.
- [Operations Runbook](docs/OPERATIONS.md) — Certificate rotation, quotas, `ocbackup` restore, local secure erase, and Arch `PKGBUILD` instructions.
- [Omarchy GUI, Bar Widget & Phone Guide](docs/OMARCHY-SHELL.md) — `oc-app` shortcuts, `oc.unread` top-bar widget setup, QR pairing/verification, and mobile low-power wakeup.
- [Physical Pilot Record](docs/PHYSICAL-RUN.md) — Recorded cross-architecture (`x86_64` + `aarch64`) Tailscale pilot results.
- [Milestone 1 Execution Plan](docs/MILESTONE-1.md) — Original M1 implementation specification.
