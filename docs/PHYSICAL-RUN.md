# OC — Phase 1F Physical Pilot Run Record (Milestone 1.0 Checkpoint)

**Date:** 2026-12-07
**Commit base:** `70859c4` + Phase 1F real-machine fixes (`oo7` pure-ASCII base64url encoding + SSH `/run/user/<uid>` socket discovery)
**Transport:** Live Tailscale WireGuard mesh (`TLS 1.3` with server-cert SHA-256 pinning + mTLS client certs)
**Cipher suite:** `suite_id = 1` (OC v1 Hybrid PQXDH `X25519 + ML-KEM-768 + Ed25519` + Double Ratchet `ChaCha20-Poly1305`)

---

## 1. Physical 3-Machine Topology (Cross-Architecture)

| Machine | Tailscale IP | Architecture | Role & Profile | Keystore | Systemd (`Linger=yes`) |
|---|---|---|---|---|---|
| `dinki` | `100.90.55.85` | `x86_64` (Arch/Omarchy) | **Mailbox Host** (`oc-server` on `:8444`) + `alice` (`ocd`) | GNOME Keyring (`oo7`) | `oc-server.service` + `ocd.service` (`active`) |
| `dinki-mac-mini` | `100.102.17.93` | `aarch64` (Arch/Omarchy) | `bob` (`ocd`) | GNOME Keyring (`oo7`) | `ocd.service` (`active`) |
| `dinki-mb` | `100.81.19.77` | `x86_64` (Arch/Omarchy) | `charlie` (`ocd`) | GNOME Keyring (`oo7`) | `ocd.service` (`active`) |

*(Note: `oc-server` bound to `100.90.55.85:8444` so the legacy Python alpha server on `:8443` was left undisturbed.)*

---

## 2. Real-Machine Issues Found & Fixed During Bring-Up

1. **GNOME Keyring plaintext-INI `\n` unescaping (`oo7`):** On machines using GNOME Keyring's unencrypted `Default_keyring.keyring` INI file, storing raw JSON containing PEM `\n` escapes caused `g_key_file_get_string` to unescape `\n` into literal `0x0A` newlines on readback. Fixed in `crates/ocd/src/secrets.rs` by encoding the JSON bundle as pure-ASCII base64url text (`oc-b64u:...`) via `oo7::Secret::text(...)`. Verified clean round-trip on all 3 machines with `keystore.primary.backend = oo7`.
2. **SSH socket discovery when `XDG_RUNTIME_DIR` is unset:** Non-interactive SSH shells omit `XDG_RUNTIME_DIR`, causing `ochat` to look in `~/.local/state/oc/daemon.sock` while `systemd --user` placed `ocd`'s socket at `/run/user/<uid>/oc/daemon.sock`. Fixed in `crates/ocd/src/main.rs` and `crates/oc-cli/src/paths.rs` by probing `/run/user/<uid>` safely via `/proc/self` metadata when `XDG_RUNTIME_DIR` is unset.
3. **`ochat compose-invite` over non-TTY stdin:** Added fallback to newest `.eml` in `<server-state>/outgoing/` when non-TTY stdin is empty (0 bytes).

---

## 3. Verified Physical Pilot Checklist

| # | Gate | Result | Evidence |
|---|---|---|---|
| 1 | **Zero-device host bootstrap + pinned `oc-enroll://` join** | **PASS** | `dinki` hosted `https://100.90.55.85:8444` (`sha256:ad96de88...`); `bob` (`dinki-mac-mini`, `aarch64`) and `charlie` (`dinki-mb`, `x86_64`) joined via single-use `oc-enroll://v1?...` URIs and reached `(Connected)`. |
| 2 | **Out-of-band device pinning & `/verify` Safety Fingerprint check** | **PASS** | All 3 peers pinned via live `ocd` IPC (`ochat contact pin`); `ochat verify bob "#1"` and `ochat verify alice "#1"` confirmed exact 16-block Safety Fingerprints (`trusted=true`). |
| 3 | **Email invitation flow (`/invite` → `.eml` → `/accept`)** | **PASS** | `alice` bound & invited `charlie@pilot.test` → `0600` pickup `.eml` generated on `dinki` → inspected with `ochat compose-invite --print` → redeemed via `ochat accept <43-char-token>` on `dinki-mb`. |
| 4 | **All 6 live E2EE directions across `x86_64 ↔ aarch64 ↔ x86_64`** | **PASS** | All 6 messages (`alice ↔ bob`, `bob ↔ charlie`, `alice ↔ charlie`) delivered & decrypted cleanly (`Unread: 2` on all 3 machines). |
| 5 | **Offline send → `oc-server` restart → single-copy catch-up** | **PASS** | `bob`'s `ocd` stopped → `alice` sent `"offline across oc-server restart"` → `alice`'s `ocd` stopped → `oc-server.service` restarted on `dinki` → `bob`'s `ocd` started → `bob` received `COUNT(*) = 1`; `alice` receipt updated to `delivered`. |
| 6 | **Offline typing + signed device revocation + reconnect** | **PASS** | `bob` authorized 2nd device `bob2` via signed `DeviceRoster` (`roster_seq=1`); `alice` verified both devices automatically; `oc-server` stopped on `dinki`; `alice` queued `"offline before signed bob2 revoke"` offline; `oc-server` started & `bob` ran `ochat device revoke <bob2>` (signed `roster_seq=2`); `alice` reconnected, verified signed revocation, pruned `bob2`, and `bob` received `COUNT(*) = 1` (`delivered`). |
| 7 | **Contact removal → re-approval → fresh epoch** | **PASS** | `bob` ran `ochat remove charlie` → both re-approved → `charlie` sent `"fresh epoch after remove+reapprove"` → `bob` received `COUNT(*) = 1`. |
| 8 | **Live Phase 1G 3-machine encrypted group test** | **PASS** | `alice` (`dinki`) created `# PilotGroup` (`a452894d-...`) with `bob` → added `charlie` (`group_epoch=2`) → 3-way E2EE chat across `x86_64 ↔ aarch64 ↔ x86_64` decrypted on all 3 machines → `alice` removed `charlie` (`group_epoch=3`, rotated `EpochId`) → `"post-removal group secret"` delivered to `bob` (`COUNT(*)=1`) while `charlie` saw `[inactive]` and received `0`. |

---

## 4. Measured Live Memory Footprint (RSS)

Measured directly via `ps -eo pid,rss,comm` on active release binaries during the live pilot:

| Machine | Process | Architecture | RSS Memory |
|---|---|---|---|
| `dinki` | `oc-server` | `x86_64` | **11.8 MB** (`12,052 KB`) |
| `dinki` | `ocd` | `x86_64` | **15.9 MB** (`16,312 KB`) |
| `dinki-mac-mini` | `ocd` | `aarch64` | **13.7 MB** (`14,032 KB`) |
| `dinki-mb` | `ocd` | `x86_64` | **15.6 MB** (`16,024 KB`) |
