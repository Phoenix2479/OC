# OC Operations, Key/Cert Rotation & Backup Guide (Phase 2D)

This runbook covers day-2 operations for both `oc-server` mailbox hosts and `ocd` client machines.

---

## 1. Certificate Expiry Monitoring & Zero-Downtime Rotation

### Client Device mTLS Certificates & Signed Prekeys (`ocd`)

Every enrolled device generates a 365-day ECDSA P-256 client TLS certificate and rotatable X25519 + ML-KEM-768 signed prekeys (`SPK`).

- **Check remaining days:**
  ```bash
  ochat status
  ochat mailboxes
  ```
  Whenever a client certificate (or pinned server certificate) has **≤ 30 days remaining**, `ochat status` surfaces an explicit `WARNING:` banner.
- **Zero-downtime rotation (no daemon restart, no dropped messages):**
  ```bash
  ochat device rotate-cert
  # Or for a secondary mailbox:
  ochat --mailbox work device rotate-cert
  ```
  What happens atomically:
  1. `ocd` generates a fresh 365-day client TLS certificate and signs `("OC-v1-ROTATE-CERT", device_id, new_fp)` with `IK_sign`.
  2. `oc-server` verifies the Ed25519 signature, updates `devices.tls_cert_fp`, and keeps the previous certificate accepted in `device_cert_grace` for **10 minutes** so in-flight requests never fail.
  3. `ocd` hot-swaps its active `MailboxClient` in-place, rotates `SPK_dh` + `SPK_pq` (retaining the prior 2 SPKs for in-flight offline messages), uploads the updated `PrekeyBundle` over the **new** mTLS cert, and saves the updated secret bundle to `oo7` / `0600` keystore.

### Server TLS Certificate (`oc-server`)

- **Option 1 (`nginx` `:443` + Let's Encrypt, `--proxy-mode`):** `certbot.timer` renews automatically with zero client changes (`pin=webpki`).
- **Option 2 (Direct pinned TLS 1.3 `:8443`):** Monitor expiry in cron or a systemd timer:
  ```bash
  sudo -u oc-server oc-server --state /var/lib/oc-server cert-status
  ```
  `cert-status` prints the SHA-256 pin and remaining days, and **exits non-zero** when `<= 30` days remain.

---

## 2. Per-Profile Storage Quotas & Rate Limits

`oc-server` enforces a bounded pending storage quota (messages + encrypted media blobs) and bounded per-IP / per-device token-bucket rate limits out of the box. Tune them via CLI flags or environment variables in `oc-server.service`:

| Flag | Env Var | Default | Purpose |
|---|---|---|---|
| `--profile-quota-mb` | `OC_PROFILE_QUOTA_MB` | `50` | Max pending MiB per profile (messages + unpurged media blobs) |
| `--rate-limit-device-burst` | `OC_RATE_DEVICE_BURST` | `240` | Authenticated per-device burst capacity |
| `--rate-limit-device-rps` | `OC_RATE_DEVICE_RPS` | `15` | Authenticated per-device sustained req/sec |
| `--rate-limit-enroll-burst` | `OC_RATE_ENROLL_BURST` | `8` | Unauthenticated per-IP `/v1/enroll/claim` burst capacity |

---

## 3. Safe Online Backups & Restore

Both `mailbox.db` (server) and `client.db` (client) run in SQLite **WAL mode**. Never copy raw `.db` files with `cp` while a daemon is writing—use SQLite's online `.backup` API so backups are snapshot-consistent.

### Backing Up `oc-server` (Mailbox Host)

```bash
BACKUP_DIR="/var/backups/oc-server/$(date +%F)"
sudo install -d -m 0700 "$BACKUP_DIR"

# Snapshot-consistent online SQLite backup
sudo sqlite3 /var/lib/oc-server/mailbox.db ".backup '${BACKUP_DIR}/mailbox.db'"

# Back up direct-TLS server cert/key (if not using --proxy-mode)
sudo cp -a /var/lib/oc-server/server-cert.pem /var/lib/oc-server/server-key.pem "$BACKUP_DIR/" 2>/dev/null || true
sudo chmod 0600 "$BACKUP_DIR"/*
```

> Note: `mailbox.db` holds **zero plaintext messages**—only device public keys, encrypted ciphertext pending delivery, and relationship metadata. Still protect backups `0600` because `server-key.pem` and hashed bearer tokens live there.

### Restoring `oc-server`

```bash
sudo systemctl stop oc-server.service
sudo install -o oc-server -g oc-server -m 0600 "${BACKUP_DIR}/mailbox.db" /var/lib/oc-server/mailbox.db
sudo rm -f /var/lib/oc-server/mailbox.db-wal /var/lib/oc-server/mailbox.db-shm
# Restore server-cert.pem + server-key.pem if using direct pinned TLS
sudo systemctl start oc-server.service
```

### Backing Up & Restoring Client History (`ocbackup`)

Use `ocbackup` (or `ochat backup`) to export a **passphrase-encrypted** (`PBKDF2-HMAC-SHA256` 600,000 rounds + `ChaCha20-Poly1305`, mode `0600`) archive of your readable chat history, conversations, contact emails, and optionally saved downloads to any destination (USB drive, external disk, Syncthing folder, etc.):

```bash
# Export to a destination folder (creates a timestamped .ocbackup file) or explicit path:
ocbackup export ~/Backups/
ocbackup export /run/media/$USER/USB/my-chats.ocbackup --include-downloads

# Verify an archive without touching local state:
ocbackup inspect /run/media/$USER/USB/my-chats.ocbackup

# After reinstalling Omarchy or switching laptops:
# 1. Pair a brand-new device first (`ochat pair ...` or `ochat setup`)
# 2. Import your encrypted history idempotently:
ocbackup import /run/media/$USER/USB/my-chats.ocbackup
```

> **Important (Double Ratchet safety):** `ocbackup` intentionally **never** exports device private keys or live Double Ratchet sessions. Restoring after an OS reinstall always pairs a fresh device identity and merges your readable history cleanly without ratchet-clone hazards.

### Local Secure Erase (`ochat erase` & TUI `/erase`)

- **Single chat (in TUI):** Type `/erase` then `/erase confirm` inside `oc` (or `ochat erase --chat <target>`) to wipe all local messages and shred downloaded attachments for that chat (`PRAGMA secure_delete = ON; VACUUM;`) while keeping the encrypted session active.
- **All local chat history:** Type `/erase-all` then `/erase-all confirm` inside `oc` (or `ochat erase --all`) to wipe all local messages and shred `<state>/downloads/`.
- **Full panic wipe (history + keys + database):** Run `ochat erase --all --nuke-identity` to also delete device keys from the OS keyring (`oo7`) and shred `secrets.*.json` and `client.db`.

> Note: Local erase affects **your device only**—it cannot delete messages already decrypted on another participant's machine. On modern SSDs / copy-on-write filesystems, pair local erase with full-disk encryption (LUKS, Omarchy's default).

---

## 4. Arch Linux / Omarchy Packaging (`x86_64` & `aarch64`)

See [packaging/arch/PKGBUILD](../packaging/arch/PKGBUILD) for the native Arch package installing:
- `/usr/bin/{oc,ochat,ocbackup,ocd,oc-server}`
- `/usr/lib/systemd/user/ocd.service`
- `/usr/lib/systemd/system/oc-server.service`
- `/usr/share/doc/oc/*.md`

Build and install locally on Omarchy (`x86_64` or `aarch64`):

```bash
cd packaging/arch
makepkg -si
```
