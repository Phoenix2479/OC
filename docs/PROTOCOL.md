# OC Protocol & Cryptography Specification (v1 Draft)

> **Status:** Implemented and verified across Phases 1A–1E and the Pre-1F hardening pass (`suite_id = 1` frozen for Milestone 1).

This document defines the v1 identity/authorization model, cryptographic construction, first-time device enrollment flow, mailbox HTTP/WebSocket API, delivery/expiry semantics, and local daemon IPC contract for `OC`.

---

## 1. Identity, Addressing & Device Authorization

Every **profile** (human handle, e.g. `alice`, matching `[a-z][a-z0-9_-]{0,31}`) owns one or more **devices** (UUIDv4, e.g. `alice`'s laptop and `alice`'s Omarchy Phone).

### Future-Proof Addressing & Multi-Mailbox Namespacing
- **Address type (`oc-proto`):** Supports clean local handles (`bob`) on a single mailbox today and optional `user@host` addresses (`john@john-vps.example`) for Milestone 4 federation without changing envelope framing or AAD rules.
- **Local `mailbox_id` namespace (`ocd`):** Every account, contact, conversation, and ratchet session in `ocd`'s SQLite DB is scoped by `mailbox_id` from Day 1, enabling Milestone 2 multi-mailbox connections (e.g., Dave's mailbox + John's mailbox in one unified `oc` view) with zero schema migration pain.

### Device Keys (Generated Locally, Private Keys Never Leave the Device)

| Key | Algorithm | Purpose | Lifetime |
|---|---|---|---|
| **Device Identity Key (`IK_sign`)** | `Ed25519` | Signs `PrekeyBundle`s, `DeviceRoster` updates, and `GroupRoster` updates | Long-term (per device) |
| **Device DH Identity Key (`IK_dh`)** | `X25519` | Classical half of initial PQXDH key agreement | Long-term (per device) |
| **Signed Prekey (`SPK_dh`)** | `X25519` (signed by `IK_sign`) | Rotatable classical prekey for async session setup | Rotated periodically (30 days) |
| **PQ Signed Prekey (`SPK_pq`)** | `ML-KEM-768` (FIPS 203, signed by `IK_sign`) | Post-quantum encapsulation key for hybrid PQXDH session setup | Rotated periodically (30 days) |
| **One-Time Prekeys (`OPK_dh`, `OPK_pq`)** | Batches of `X25519` + `ML-KEM-768` | Single-use prekeys consumed on first contact for stronger initial forward secrecy | Replenished automatically by `ocd` |
| **Transport Cert (`TLS_cert`)** | `ECDSA P-256` (self-signed, clientAuth) | Mutual TLS device authentication to `oc-server` | Renewable with 30-day expiry warning |

### Who Authorizes a User's Devices? (Zero Server Trust for Membership)
A device's self-signed `PrekeyBundle` proves possession of its own key, **not** that the user approved that device. `oc-server` is **not** trusted to inject devices into a user's profile or into a group.

1. **First device (`B1`) — Initial Trust:**
   - When Alice first adds Bob, Alice verifies `B1`'s **Safety Fingerprint** (SHA-256 of canonical `(profile, device_id, ik_sign_pub, ik_dh_pub)` shown as short numeric/hex blocks) out-of-band (or via verified initial bundle import) and pins `B1` locally as trusted.
2. **Adding or revoking a second device (`B2`) — Signed `DeviceRoster`:**
   - Every profile maintains a monotonically numbered **`DeviceRoster`**:
     ```json
     {
       "profile": "bob",
       "roster_seq": 2,
       "active_devices": [
         { "device_id": "B1", "ik_sign_pub": "...", "ik_dh_pub": "..." },
         { "device_id": "B2", "ik_sign_pub": "...", "ik_dh_pub": "..." }
       ],
       "revoked_devices": [],
       "signed_by": "B1",
       "signature": "<Ed25519 signature by B1's IK_sign over canonical fields>"
     }
     ```
   - When Bob adds his Omarchy Phone (`B2`) or revokes a lost device, an **already-trusted device (`B1`)** signs `roster_seq + 1` and uploads it to `oc-server`.
   - When Alice's `ocd` fetches Bob's updated roster, it **accepts `B2` automatically only if** `roster_seq` strictly increases and `signature` verifies under a device key Alice **already trusts** for `bob`.
   - **Self-sync uses the exact same rule:** Alice's laptop (`A1`) only self-syncs to `A2` if `A2` is in Alice's own signed `DeviceRoster`. A compromised mailbox server can never inject a rogue device into Bob's list or Alice's self-sync list.
   - **Recovery fallback (if Bob lost all previous devices):** Because no previously trusted device signed the new device, Alice's `ocd` **refuses to silently encrypt to it** and alerts Alice (`"bob has an unverified new device — inspect & approve with /verify"`) until Alice explicitly re-verifies and approves it.
   - **Offline sender behavior when membership changes:** Messages Alice already encrypted while offline (before seeing `roster_seq + 1`) remain encrypted for the devices she knew at compose time; if a device was revoked, `409 StaleDevices` triggers a clean re-wrap (see Section 5). Newly added devices receive all *future* messages once Alice syncs and verifies the new roster.
3. **Group Membership Authorization (Phase 1G — Signed `GroupRoster`):**
   - Groups use the exact same signed-roster rule: a **`GroupRoster`** (`group_id`, monotonic `group_epoch`, `admins: [profile]`, `members: [profile]`, `signed_by: (admin_profile, admin_device_id)`, `signature`) must be signed by a trusted device of a current group admin. Clients verify the signature before adopting a new `group_epoch` or wrapping keys for any newly added member.

---

## 2. End-to-End Encryption (`suite_id = 1`)

Every wire envelope carries an explicit `suite_id` so future reviewed ciphersuites (e.g., `suite_id = 2` adding SPQR / PQ-MLS for continuous post-quantum PCS) can be introduced without breaking the mailbox server.

### 2.1 OC v1 Hybrid PQXDH + Double Ratchet Profile (`suite_id = 1`)
`suite_id = 1` is an **OC v1 protocol profile** modeled on the Signal PQXDH and Double Ratchet specifications (not claiming byte-for-byte Signal wire conformance until independently audited):

1. **Session Establishment — OC v1 Hybrid PQXDH Profile (`X25519 + ML-KEM-768 + Ed25519 + HKDF-SHA256`):**
   - Uses `X25519` (`DH1–DH3`, plus `DH4` when an OPK is available) + `ML-KEM-768` (`PQ_ct`, `PQ_ss`) + `Ed25519` (`IK_sign` verifying `SPK_dh`, `SPK_pq`, `OPK_dh`, `OPK_pq`).
   - Exact HKDF-SHA256 derivation for the 32-byte initial root key `RK_0`:
     - `salt` = 32 zero bytes (`0x00 * 32`)
     - `IKM` = `0xFF * 32 || DH1 || DH2 || DH3 [|| DH4] || PQ_ss` (160 bytes without OPK, 192 bytes with OPK)
     - `info` = UTF-8 bytes of the compact JSON object (no whitespace, fixed field order):
       ```json
       {"domain":"OC_v1_PQXDH","sender_device":"<uuid>","recipient_device":"<uuid>","sender_ik_dh":"<b64url>","recipient_ik_dh":"<b64url>","conversation_id":"<uuid>","epoch":"<uuid>"}
       ```
   - Produces initial `RK_0` offline even if `B1` is asleep.
   - **Fixed `OC_v1_PQXDH` Test Vector** (independently verified against RFC 5869 HKDF-SHA256 and enforced by `oc_v1_pqxdh_hkdf_fixed_test_vector_matches_spec`):
     - Inputs: `DH1 = 0x11*32`, `DH2 = 0x22*32`, `DH3 = 0x33*32`, `DH4 = 0x44*32`, `PQ_ss = 0x55*32`, `sender_device = 11111111-1111-4111-8111-111111111111`, `recipient_device = 22222222-2222-4222-8222-222222222222`, `sender_ik_dh = b64url(0xaa*32)`, `recipient_ik_dh = b64url(0xbb*32)`, `conversation_id = 33333333-3333-4333-8333-333333333333`, `epoch = 44444444-4444-4444-8444-444444444444`.
     - `SHA-256(info)`: `27d85af11ce807ed8e8903baec9336f795b0ce20e69af73fa363f9515e947626`
     - `RK_0` (with `DH4`): `ee7e3a47a83b1fba0f72c3a4f618214aee818fb753727991c69c609d8bdb409e`
     - `RK_0` (without `DH4`): `14f32fb9e367ce46e8f1c3c1ca6e25191fa9b60d50acc92c5670406e18a313a4`
2. **Ongoing Pairwise Channel (`A1 <-> B1`) — OC v1 Double Ratchet Profile:**
   - Standard `X25519` DH ratchet + `HKDF-SHA256` symmetric chain/message-key ratchet + `ChaCha20-Poly1305` AEAD, with bounded skipped-message-key storage (`MAX_SKIP = 1000` per session, `MAX_SKIP_AGE = 7 days`).
   - All ephemeral secrets implement `zeroize::ZeroizeOnDrop`.

#### Explicit Security Guarantees (and Boundaries) for `suite_id = 1`
- **Guaranteed:**
  - **Hybrid Post-Quantum confidentiality at session establishment:** An adversary recording traffic ("Harvest Now, Decrypt Later") must break **both** `X25519` and `ML-KEM-768` to recover session keys.
  - **Per-message forward secrecy:** Chain keys are erased immediately after deriving each message key.
  - **Classical post-compromise security (PCS):** `X25519` DH ratcheting heals from a transient device-state compromise on the next reply turn against classical adversaries.
  - **Sender & context authentication:** A compromised mailbox server cannot forge messages, relabel `kind`, swap `epoch`/`conversation_id`, or replay envelopes.
- **Explicitly NOT claimed for `suite_id = 1` (deferred to `suite_id = 2`):**
  - Continuous *post-quantum* post-compromise recovery after a live memory theft (e.g., Signal SPQR / PQ-MLS) is a future goal for `suite_id = 2` once a reviewed Rust implementation is adopted—we do **not** invent an ad-hoc PQ re-encapsulation cadence in `suite_id = 1`.

### 2.2 Two-Layer Authenticated Envelope (Encrypt-Once Body + Per-Device Wrappers)
Every message—whether a 1-on-1 DM (multi-device + self-sync) or a 5–50 member group—uses **two distinct AEAD layers** with distinct AADs so there is zero contradiction between shared body encryption and per-device delivery:

1. **Layer A — Shared `encrypted_body` (encrypted once per message):**
   - Sender `A1` generates a fresh random 32-byte `content_key` and encrypts the canonical inner plaintext frame using `ChaCha20-Poly1305` (with a fixed all-zero 96-bit nonce, safe because `content_key` is strictly single-use).
   - **`BodyAAD` (no `target_device` — binds the shared conversation context):**
     ```text
     BodyAAD = canonical("OC-v1-BODY", suite_id, conversation_id, sender_address,
                         sender_device, message_id, epoch, kind, permit_or_empty)
     ```
   - Computes `body_hash = SHA-256(encrypted_body)`.
   - Inner plaintext frame (validated strictly *after* decryption: UTF-8, allowed control chars `\n\t\r`, max 16,000 bytes text):
     ```json
     { "v": 1, "kind": "text", "sent_at_ms": 1796574000000, "body": "Hello from OC", "reply_to": null }
     ```

2. **Layer B — Per-Device `wrapped_keys[]` (one entry per target device `D`, including sender's own other devices for self-sync):**
   - Over the pairwise `(A1 <-> D)` Double Ratchet session, `A1` encrypts the 64-byte payload `content_key (32B) || body_hash (32B)`.
   - **`WrapperAAD` (binds this exact wrapper to one recipient device and the ratchet header):**
     ```text
     WrapperAAD = canonical("OC-v1-WRAP", suite_id, conversation_id, sender_address,
                            sender_device, target_device, message_id, epoch,
                            kind, permit_or_empty, ratchet_header)
     ```
   - On receipt, `D` decrypts its `wrapped_key` (verifying `WrapperAAD`), verifies `SHA-256(encrypted_body) == body_hash`, and then decrypts `encrypted_body` (verifying `BodyAAD`).

---

## 3. Complete First-Time Join Flow (Blank `laptop-b` → First Authenticated Request)

Device enrollment (**mailbox owner granting a device access to `oc-server`**) is strictly separate from contact email invitations (**Alice inviting already-enrolled Bob to chat**).

### How `oc-server` handles TLS on `/v1/enroll/claim` vs. authenticated `/v1/*`
- **Direct TLS 1.3 mTLS mode (default):** `oc-server` runs TLS 1.3 (`rustls`) with optional client-certificate presentation at the TLS handshake and enforces **mandatory enrolled client-cert fingerprint + Bearer token checks** in HTTP auth middleware on every route *except* `GET /v1/health` and `POST /v1/enroll/claim`. Enrollment URIs pin the exact server cert SHA-256 (`pin=sha256:<64-hex>`).
- **Reverse-Proxy Public HTTPS mode (`--proxy-mode`, Phase 2A):** Designed for public VPS deployments behind `nginx` `:443` + Let's Encrypt. `oc-server` refuses to bind non-loopback addresses (`127.0.0.1` / `::1` only). Enrollment URIs use `pin=webpki` (verifying the public HTTPS certificate against the OS CA bundle over TLS 1.3 only). Because TLS terminates at `nginx`, `oc-server --proxy-mode` authenticates every `/v1/*` HTTP and WebSocket request using **both** `Authorization: Bearer <token>` **and** a live Ed25519 request-proof signature (`X-OC-Device-Id`, `X-OC-Timestamp`, `X-OC-Signature` over canonical `("OC-v1-HTTP-AUTH", device_id, method, path_and_query, timestamp, sha256(body))` with a ±60s anti-replay window) verified against the device's enrolled `IK_sign` key.
- Both modes cleanly solve: (1) zero-device startup, (2) dynamic trust reload when new devices enroll without restarting `oc-server`, and (3) a clean first-time enrollment route on the exact same port.

### Step-by-Step Walkthrough (Blank `laptop-b` Joining `host-a`)

1. **Host issues a 15-minute single-use enrollment code (on `host-a`):**
   - Owner runs `ochat server invite-device bob`.
   - `oc-server` stores `sha256(code)` bound to `profile = "bob"`, `expires_at = now + 900s`, and prints a self-contained pairing URI carrying the server's exact TLS certificate SHA-256 fingerprint (`pin`):
     ```text
     oc-enroll://v1?url=https%3A%2F%2Fmailbox.tail1234.ts.net%3A8443&pin=sha256:<64-hex-fp>&code=<base64url-256bit>
     ```
   - Owner delivers this string to Bob out-of-band (in person, SMS, etc.). *(Alternative for scripted setups: `ochat server enroll` with explicit `bundle.json` + `.ticket` + `server-cert.pem`.)*

2. **Blank `laptop-b` generates local state before touching the network:**
   - Bob runs `ochat setup` → picks **"Join an existing mailbox"** → pastes the `oc-enroll://v1?...` URI.
   - `ochat` generates Bob's device keys (`IK_sign`, `IK_dh`, `SPK_dh`, `SPK_pq`, initial OPKs, `tls_key`/`tls_cert`), a random `device_id`, and a random idempotency key `claim_id` (UUID), saving them to local `pending_enrollment` state (keys in `oo7` keyring).

3. **Server-pinned bootstrap request (`POST /v1/enroll/claim`):**
   - `ochat` opens TLS 1.3 to `url`, verifying the server's presented certificate SHA-256 **strictly equals `pin`** (aborting immediately on mismatch—no TOFU blind trust).
   - Sends:
     ```json
     {
       "code": "<base64url-256bit>",
       "claim_id": "<uuid>",
       "device_id": "<uuid>",
       "tls_cert_pem": "-----BEGIN CERTIFICATE-----...",
       "prekey_bundle": { "...signed by IK_sign..." }
     }
     ```
   - `oc-server` atomically verifies `sha256(code)` (unexpired, unused), validates `prekey_bundle` signatures, inserts the enrolled device (`devices` + `tls_cert_fp` + `token_hash` + `prekey_bundles`), and records an idempotency receipt keyed by `(code_hash, claim_id, device_id)` for **5 minutes**.
   - Returns `200 OK`: `{ "profile": "bob", "device_id": "...", "token": "<256-bit>", "server_cert_pem": "..." }`.

4. **Drop-after-redemption recovery:**
   - If the network drops *after* `oc-server` commits step 3 and *before* `laptop-b` receives the HTTP 200 body, `laptop-b` still has `pending_enrollment` (with the same `code`, `claim_id`, `device_id`).
   - Re-running `ochat setup --resume` (or automatic retry) re-POSTs the exact same `(code, claim_id, device_id)` within the 5-minute window: `oc-server` rotates & returns a fresh `token` for that already-bound `(code_hash, claim_id, device_id)` (never exposing a stored plaintext token, and rejecting any *different* `claim_id` or `device_id` with `403`).

5. **First authenticated request:**
   - `laptop-b` stores `token` in `oo7`, pins `server_cert_pem`, clears `pending_enrollment`, starts `ocd`, and connects to `GET /v1/contacts` + `GET /v1/stream` presenting both its enrolled `tls-cert.pem` and `Authorization: Bearer <token>`.
   - Bob is now enrolled on the mailbox—still with **0 active chats** until he exchanges/verifies a contact or accepts Alice's email invitation (`/accept <token>`).

---

## 4. Mailbox Server Wire Protocol (`oc-server`)

All routes except `/v1/health` and `/v1/enroll/claim` require **both** `Authorization: Bearer <token>` and an enrolled client TLS certificate matching that device's registered `tls_cert_fp`.

### HTTP Endpoints (`/v1/*`)

| Endpoint | Method | Auth | Purpose |
|---|---|---|---|
| `/v1/health` | `GET` | None | Lightweight health probe (no sensitive info) |
| `/v1/enroll/claim` | `POST` | Enrollment code | First-time device enrollment (idempotent via `claim_id` for 5 min) |
| `/v1/keys/bundle` | `PUT` | Device | Upload/rotate signed `PrekeyBundle` and replenish one-time prekeys |
| `/v1/roster` | `PUT` | Device | Publish a new signed `DeviceRoster` (`roster_seq + 1`) for own profile |
| `/v1/devices/rotate-cert` | `POST` | Device | Zero-downtime client mTLS cert rotation signed by `IK_sign` (10 min old-cert grace, Phase 2D) |
| `/v1/devices/{device_id}/revoke` | `POST` | Device | Revoke another device belonging to own profile (after publishing signed `DeviceRoster` removing it) |
| `/v1/keys/devices/{profile}` | `GET` | Device | Fetch latest signed `DeviceRoster` + active device `PrekeyBundle`s (`?pop_opk=1` default pops 1 OPK/device; `?pop_opk=0` for read-only roster sync) |
| `/v1/contacts` | `GET` | Device | Return active mutual relationships `{ peer -> epoch }` and pending requests |
| `/v1/contacts/{peer}/approve` | `POST` | Device | Approve a contact; when both approve, creates shared `epoch` UUID |
| `/v1/contacts/{peer}/remove` | `POST` | Device | Delete both directions, pending invitations, & permits; cancels undelivered mail for that `epoch` |
| `/v1/invites` | `POST` | Device | Queue a 24h single-use email invitation (anti-enumeration; 60s cooldown; async mail worker) |
| `/v1/invites/code` | `POST` | Device | Issue a zero-SMTP, single-use 24h copy-paste contact invite token (`/accept <token>`, Phase 2A) |
| `/v1/invites/accept` | `POST` | Device | Redeem single-use invite token (email or copy-paste code) on signed-in profile → fresh mutual `epoch` |
| `/v1/permits` | `GET` | Device | List active directional media permits granted by and to caller (Phase 2C) |
| `/v1/permits/{sender}/grant` | `POST` | Device | Grant/replace directional media permit (`allow_file`, `allow_voice`, `online_only`, optional `max_bytes`) |
| `/v1/permits/{sender}/revoke` | `POST` | Device | Revoke directional media permit (cancels undelivered media & deletes server blobs) |
| `/v1/blobs/{blob_id}` | `PUT` / `GET` | Device | Upload (`X-OC-Permit`, max 25 MiB, E2EE ciphertext) or download authorized encrypted media blob |
| `/v1/conversations` | `GET` / `POST` | Device | List active conversations (DMs & groups) or create group with signed `GroupRoster` (Phase 1G) |
| `/v1/conversations/{id}/roster` | `PUT` | Device | Publish signed `GroupRoster` update (`group_epoch + 1`) for member add/remove (Phase 1G) |
| `/v1/messages` | `POST` | Device | Submit message (`encrypted_body` + per-target `wrapped_keys[]`; idempotent by `(sender, id)`) |
| `/v1/inbox` | `GET` | Device | Paginated pull of pending envelopes (`?after=<seq>&limit=50`) |
| `/v1/deliveries/{sender}/{id}/ack` | `POST` | Device | Mark delivered to this device; triggers payload GC when all targets reach terminal state |
| `/v1/deliveries/{sender}/{id}/reject` | `POST` | Device | Permanently reject invalid/corrupt envelope for this device (prevents retry loops) |
| `/v1/receipts` | `POST` | Device | Batch query delivery states for sent message IDs |

### Real-Time Push Stream
- `GET /v1/stream` (**WebSocket upgrade**): Pushes `envelope`, `receipt`, `contact_updated`, and `roster_updated` events with periodic ping/pong keepalives.
- On reconnect, `ocd` runs `/v1/inbox` + `/v1/contacts` catch-up so **no messages are missed while offline within the server's 30-day retention window**.

---

## 5. Exact Delivery, Revocation, Expiry & Crash-Safety Semantics

### 5.1 Single Stale-Device-List Rule: Atomic `409 StaleDevices`
We do **not** allow silent partial acceptance on `/v1/messages`:
- If **any** device listed in `wrapped_keys[]` is inactive/revoked on `oc-server`, the server atomically rejects `POST /v1/messages` with **HTTP `409 Conflict`**:
  ```json
  { "error": "stale_devices", "revoked": ["B2"], "active_devices": ["B1", "A2"] }
  ```
- Nothing is stored partially. `ocd` **never** mutates its local `trusted_rosters` from an unsigned `409 StaleDevices` response. Instead, `ocd` fetches each member's latest signed `DeviceRoster` (`?pop_opk=0`) and verifies its Ed25519 signature:
  - If the verified signed roster confirms `B2` was revoked by its owner, `ocd` surgically drops `B2`'s wrapper from `wrapped_keys[]` (preserving surviving ratchets and `pqxdh_init`) under the same `message_id` and retries automatically.
  - If the server claims a still-trusted device is revoked *without* a signed roster update from its owner, `ocd` refuses to drop the device from `trusted_rosters`, pauses delivery of that outbox row, and surfaces a `device_alert` (`server_revoked_without_signed_roster`).
- If a device (`B2`) is revoked **after** `POST /v1/messages` was already accepted (`200 OK`), `oc-server` marks `B2`'s pending `deliveries` row `revoked=1` so it never blocks receipt resolution or payload GC.

### 5.2 Exact Receipt & Retention States (What the Sender Sees)

| Sender Status | Exact Meaning |
|---|---|
| `Queued` | Persisted locally in `ocd`'s `outbox`, not yet accepted by `oc-server` |
| `At mailbox` | Accepted by `oc-server` (`200 OK`); held up to the **30-day retention TTL** waiting for recipient devices |
| `Delivered` | At least one active **recipient** device (excluding sender self-sync devices) has decrypted, validated, and called `/ack` |
| `Rejected` | Zero recipient devices ack'd, and every remaining active recipient device explicitly called `/reject` |
| `Cancelled` | Contact/group `epoch` was invalidated (or media permit revoked) before any recipient device ack'd |
| `Expired` | **All** recipient devices stayed offline past the 30-day retention TTL without any device ack'ing. Server purges `encrypted_body` + `wrapped_keys` and keeps a lightweight `expired` receipt tombstone for 7 days so the sender sees `Expired` (not stuck `At mailbox` forever) |

### 5.3 Server Storage & GC Rules
- **SQLite WAL mode** (`PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`); read endpoints use read-only transactions; no external I/O (like mail sending) ever runs inside a DB lock.
- **Automatic payload purge:** As soon as every target device's `deliveries` row reaches a terminal state (`received`, `rejected`, `revoked`, `cancelled`, or `expired` at 30 days), `oc-server` zeroes/deletes `encrypted_body` and `wrapped_keys` and retains only bounded receipt/dedup metadata for 7 days.
- **Per-profile quotas & rate limits:** Configurable max pending bytes per profile (default 50 MB) and per-device request rate limits.

### 5.4 Crash-Safe Local Ratchet + Outbox Atomicity (in `ocd`)
- Whenever `ocd` encrypts an outgoing message, **advancing the Double Ratchet state AND inserting the ready-to-send encrypted envelope into `outbox` happen inside one single SQLite `BEGIN IMMEDIATE ... COMMIT` transaction.**
- Similarly, on incoming decryption, **advancing the ratchet state AND inserting the decrypted message into `inbox` happen in one atomic SQLite transaction** (before calling `/v1/ack`).
- If `ocd` crashes right after `COMMIT` and before HTTP `POST /v1/messages` finishes, restart simply retries sending the already-saved `outbox` envelope with the same `message_id` **without advancing the ratchet twice**.

---

## 6. Email Invitations & Contact Email Metadata (Milestone 1)

- **Local contact email metadata:** Users can attach an email address to their own profile and to any contact (`ochat contact set-email <peer> <email>`), persisted in `ocd`'s local SQLite DB and exposed over IPC (`list_conversations`).
- **Host email binding:** Mailbox owner binds an enrolled profile's email (`ochat server set-invite-email <profile> <email>`).
- **Issuing an invite:** Sender runs `/invite <email>` (or `/invite` inside an existing chat to use the saved email). `oc-server` checks the address quietly (returning `{"ok": true}` even if unknown/self to prevent enumeration), enforces a 60-second per-pair cooldown, stores `sha256(token)` (24h TTL) **plus** a durable outbound mail job in SQLite, and commits immediately.
- **Mail transport (Overlook-optional):** A background async mail worker (outside any SQLite lock) delivers via:
  1. **Pickup / portable handoff (default, zero external app required):** Writes a clean plain-text `.eml` to `<host_state>/outgoing/`. `ochat compose-invite` opens it in `overlook` *if installed*, otherwise falls back to `xdg-open mailto:...` or prints the copyable plain-text email for manual/agent sending.
  2. **Direct send (optional):** Uses `/usr/sbin/sendmail` when `OC_MAIL_FROM` is configured.
- **Copy-paste invite codes (Phase 2A, zero-SMTP default for public users):** Any enrolled user can run `ochat invite-code` (or `/invite-code` inside `oc`) to request a 24-hour, single-use invite token from `POST /v1/invites/code` without configuring SMTP or installing Overlook. They paste the generated message into their own email client (or pass `--email <addr>` for optional Overlook/`mailto:` draft handoff), and the recipient redeems it with `/accept <token>` (self-redemption rejected; burned atomically on first use).
- **Redemption:** No auto-accept URL (immune to email link scanners). Recipient enters `/accept <token>` inside their authenticated `oc`/`ochat` client to redeem atomically and create a fresh mutual `epoch`. Contact removal deletes pending invitations.

---

## 7. Local Daemon IPC Protocol (`ocd` ↔ `oc` / `ochat` CLI & Future GUI)

`ocd` listens on `$XDG_RUNTIME_DIR/oc/daemon.sock` (`0600` permissions, verified via `SO_PEERCRED` UID match).
Messages are **NDJSON** (one JSON object per line, max 1 MiB per line).

> **Trust boundary note:** Any process running as your OS user (including `oc`, a future Qt Quick GUI, shell scripts, or a local AI agent) can connect to this socket, read decrypted history and contact emails, and send messages as you.

### Commands (Client → `ocd`)
- `{"id": 1, "cmd": "status"}` → connection state (`connected`/`reconnecting`/`offline`), own profile, device ID, mailbox URL, unread totals, and cert expiry days/warnings (optional top-level `"mailbox_id"` routes any mailbox-scoped command to a specific paired mailbox)
- `{"id": 1a, "cmd": "list_mailboxes"}` / `{"id": 1b, "cmd": "reload_mailboxes"}` → list all connected mailboxes or hot-load newly paired mailboxes in `DaemonHub` (Phase 2B)
- `{"id": 2, "cmd": "list_conversations"}` → DMs and groups (`mailbox_id`, `conversation_id`, `kind`, `title`, `members`, optional `email`, `active`, `verified`, `unread_count`, `last_message_preview`, `last_event_at_ms`)
- `{"id": 3, "cmd": "get_messages", "conversation_id": "...", "before_seq": null, "limit": 50}` → local decrypted timeline
- `{"id": 4, "cmd": "send_text", "conversation_id": "...", "text": "hello"}` → atomic ratchet + outbox commit, dispatches via `ocd`
- `{"id": 5, "cmd": "mark_read", "conversation_id": "..."}` → clears local unread count
- `{"id": 6, "cmd": "create_group", "name": "Family", "members": ["bob", "sister", "mom", "dad"]}` → creates signed `GroupRoster` (Phase 1G)
- `{"id": 6a, "cmd": "add_group_member", "group_id": "...", "member": "frank"}` → admin-signed `group_epoch + 1` adding a mutually approved contact (Phase 1G)
- `{"id": 6b, "cmd": "remove_group_member", "group_id": "...", "member": "eve"}` → admin-signed `group_epoch + 1` rotating `EpochId` so removed member cannot read or send new messages (Phase 1G)
- `{"id": 7, "cmd": "approve_contact", "peer": "bob"}` / `{"id": 8, "cmd": "remove_contact", "peer": "bob"}`
- `{"id": 9, "cmd": "invite_email", "email": "bob@example.com"}` / `{"id": 9a, "cmd": "issue_invite_code"}` / `{"id": 10, "cmd": "accept_invite", "token": "..."}`
- `{"id": 11, "cmd": "set_contact_email", "peer": "bob", "email": "bob@example.com"}`
- `{"id": 12, "cmd": "verify_device", "peer": "bob", "device_id": "..."}` → inspect or explicitly trust a peer's device fingerprint (also drains any held pending envelopes from that device)
- `{"id": 13, "cmd": "list_peer_devices", "peer": "bob"}` → list trusted & unverified devices + Safety Fingerprints for a peer
- `{"id": 14, "cmd": "pin_device", "peer": "bob", "entry": {...}}` → pin a peer's verified `RosterDeviceEntry` live inside `ocd` and drain any held envelopes
- `{"id": 15, "cmd": "authorize_own_device", "entry": {...}}` → sign and publish an updated `DeviceRoster` endorsing a new own device
- `{"id": 16, "cmd": "revoke_own_device", "device_id": "..."}` → sign and publish an updated `DeviceRoster` revoking another own device, then revoke it on `oc-server`
- `{"id": 16a, "cmd": "rotate_cert"}` → zero-downtime client mTLS cert + signed prekey (SPK) rotation (Phase 2D)
- `{"id": 16b, "cmd": "grant_media_permit", "sender": "alice", "allow_file": true, "allow_voice": true, "online_only": false}` / `revoke_media_permit` / `list_media_permits` (Phase 2C)
- `{"id": 16c, "cmd": "send_media", "conversation_id": "...", "kind": "file|voice", "path": "..."}` / `{"id": 16d, "cmd": "download_media", "message_id": "..."}` → E2EE original-quality media upload and safe `0600` non-executable download (Phase 2C)
- `{"id": 17, "cmd": "subscribe"}` → subscribes this client connection to live push events

### Events (`ocd` → Subscribed Clients)
- `{"event": "message_received", "conversation_id": "...", "message": {...}}`
- `{"event": "message_status", "conversation_id": "...", "id": "...", "status": "queued|sent|delivered|rejected|cancelled|expired"}`
- `{"event": "contact_updated", "conversation": {...}}`
- `{"event": "device_alert", "peer": "bob", "reason": "unverified_new_device", "device_id": "...", "fingerprint": "..."}`
- `{"event": "connection_changed", "state": "connected|reconnecting|offline", "detail": "..."}`
