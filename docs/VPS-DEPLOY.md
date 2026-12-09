# Deploying `oc-server` on a Public VPS (Phase 2A)

`oc-server` is a **zero-plaintext, blind store-and-forward mailbox**. It never holds decryption keys, never executes message bytes, enforces strict request/body/storage caps (`2 MiB` max JSON body, `25 MiB` max encrypted media blob, `256` max concurrent connections, `50 MiB` default per-profile pending quota), and includes built-in per-IP and per-device token-bucket rate limiting (`429 Too Many Requests`).

You can expose `oc-server` on a VPS (such as Hetzner) in **either** of two supported modes depending on your threat model and network environment.

---

## Choosing a Deployment Mode

| Property | Option 1: `nginx` `:443` + Let's Encrypt (`--proxy-mode`) | Option 2: Direct TLS 1.3 mTLS (`:8443`, pinned cert) |
|---|---|---|
| **Works on strict corporate / hotel / airport Wi-Fi** | **Yes** (standard HTTPS port `443`) | Sometimes blocked on non-443 ports |
| **TLS verification** | Standard WebPKI (`pin=webpki`, TLS 1.3 only, OS CA bundle) | Strict leaf SHA-256 cert pinning (`pin=sha256:...`, zero CA trust) |
| **Device authentication** | `Authorization: Bearer` + **Ed25519 per-request signature** (`X-OC-Signature`, ±60s anti-replay) | `Authorization: Bearer` + **TLS 1.3 client certificate mTLS** |
| **Edge DDoS / flood absorption** | **`nginx` `limit_req` + connection limits** before requests reach `oc-server` | Handled directly by `oc-server` (`256` conn cap + token-bucket limiter) |
| **Certificate renewal** | Automatic via `certbot` (no client re-pinning) | Self-signed cert (valid 365 days; rotating requires updating pin) |
| **End-to-end message security** | **Identical** — Hybrid PQXDH + Double Ratchet + signed rosters; neither `nginx` nor a rogue CA can read or forge chat messages | **Identical** |

**Recommendation:**
- Use **Option 1 (`nginx` `:443` + `--proxy-mode`)** for public VPS deployments serving friends/family over normal internet/Wi-Fi. Edge `nginx` rate-limiting protects the VPS better against volumetric floods, port `443` works everywhere, and Ed25519 request-proof signing gives cryptographic device authentication on every HTTP & WebSocket request even though TLS terminates at `nginx`.
- Use **Option 2 (Direct TLS 1.3 mTLS `:8443`)** when you want **zero CA trust** (private Tailscale / WireGuard networks or paranoid direct-pin setups where every client pins your exact server certificate hash).

---

## 1. Create a Dedicated Unprivileged System User & State Directory

Never run `oc-server` as `root` or your personal login user on a shared VPS. Isolate it so even a hypothetical web-stack bug cannot read other apps, SSH keys, or `/etc/nginx`:

```bash
sudo useradd --system --home-dir /var/lib/oc-server --shell /usr/sbin/nologin oc-server
sudo install -d -o oc-server -g oc-server -m 0700 /var/lib/oc-server
sudo install -m 0755 ./target/release/oc-server /usr/local/bin/oc-server
sudo install -m 0755 ./target/release/ochat /usr/local/bin/ochat
```

---

## 2. Hardened `systemd` Service (`/etc/systemd/system/oc-server.service`)

### Option 1 — Behind `nginx` (`--proxy-mode`, loopback only)

`oc-server --proxy-mode` refuses to bind to anything other than `127.0.0.1` or `::1`.

```ini
[Unit]
Description=OC Blind Encrypted Mailbox Server (proxy mode)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=oc-server
Group=oc-server
ExecStart=/usr/local/bin/oc-server --state /var/lib/oc-server serve --bind 127.0.0.1:8444 --proxy-mode
Restart=on-failure
RestartSec=3

# Strict filesystem & privilege sandboxing
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=/var/lib/oc-server
UMask=0077

# Resource guardrails
MemoryMax=128M
TasksMax=64
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
```

### Option 2 — Direct TLS 1.3 mTLS (`:8443`, pinned cert)

Replace only `ExecStart=` above (and open `8443/tcp` in UFW/nftables):

```ini
ExecStart=/usr/local/bin/oc-server --state /var/lib/oc-server serve --bind 0.0.0.0:8443 --dns-name chat.example.com
```

Enable and verify:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now oc-server.service
sudo systemctl status oc-server.service
```

---

## 3. Hardened `nginx` Reverse Proxy (Option 1 Only)

Create `/etc/nginx/sites-available/oc-chat.conf` (replace `chat.example.com` with your domain, then issue TLS certs via `sudo certbot --nginx -d chat.example.com`):

```nginx
# Edge rate-limiting zones (placed in http {} context or top of site file)
limit_req_zone $binary_remote_addr zone=oc_enroll:10m rate=5r/m;
limit_req_zone $binary_remote_addr zone=oc_api:10m rate=30r/s;
limit_conn_zone $binary_remote_addr zone=oc_conn:10m;

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name chat.example.com;

    # TLS 1.3 only (matches ocd's strict TLS 1.3 client policy)
    ssl_protocols TLSv1.3;
    ssl_certificate /etc/letsencrypt/live/chat.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/chat.example.com/privkey.pem;

    # Allow original-quality encrypted media blobs (up to 25 MiB + framing)
    client_max_body_size 30m;
    limit_conn oc_conn 20;

    # Tight per-IP rate limit on unauthenticated enrollment claim
    location = /v1/enroll/claim {
        limit_req zone=oc_enroll burst=8 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:8444;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    # Authenticated WebSocket stream (long-lived connection)
    location = /v1/stream {
        limit_req zone=oc_api burst=20 nodelay;
        proxy_pass http://127.0.0.1:8444;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }

    # Authenticated HTTP API routes
    location /v1/ {
        limit_req zone=oc_api burst=60 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:8444;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Test and reload `nginx`:

```bash
sudo ln -s /etc/nginx/sites-available/oc-chat.conf /etc/nginx/sites-enabled/oc-chat.conf
sudo nginx -t && sudo systemctl reload nginx
```

---

## 4. Enrolling Users & Connecting Without SMTP or Overlook

### Enroll a user's device (on the VPS)

- **Option 1 (behind `nginx` + Let's Encrypt — `pin=webpki`):**
  ```bash
  sudo -u oc-server oc-server --state /var/lib/oc-server invite-device alice \
    --url https://chat.example.com --webpki
  ```
- **Option 2 (direct TLS 1.3 `:8443` — pinned cert):**
  ```bash
  sudo -u oc-server oc-server --state /var/lib/oc-server invite-device alice \
    --url https://chat.example.com:8443
  ```

Share the printed `oc-enroll://v1?...` URI (15-minute single-use) with Alice. On her machine:

```bash
ochat pair alice 'oc-enroll://v1?...'
```

### Connect two users with zero SMTP (copy-paste invite code)

Once enrolled, Alice does **not** need Overlook or server SMTP to invite Bob:

```bash
# Prints a ready-to-copy invite message containing `/accept <token>` (24h single-use)
ochat invite-code

# Or inside the `oc` TUI:
/invite-code

# Optional: prefill a draft in Overlook or your default mail app
ochat invite-code --email bob@example.com
```

Bob copies the `/accept <token>` line into `oc` (or runs `ochat accept <token>`), and their mutual encrypted conversation activates immediately.
