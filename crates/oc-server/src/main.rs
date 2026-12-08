use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use oc_proto::{
    CERT_EXPIRY_WARN_DAYS, DeviceId, EmailAddress, EnrollUri, PrekeyBundle, ProfileName,
};
use oc_server::{
    AppState, MailTransport, MailboxStore, RateLimitConfig, RateLimiter, StreamHub,
    bind_tcp_listener, build_router, build_server_tls_config, load_or_create_server_cert, now_unix,
    serve_proxy_http, serve_tls, spawn_expiry_worker, spawn_mail_worker,
};
use serde_json::json;
use tokio::sync::{Notify, oneshot};
use url::Url;

#[derive(Debug, Parser)]
#[command(name = "oc-server", about = "OC store-and-forward encrypted mailbox server")]
struct Cli {
    /// Host state directory containing mailbox.db, TLS certs, and outgoing pickup maildir.
    #[arg(long, env = "OC_SERVER_STATE")]
    state: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the TLS 1.3 HTTPS + WebSocket mailbox listener.
    Serve {
        /// Address and port to bind (e.g. 100.x.y.z:8443 or 127.0.0.1:8443).
        #[arg(long, default_value = "127.0.0.1:8443")]
        bind: SocketAddr,
        /// Optional network interface restriction (NOTE: avoid with local host ocd on Linux).
        #[arg(long)]
        interface: Option<String>,
        /// Optional DNS name to include in the auto-generated server certificate SANs.
        #[arg(long)]
        dns_name: Option<String>,
        /// Run loopback-only HTTP/1.1 + WS behind a TLS 1.3 reverse proxy (nginx + Let's Encrypt on :443).
        /// Refuses non-loopback --bind addresses and authenticates via Bearer + Ed25519 request signatures.
        #[arg(long)]
        proxy_mode: bool,
        /// Sender From address for outgoing invitation emails.
        #[arg(long, env = "OC_MAIL_FROM", default_value = "oc-mailbox@localhost.localdomain")]
        mail_from: String,
        /// Use /usr/sbin/sendmail instead of the default private outgoing/ pickup maildir.
        #[arg(long)]
        sendmail: bool,
        /// Maximum pending storage quota per profile in MiB (messages + encrypted media blobs).
        #[arg(long, env = "OC_PROFILE_QUOTA_MB", default_value_t = 50)]
        profile_quota_mb: u64,
        /// Per-device authenticated request burst limit.
        #[arg(long, env = "OC_RATE_DEVICE_BURST", default_value_t = 240)]
        rate_limit_device_burst: u32,
        /// Per-device sustained authenticated requests per second.
        #[arg(long, env = "OC_RATE_DEVICE_RPS", default_value_t = 15)]
        rate_limit_device_rps: u32,
        /// Per-IP unauthenticated `/v1/enroll/claim` burst limit.
        #[arg(long, env = "OC_RATE_ENROLL_BURST", default_value_t = 8)]
        rate_limit_enroll_burst: u32,
    },
    /// Inspect server-cert.pem SHA-256 fingerprint and remaining days (exits non-zero if <= 30 days).
    CertStatus,
    /// Generate a 15-minute single-use oc-enroll:// URI for a profile's new device.
    InviteDevice {
        profile: String,
        /// Public or Tailscale HTTPS origin clients will connect to (e.g. https://oc.example.com).
        #[arg(long)]
        url: String,
        /// Emit `pin=webpki` (for public HTTPS domains behind nginx / Let's Encrypt instead of a pinned self-signed cert).
        #[arg(long)]
        webpki: bool,
    },
    /// Explicitly enroll a device from a prekey bundle file and write its private ticket JSON.
    Enroll {
        bundle: PathBuf,
        ticket_out: PathBuf,
    },
    /// Revoke an enrolled device UUID.
    Revoke { device_id: String },
    /// Bind an email address to an enrolled profile for contact invitations.
    SetInviteEmail { profile: String, email: String },
}

fn default_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(dir).join("oc-server");
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".local/state/oc-server")
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let state_dir = cli.state.unwrap_or_else(default_state_dir);
    std::fs::create_dir_all(&state_dir)?;
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
    let db_path = state_dir.join("mailbox.db");

    match cli.command {
        Command::Serve {
            bind,
            interface,
            dns_name,
            proxy_mode,
            mail_from,
            sendmail,
            profile_quota_mb,
            rate_limit_device_burst,
            rate_limit_device_rps,
            rate_limit_enroll_burst,
        } => {
            let quota_bytes = (profile_quota_mb.max(1) as i64) * 1024 * 1024;
            let store = Arc::new(MailboxStore::open(&db_path)?.with_quota_bytes(quota_bytes));
            let rate_limiter = Arc::new(RateLimiter::new(RateLimitConfig {
                enroll_burst: f64::from(rate_limit_enroll_burst.max(1)),
                enroll_refill_per_sec: 0.25,
                device_burst: f64::from(rate_limit_device_burst.max(1)),
                device_refill_per_sec: f64::from(rate_limit_device_rps.max(1)),
            }));
            if proxy_mode && !bind.ip().is_loopback() {
                anyhow::bail!(
                    "--proxy-mode may ONLY bind loopback (127.0.0.1 or ::1) behind nginx; refusing {bind}"
                );
            }

            let listener = bind_tcp_listener(bind, interface.as_deref())?;
            let from_addr = EmailAddress::parse(&mail_from)?;
            let transport = if sendmail {
                MailTransport::Sendmail { from: from_addr }
            } else {
                MailTransport::PickupDir {
                    from: from_addr,
                    dir: state_dir.join("outgoing"),
                }
            };

            let mail_wake = Arc::new(Notify::new());
            let _mail_handle =
                spawn_mail_worker(Arc::clone(&store), transport, Arc::clone(&mail_wake));
            let _expiry_handle = spawn_expiry_worker(Arc::clone(&store));

            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            tokio::spawn(async move {
                wait_for_shutdown_signal().await;
                let _ = shutdown_tx.send(());
            });

            if proxy_mode {
                let app_state = AppState {
                    store,
                    hub: Arc::new(StreamHub::new()),
                    mail_wake,
                    server_cert_pem: String::new(),
                    proxy_mode: true,
                    rate_limiter,
                };
                let router = build_router(app_state);
                tracing::info!(
                    %bind,
                    profile_quota_mb,
                    "oc-server listening in loopback --proxy-mode (Bearer + Ed25519 request-proof auth)"
                );
                serve_proxy_http(listener, router, shutdown_rx).await?;
            } else {
                let mut dns_names = Vec::new();
                let cn = if let Some(dns) = dns_name {
                    dns_names.push(dns.clone());
                    dns
                } else if !bind.ip().is_unspecified() {
                    bind.ip().to_string()
                } else {
                    "localhost".to_owned()
                };

                let mut ips: Vec<IpAddr> = Vec::new();
                if bind.ip().is_unspecified() {
                    if bind.is_ipv4() {
                        ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
                    } else {
                        ips.push(IpAddr::V6(Ipv6Addr::LOCALHOST));
                    }
                } else {
                    ips.push(bind.ip());
                }

                let cert = load_or_create_server_cert(&state_dir, &cn, &dns_names, &ips)?;
                if let Some(days) = oc_crypto::cert_days_remaining(&cert.cert_pem, now_unix())
                    && days <= CERT_EXPIRY_WARN_DAYS
                {
                    tracing::warn!(
                        days_remaining = days,
                        "server-cert.pem expires in {days} days — plan certificate renewal soon (see docs/OPERATIONS.md)"
                    );
                }
                let tls_cfg = build_server_tls_config(&cert.cert_pem, &cert.key_pem)?;

                let app_state = AppState {
                    store,
                    hub: Arc::new(StreamHub::new()),
                    mail_wake,
                    server_cert_pem: cert.cert_pem,
                    proxy_mode: false,
                    rate_limiter,
                };
                let router = build_router(app_state);

                tracing::info!(
                    %bind,
                    cert_pin = %cert.fingerprint,
                    profile_quota_mb,
                    "oc-server TLS 1.3 mailbox listening"
                );
                serve_tls(listener, tls_cfg, router, shutdown_rx).await?;
            }
        }
        Command::CertStatus => {
            let cert_path = state_dir.join("server-cert.pem");
            let cert_pem = std::fs::read_to_string(&cert_path).map_err(|_| {
                anyhow::anyhow!(
                    "server-cert.pem not found in {} (not used in --proxy-mode behind certbot/nginx)",
                    state_dir.display()
                )
            })?;
            let pin = oc_server::cert_pem_fingerprint(&cert_pem)?;
            let days = oc_crypto::cert_days_remaining(&cert_pem, now_unix())
                .ok_or_else(|| anyhow::anyhow!("failed to parse X.509 validity timestamp"))?;
            println!("Server TLS pin:  sha256:{pin}");
            println!("Days remaining:  {days}");
            if days <= CERT_EXPIRY_WARN_DAYS {
                anyhow::bail!(
                    "WARNING: server-cert.pem has {days} days remaining (<= {CERT_EXPIRY_WARN_DAYS}d threshold)"
                );
            }
        }
        Command::InviteDevice {
            profile,
            url,
            webpki,
        } => {
            let store = MailboxStore::open(&db_path)?;
            let profile = ProfileName::parse(profile)?;
            let parsed_url = Url::parse(&url)?;
            let code = store.create_enroll_code(&profile)?;
            let uri = if webpki {
                EnrollUri::new_webpki(parsed_url, code)?
            } else {
                let cert_path = state_dir.join("server-cert.pem");
                let cert_pem = std::fs::read_to_string(&cert_path).map_err(|_| {
                    anyhow::anyhow!(
                        "server-cert.pem not found in {}; run `oc-server serve` once first (or pass --webpki behind nginx)",
                        state_dir.display()
                    )
                })?;
                let pin = oc_server::cert_pem_fingerprint(&cert_pem)?;
                EnrollUri::new(parsed_url, pin, code)?
            };
            println!("{uri}");
        }
        Command::Enroll { bundle, ticket_out } => {
            let store = MailboxStore::open(&db_path)?;
            let raw = std::fs::read_to_string(&bundle)?;
            let parsed: PrekeyBundle = serde_json::from_str(&raw)?;
            let token = store.enroll_device_direct(&parsed)?;
            let ticket = json!({
                "profile": parsed.profile,
                "device_id": parsed.device_id,
                "token": token,
            });
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&ticket_out)?;
            serde_json::to_writer_pretty(&mut file, &ticket)?;
            file.sync_all()?;
            println!("Enrolled device {} for '{}'", parsed.device_id, parsed.profile);
        }
        Command::Revoke { device_id } => {
            let store = MailboxStore::open(&db_path)?;
            let dev = device_id.parse::<DeviceId>()?;
            store.revoke_device(dev)?;
            println!("Revoked device {dev}");
        }
        Command::SetInviteEmail { profile, email } => {
            let store = MailboxStore::open(&db_path)?;
            let p = ProfileName::parse(profile)?;
            let e = EmailAddress::parse(&email)?;
            store.bind_invite_email(&p, &e)?;
            println!("Bound invite email {e} to '{p}'");
        }
    }

    Ok(())
}
