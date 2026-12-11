use std::io::{self, IsTerminal, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand, ValueEnum};
use oc_cli::backup_cli::{run_backup_export, run_backup_import, run_backup_inspect};
use oc_cli::invite_compose::{ComposeOutcome, handoff_invite, handoff_mailto_draft, parse_invite_eml};
use oc_cli::ipc_client::{IpcClient, LiveIpcSession};
use oc_cli::paths::{default_client_state_dir, default_server_state_dir, default_socket_path};
use oc_cli::systemd::{
    install_and_enable_unit, is_linger_enabled, render_daemon_unit, render_server_unit,
};
use oc_cli::tui::resolve_unique_conversation;
use oc_crypto::{DeviceSecrets, format_safety_blocks, validate_roster_entry_keys};
use oc_proto::{
    DeviceId, EmailAddress, EnrollUri, IpcCommand, IpcResponseData, MailboxId, PrekeyBundle,
    ProfileName, RosterDeviceEntry,
};
use oc_server::{MailboxStore, cert_pem_fingerprint, load_or_create_server_cert};
use ocd::{
    AccountRow, AccountSecretBundle, DaemonConfig, DaemonEngine, KeyStore, KeyStoreMode,
    LocalStore, generate_client_tls_cert,
};
use serde_json::json;
use url::Url;

#[derive(Debug, Parser)]
#[command(
    name = "ochat",
    about = "Guided setup, pairing, contact/invite management, and mailbox host commands for OC"
)]
struct Cli {
    /// Local client state directory.
    #[arg(long, env = "OC_STATE")]
    state: Option<PathBuf>,

    /// Mailbox host state directory (for host setup & `ochat server` commands).
    #[arg(long, env = "OC_SERVER_STATE")]
    server_state: Option<PathBuf>,

    /// Override path to ocd's Unix socket.
    #[arg(long, env = "OC_SOCKET")]
    socket: Option<PathBuf>,

    /// Target mailbox namespace (default: `primary`; use e.g. `--mailbox work` for multi-mailbox).
    #[arg(long, env = "OC_MAILBOX")]
    mailbox: Option<String>,

    /// Use private 0600 file keystore instead of OS Secret Service (oo7).
    #[arg(long)]
    file_keystore: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SetupMode {
    Host,
    Join,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Guided setup wizard ("Host mailbox here" or "Join existing mailbox").
    Setup {
        /// Non-interactive mode: `host` or `join`.
        #[arg(long, value_enum)]
        mode: Option<SetupMode>,
        /// Your OC handle (lowercase [a-z][a-z0-9_-]{0,31}).
        #[arg(long)]
        profile: Option<String>,
        /// Host mode: bind address for oc-server (defaults to Tailscale IP:8443 if interactive, else 127.0.0.1:8443).
        #[arg(long)]
        bind: Option<SocketAddr>,
        /// Host mode: optional network interface restriction (omit on Tailscale hosts so local ocd works over loopback).
        #[arg(long)]
        interface: Option<String>,
        /// Host mode: HTTPS URL clients connect to (e.g. https://mailbox.tail1234.ts.net:8443).
        #[arg(long)]
        url: Option<String>,
        /// Join mode: oc-enroll://v1?... pairing URI from the mailbox owner.
        #[arg(long)]
        enroll_uri: Option<String>,
        /// Resume an interrupted join enrollment whose network connection dropped after redemption.
        #[arg(long)]
        resume: bool,
        /// Overwrite an existing local account in `--state` instead of aborting.
        #[arg(long)]
        force: bool,
        /// Skip writing/enabling systemd --user units.
        #[arg(long)]
        no_systemd: bool,
    },
    /// Pair this device directly using an `oc-enroll://v1?...` URI.
    Pair {
        profile: String,
        enroll_uri: String,
        /// Overwrite an existing local account in `--state` instead of aborting.
        #[arg(long)]
        force: bool,
        #[arg(long)]
        no_systemd: bool,
    },
    /// Show local daemon connection, profile, and unread status.
    Status,
    /// Emit privacy-safe JSON unread/connection snapshots for the Omarchy bar widget (zero plaintext).
    BarStatus {
        /// Stay connected to `ocd` and stream one JSON line on each state change (event-driven).
        #[arg(long)]
        watch: bool,
    },
    /// Wake a sleeping or low-power `ocd` daemon to sync mailboxes immediately (UnifiedPush / resume hook).
    Wakeup,
    /// List all paired mailboxes managed by `ocd` (multi-mailbox view).
    Mailboxes,
    /// Send a single encrypted text message without opening the TUI.
    Send { target: String, message: String },
    /// Send an encrypted original-quality photo or file (requires a directional media permit from recipient).
    SendFile {
        target: String,
        path: PathBuf,
        #[arg(long)]
        caption: Option<String>,
    },
    /// Send an encrypted Opus voice note (requires a directional media permit from recipient).
    SendVoice {
        target: String,
        path: PathBuf,
        #[arg(long)]
        duration_ms: Option<u32>,
        #[arg(long)]
        caption: Option<String>,
    },
    /// Download and decrypt a received media attachment to a non-executable `0600` file (never auto-opens).
    Download {
        message_id: String,
        /// Optional destination directory (defaults to `<state>/downloads/`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Manage directional opt-in media permits (off by default per contact).
    Permit {
        #[command(subcommand)]
        action: PermitAction,
    },
    /// Manage contacts, trust pinning, and contact email metadata.
    Contact {
        #[command(subcommand)]
        action: ContactAction,
    },
    /// Approve a contact (creates mutual epoch once both approve).
    Approve { peer: String },
    /// Remove a contact (cancels undelivered mail and pending invites).
    Remove { peer: String },
    /// Verify or explicitly approve a contact's device fingerprint (accepts full UUID, unique prefix, #index, or `--from-qr`).
    Verify {
        /// Contact profile handle (optional when `--from-qr` is supplied).
        peer: Option<String>,
        device_id: Option<String>,
        /// Optional expected Safety Fingerprint (64-char hex or spaced blocks) to assert before trusting.
        #[arg(long)]
        fingerprint: Option<String>,
        /// Verify directly from a scanned QR payload (`oc-fp:<peer>:<device_id>:<sha256_hex>`).
        #[arg(long)]
        from_qr: Option<String>,
        /// Render a terminal UTF-8 QR code (`oc-fp:...`) for each listed device (requires `qrencode`).
        #[arg(long)]
        qr: bool,
    },
    /// Request an email invitation to an enrolled profile's email address.
    Invite { email: String },
    /// Generate a single-use copy-paste contact invite token (`/accept <token>`) — works without SMTP or Overlook.
    InviteCode {
        /// Optional recipient email address to open a prefilled draft in Overlook or your default mail client.
        #[arg(long)]
        email: Option<String>,
        /// Always print the ready-to-copy invite message without launching a desktop mail client.
        #[arg(long)]
        print: bool,
        /// Also render a scannable UTF-8 QR code for the invite token in the terminal.
        #[arg(long)]
        qr: bool,
    },
    /// Redeem an email invitation token (`/accept`).
    Accept { token: String },
    /// Open a pickup invitation .eml in Overlook (if installed), xdg-open mailto:, or print it.
    ComposeInvite {
        /// Optional path to a `.eml` file (reads stdin when piped, or picks the newest `.eml` in `<server-state>/outgoing/`).
        path: Option<PathBuf>,
        /// Print the ready-to-send email without launching a desktop mail client.
        #[arg(long)]
        print: bool,
    },
    /// Authorize additional devices belonging to your own OC profile.
    Device {
        #[command(subcommand)]
        action: DeviceAction,
    },
    /// Manage small encrypted group conversations (Phase 1G).
    Group {
        #[command(subcommand)]
        action: GroupAction,
    },
    /// Passphrase-encrypted backup & restore of local chat history (same as `ocbackup`).
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Securely erase local chat history (single chat or full device wipe; affects THIS device only).
    Erase {
        /// Erase local history & downloaded files for one specific chat (handle, group name, or UUID).
        #[arg(long)]
        chat: Option<String>,
        /// Erase ALL local chat history & downloaded files on this device (scoped to `--mailbox` if passed).
        #[arg(long)]
        all: bool,
        /// Panic wipe: ALSO delete all device private keys (keyring + files) and shred client.db (requires `--all`).
        #[arg(long)]
        nuke_identity: bool,
        /// Skip the interactive `Type ERASE` confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Mailbox host owner commands (runs on the always-on mailbox machine).
    Server {
        #[command(subcommand)]
        action: ServerAction,
    },
}

#[derive(Debug, Subcommand)]
enum BackupAction {
    /// Export encrypted chat history, contacts, and conversations to a destination file or directory.
    Export {
        destination: PathBuf,
        /// Also bundle saved attachments from `<state>/downloads/` inside the encrypted archive.
        #[arg(long)]
        include_downloads: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Decrypt and merge a `.ocbackup` archive into your local OC database (idempotent).
    Import {
        archive: PathBuf,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Verify and summarize a `.ocbackup` archive without modifying local OC state.
    Inspect {
        archive: PathBuf,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_stdin: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PermitAction {
    /// Grant a contact directional permission to send you photos/files and/or voice notes.
    Grant {
        sender: String,
        /// Allow only voice notes (disable files/photos).
        #[arg(long)]
        voice_only: bool,
        /// Allow only files/photos (disable voice notes).
        #[arg(long)]
        files_only: bool,
        /// Require you to be actively online for transfers (no offline server blob holding).
        #[arg(long)]
        online_only: bool,
        /// Optional maximum encrypted blob size in bytes (omit to allow original quality up to 25 MiB).
        #[arg(long)]
        max_bytes: Option<u64>,
    },
    /// Revoke a contact's media permit (immediately cancels undelivered media & deletes server blobs).
    Revoke { sender: String },
    /// List active media permits granted by you and to you.
    List,
}

#[derive(Debug, Subcommand)]
enum ContactAction {
    /// Print this device's public RosterDeviceEntry JSON + Safety Fingerprint to share out-of-band.
    MyCard,
    /// Pin a peer's verified RosterDeviceEntry JSON file into local trust.
    Pin {
        peer: String,
        card_json: PathBuf,
    },
    /// Save an email address on a local contact record (accessible to user & local agents).
    SetEmail { peer: String, email: String },
    /// List known conversations, verification state, and saved contact email addresses.
    List,
}

#[derive(Debug, Subcommand)]
enum DeviceAction {
    /// Sign and publish a new own device into your signed DeviceRoster from its `my-card` JSON file.
    Authorize { card_json: PathBuf },
    /// Cryptographically revoke another own device (signs roster_seq + 1 and revokes it on the mailbox).
    Revoke { device_id: String },
    /// Zero-downtime rotation of this device's client mTLS certificate and signed prekey (SPK).
    RotateCert,
}

#[derive(Debug, Subcommand)]
enum GroupAction {
    /// Create a new encrypted group (admin-signed GroupRoster).
    Create {
        name: String,
        #[arg(required = true)]
        members: Vec<String>,
    },
    /// Add a mutually approved contact to an active group (signs group_epoch + 1).
    Add {
        /// Group name or UUID.
        group: String,
        member: String,
    },
    /// Remove a member from an active group (rotates group_epoch and EpochId).
    Remove {
        /// Group name or UUID.
        group: String,
        member: String,
    },
    /// List active group conversations and their members.
    List,
}

#[derive(Debug, Subcommand)]
enum ServerAction {
    /// Generate a 15-minute single-use `oc-enroll://v1?...` URI for a profile's new device.
    InviteDevice {
        profile: String,
        #[arg(long)]
        url: String,
        /// Emit a public HTTPS (`pin=webpki`) enrollment URI for servers behind nginx + Let's Encrypt.
        #[arg(long)]
        webpki: bool,
        /// Also render a scannable UTF-8 QR code for phone pairing (requires `qrencode`).
        #[arg(long)]
        qr: bool,
    },
    /// Explicitly enroll a device from a prekey bundle JSON file.
    Enroll {
        bundle: PathBuf,
        ticket_out: PathBuf,
    },
    /// Revoke an enrolled device UUID.
    Revoke { device_id: String },
    /// Bind an email address to an enrolled profile for contact invitations.
    SetInviteEmail { profile: String, email: String },
}

fn prompt_line(prompt: &str) -> anyhow::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_owned())
}

fn sibling_binary(name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

fn detect_tailscale_ipv4() -> Option<IpAddr> {
    let output = std::process::Command::new("tailscale")
        .args(["ip", "-4"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    stdout.lines().next()?.trim().parse::<IpAddr>().ok()
}

fn ensure_not_already_setup(
    client_state: &Path,
    mailbox_id: &MailboxId,
    force: bool,
) -> anyhow::Result<()> {
    if force {
        return Ok(());
    }
    let db_path = client_state.join("client.db");
    if db_path.is_file()
        && let Ok(store) = LocalStore::open(&db_path)
        && let Ok(Some(acct)) = store.get_account(mailbox_id)
    {
        anyhow::bail!(
            "OC mailbox '{}' is already initialized in {} as '{}' (device {}). Pass `--force` to replace it or `--mailbox <new-id>` to add another mailbox.",
            mailbox_id,
            client_state.display(),
            acct.profile,
            acct.device_id
        );
    }
    Ok(())
}

fn newest_outgoing_eml(server_state: &Path) -> anyhow::Result<PathBuf> {
    let dir = server_state.join("outgoing");
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    if dir.is_dir() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("eml")
                && let Ok(meta) = entry.metadata()
                && let Ok(mtime) = meta.modified()
                && best.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true)
            {
                best = Some((mtime, path));
            }
        }
    }
    best.map(|(_, p)| p).ok_or_else(|| {
        anyhow::anyhow!(
            "no .eml files found in {} — pass a `.eml` path or pipe one on stdin",
            dir.display()
        )
    })
}

async fn resolve_active_group_id(
    ipc: &mut IpcClient,
    selector: &str,
    selected_mailbox: Option<&MailboxId>,
) -> anyhow::Result<(MailboxId, oc_proto::ConversationId)> {
    let IpcResponseData::Conversations { conversations } =
        ipc.request(IpcCommand::ListConversations).await?
    else {
        anyhow::bail!("unexpected daemon response");
    };
    if let Ok(cid) = selector.parse::<oc_proto::ConversationId>() {
        let matches: Vec<_> = conversations
            .into_iter()
            .filter(|c| {
                c.conversation_id == cid
                    && selected_mailbox
                        .map(|m| &c.mailbox_id == m)
                        .unwrap_or(true)
            })
            .collect();
        return match matches.len() {
            0 => anyhow::bail!("no group matching UUID {cid}"),
            1 => Ok((matches[0].mailbox_id.clone(), cid)),
            _ => {
                let mbs: Vec<String> = matches.iter().map(|c| c.mailbox_id.to_string()).collect();
                anyhow::bail!(
                    "group UUID {cid} exists in multiple mailboxes ({}) — pass --mailbox <id>",
                    mbs.join(", ")
                )
            }
        };
    }
    let matches: Vec<_> = conversations
        .into_iter()
        .filter(|c| {
            c.kind == oc_proto::ConversationKind::Group
                && c.active
                && c.title.eq_ignore_ascii_case(selector)
                && selected_mailbox
                    .map(|m| &c.mailbox_id == m)
                    .unwrap_or(true)
        })
        .collect();
    match matches.len() {
        0 => anyhow::bail!("no active group matching '{selector}'"),
        1 => Ok((matches[0].mailbox_id.clone(), matches[0].conversation_id)),
        n => {
            let mbs: Vec<String> = matches.iter().map(|c| c.mailbox_id.to_string()).collect();
            anyhow::bail!(
                "multiple ({n}) active groups match '{selector}' (mailboxes: {}) — pass `--mailbox <id>` or the group UUID from `ochat group list`",
                mbs.join(", ")
            )
        }
    }
}

async fn notify_running_daemon_reload(should_notify: bool, socket_path: &Path) -> bool {
    if !should_notify {
        return false;
    }
    let fut = async {
        let mut ipc = IpcClient::connect(socket_path).await.ok()?;
        ipc.request(IpcCommand::ReloadMailboxes).await.ok()?;
        Some(())
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), fut)
        .await
        .ok()
        .flatten()
        .is_some()
}

async fn connect_matching_daemon(
    should_try_socket: bool,
    explicit_socket: bool,
    socket_path: &Path,
    client_state: &Path,
) -> anyhow::Result<Option<IpcClient>> {
    if !should_try_socket {
        return Ok(None);
    }
    let Ok(mut ipc) = IpcClient::connect(socket_path).await else {
        return Ok(None);
    };
    let resp = ipc.request(IpcCommand::Status).await?;
    let IpcResponseData::Status(st) = resp else {
        anyhow::bail!(
            "refusing destructive command: unexpected Status response from daemon at {}",
            socket_path.display()
        );
    };
    let Some(daemon_state_raw) = st.state_dir else {
        anyhow::bail!(
            "refusing destructive command: daemon at {} did not report its state_dir (upgrade/restart ocd first)",
            socket_path.display()
        );
    };
    let target_canon =
        std::fs::canonicalize(client_state).unwrap_or_else(|_| client_state.to_path_buf());
    let daemon_canon = std::fs::canonicalize(&daemon_state_raw)
        .unwrap_or_else(|_| PathBuf::from(&daemon_state_raw));
    if daemon_canon != target_canon {
        if explicit_socket {
            anyhow::bail!(
                "refusing destructive command: daemon at {} manages '{}', not '{}'",
                socket_path.display(),
                daemon_canon.display(),
                target_canon.display()
            );
        }
        anyhow::bail!(
            "refusing destructive command: running daemon at {} manages '{}', not '{}' (pass matching `--socket` or stop the daemon)",
            socket_path.display(),
            daemon_canon.display(),
            target_canon.display()
        );
    }
    Ok(Some(ipc))
}

fn is_ocd_lock_held(state_dir: &Path) -> bool {
    let lock_path = state_dir.join("ocd.lock");
    if !lock_path.is_file() {
        return false;
    }
    let Ok(f) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
    else {
        return false;
    };
    f.try_lock().is_err()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let explicit_socket = cli.socket.is_some();
    let should_notify_daemon = cli.state.is_none() || explicit_socket;
    let client_state = cli.state.unwrap_or_else(default_client_state_dir);
    let server_state = cli.server_state.unwrap_or_else(default_server_state_dir);
    let socket_path = cli.socket.unwrap_or_else(default_socket_path);
    let selected_mailbox: Option<MailboxId> = cli
        .mailbox
        .as_deref()
        .map(MailboxId::parse)
        .transpose()?;
    let active_mailbox = selected_mailbox.clone().unwrap_or_else(MailboxId::primary);
    let keystore_mode = if cli.file_keystore {
        KeyStoreMode::FileOnly
    } else {
        KeyStoreMode::AutoKeyring
    };

    match cli.command {
        Command::Setup {
            mode,
            profile,
            bind,
            interface,
            url,
            enroll_uri,
            resume,
            force,
            no_systemd,
        } => {
            if resume {
                let mut cfg = DaemonConfig::new(&client_state);
                cfg.keystore_mode = keystore_mode;
                cfg.mailbox_id = active_mailbox.clone();
                let engine = DaemonEngine::resume_enrollment(cfg).await?;
                let entry = engine.own_roster_entry().await;
                let status = engine.status_snapshot().await?;
                let fp = oc_crypto::safety_fingerprint(
                    &status.profile,
                    entry.device_id,
                    &entry.ik_sign_pub,
                    &entry.ik_dh_pub,
                );
                println!(
                    "Resumed pairing '{}' (device {}) to {}",
                    status.profile, entry.device_id, status.mailbox_url
                );
                println!("Safety Fingerprint:\n  {}", format_safety_blocks(&fp));
                if !no_systemd {
                    let d_unit = render_daemon_unit(
                        &sibling_binary("ocd"),
                        &client_state,
                        cli.file_keystore,
                    );
                    let (d_path, d_live) =
                        install_and_enable_unit("ocd.service", &d_unit, true)?;
                    println!(
                        "systemd unit written: {} (enabled={})",
                        d_path.display(),
                        d_live
                    );
                }
                return Ok(());
            }

            ensure_not_already_setup(&client_state, &active_mailbox, force)?;

            let interactive = mode.is_none();
            let chosen_mode = match mode {
                Some(m) => m,
                None => {
                    println!("OC Guided Setup");
                    println!("  [1] Host a mailbox on this machine (runs oc-server + ocd)");
                    println!("  [2] Join an existing mailbox (runs ocd only)");
                    let ans = prompt_line("Choose [1/2]: ")?;
                    match ans.as_str() {
                        "1" | "host" => SetupMode::Host,
                        "2" | "join" => SetupMode::Join,
                        _ => anyhow::bail!("expected 1 (host) or 2 (join)"),
                    }
                }
            };

            let profile_str = match profile {
                Some(p) => p,
                None => prompt_line("Choose your OC handle (lowercase, e.g. alice): ")?,
            };
            let profile = ProfileName::parse(profile_str)?;

            match chosen_mode {
                SetupMode::Host => {
                    let bind: SocketAddr = match bind {
                        Some(b) => b,
                        None if interactive => {
                            let default_bind = detect_tailscale_ipv4()
                                .map(|ip| SocketAddr::new(ip, 8443))
                                .unwrap_or_else(|| "127.0.0.1:8443".parse().expect("valid addr"));
                            let ans = prompt_line(&format!(
                                "Mailbox bind address [{}]: ",
                                default_bind
                            ))?;
                            if ans.is_empty() {
                                default_bind
                            } else {
                                ans.parse()?
                            }
                        }
                        None => "127.0.0.1:8443".parse().expect("valid addr"),
                    };
                    let advertise_url = match url {
                        Some(u) => u,
                        None if interactive => {
                            let default_url = format!("https://{bind}");
                            let ans = prompt_line(&format!(
                                "Mailbox HTTPS URL for clients [{}]: ",
                                default_url
                            ))?;
                            if ans.is_empty() { default_url } else { ans }
                        }
                        None => format!("https://{bind}"),
                    };
                    let parsed_url = Url::parse(&advertise_url)?;
                    oc_proto::validate_mailbox_origin(&parsed_url)?;

                    let mut dns_names = Vec::new();
                    let mut ips: Vec<IpAddr> = Vec::new();
                    if !bind.ip().is_unspecified() {
                        ips.push(bind.ip());
                    }
                    if let Some(host_str) = parsed_url.host_str() {
                        if let Ok(ip) = host_str.parse::<IpAddr>() {
                            if !ip.is_unspecified() && !ips.contains(&ip) {
                                ips.push(ip);
                            }
                        } else {
                            dns_names.push(host_str.to_owned());
                        }
                    }

                    std::fs::create_dir_all(&server_state)?;
                    let _ = std::fs::set_permissions(
                        &server_state,
                        std::fs::Permissions::from_mode(0o700),
                    );
                    let cn = dns_names
                        .first()
                        .cloned()
                        .or_else(|| ips.first().map(ToString::to_string))
                        .unwrap_or_else(|| "oc-mailbox".to_owned());
                    let server_cert =
                        load_or_create_server_cert(&server_state, &cn, &dns_names, &ips)?;
                    let srv_store = MailboxStore::open(server_state.join("mailbox.db"))?;

                    // Create and directly enroll this host's own client device onto its mailbox.
                    std::fs::create_dir_all(&client_state)?;
                    let _ = std::fs::set_permissions(
                        &client_state,
                        std::fs::Permissions::from_mode(0o700),
                    );
                    let mut device_secrets = DeviceSecrets::generate(profile.clone(), 16)?;
                    let (client_cert_pem, client_key_pem) =
                        generate_client_tls_cert(device_secrets.device_id)?;
                    let (bundle, uploaded_watermark) =
                        device_secrets.prekey_bundle_new_opks(Some(client_cert_pem.clone()));
                    let bearer_token = srv_store.enroll_device_direct(&bundle)?;
                    device_secrets.uploaded_up_to_opk_id = uploaded_watermark;

                    let mailbox_id = active_mailbox.clone();
                    let secret_bundle = AccountSecretBundle {
                        mailbox_id: mailbox_id.clone(),
                        mailbox_url: advertise_url.trim_end_matches('/').to_owned(),
                        server_cert_pin: Some(server_cert.fingerprint.clone()),
                        server_cert_pem: server_cert.cert_pem,
                        device_secrets: device_secrets.clone(),
                        client_tls_cert_pem: client_cert_pem,
                        client_tls_key_pem: client_key_pem,
                        bearer_token,
                    };
                    KeyStore::new(&client_state, keystore_mode)
                        .save(&secret_bundle)
                        .await?;
                    let local_store = LocalStore::open(client_state.join("client.db"))?;
                    local_store.upsert_account(&AccountRow {
                        mailbox_id: mailbox_id.clone(),
                        profile: profile.clone(),
                        device_id: device_secrets.device_id,
                        mailbox_url: secret_bundle.mailbox_url.clone(),
                        server_cert_pin: secret_bundle.server_cert_pin.clone(),
                        own_email: None,
                    })?;
                    local_store.pin_trusted_device(
                        &mailbox_id,
                        &profile,
                        device_secrets.roster_entry(),
                    )?;
                    let _ = notify_running_daemon_reload(should_notify_daemon, &socket_path).await;

                    println!(
                        "Mailbox host '{}' initialized at {}",
                        mailbox_id,
                        server_state.display()
                    );
                    println!("Server TLS pin: sha256:{}", server_cert.fingerprint);
                    println!(
                        "Your device {} ({}) Safety Fingerprint:\n  {}",
                        device_secrets.device_id,
                        profile,
                        format_safety_blocks(&device_secrets.safety_fingerprint())
                    );

                    if !no_systemd {
                        let srv_unit = render_server_unit(
                            &sibling_binary("oc-server"),
                            &server_state,
                            &bind.to_string(),
                            interface.as_deref(),
                            dns_names.first().map(String::as_str),
                        );
                        let (srv_path, srv_live) =
                            install_and_enable_unit("oc-server.service", &srv_unit, true)?;
                        let d_unit = render_daemon_unit(
                            &sibling_binary("ocd"),
                            &client_state,
                            cli.file_keystore,
                        );
                        let (d_path, d_live) =
                            install_and_enable_unit("ocd.service", &d_unit, true)?;
                        println!(
                            "systemd units written: {} (enabled={}), {} (enabled={})",
                            srv_path.display(),
                            srv_live,
                            d_path.display(),
                            d_live
                        );
                        if is_linger_enabled() == Some(false) {
                            println!(
                                "Hint: run `loginctl enable-linger $USER` so oc-server stays online after logout."
                            );
                        }
                    }
                    println!(
                        "To invite another device or friend: ochat server invite-device <profile> --url {advertise_url}"
                    );
                }
                SetupMode::Join => {
                    let uri_str = match enroll_uri {
                        Some(u) => u,
                        None => prompt_line("Paste the oc-enroll://v1?... pairing URI: ")?,
                    };
                    let uri = EnrollUri::parse(&uri_str)?;
                    let mut cfg = DaemonConfig::new(&client_state);
                    cfg.keystore_mode = keystore_mode;
                    cfg.mailbox_id = active_mailbox.clone();
                    let engine = DaemonEngine::enroll_with_uri(cfg, profile.clone(), &uri).await?;
                    let entry = engine.own_roster_entry().await;
                    let fp = oc_crypto::safety_fingerprint(
                        &profile,
                        entry.device_id,
                        &entry.ik_sign_pub,
                        &entry.ik_dh_pub,
                    );
                    println!(
                        "Paired '{}' (mailbox '{}', device {}) to {}",
                        profile, active_mailbox, entry.device_id, uri.url
                    );
                    println!("Safety Fingerprint:\n  {}", format_safety_blocks(&fp));
                    let _ = notify_running_daemon_reload(should_notify_daemon, &socket_path).await;

                    if !no_systemd {
                        let d_unit = render_daemon_unit(
                            &sibling_binary("ocd"),
                            &client_state,
                            cli.file_keystore,
                        );
                        let (d_path, d_live) =
                            install_and_enable_unit("ocd.service", &d_unit, true)?;
                        println!("systemd unit written: {} (enabled={})", d_path.display(), d_live);
                    }
                }
            }
        }
        Command::Pair {
            profile,
            enroll_uri,
            force,
            no_systemd,
        } => {
            ensure_not_already_setup(&client_state, &active_mailbox, force)?;
            let profile = ProfileName::parse(profile)?;
            let uri = EnrollUri::parse(&enroll_uri)?;
            let mut cfg = DaemonConfig::new(&client_state);
            cfg.keystore_mode = keystore_mode;
            cfg.mailbox_id = active_mailbox.clone();
            let engine = DaemonEngine::enroll_with_uri(cfg, profile.clone(), &uri).await?;
            let entry = engine.own_roster_entry().await;
            println!(
                "Paired '{}' (mailbox '{}', device {}) to {}",
                profile, active_mailbox, entry.device_id, uri.url
            );
            if notify_running_daemon_reload(should_notify_daemon, &socket_path).await {
                println!(
                    "Notified running ocd to start syncing mailbox '{}'.",
                    active_mailbox
                );
            }
            if !no_systemd {
                let d_unit = render_daemon_unit(
                    &sibling_binary("ocd"),
                    &client_state,
                    cli.file_keystore,
                );
                let (d_path, d_live) = install_and_enable_unit("ocd.service", &d_unit, true)?;
                println!("systemd unit written: {} (enabled={})", d_path.display(), d_live);
            }
        }
        Command::Status => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            if let IpcResponseData::Status(st) = ipc
                .request_for_mailbox(selected_mailbox.clone(), IpcCommand::Status)
                .await?
            {
                println!(
                    "Mailbox: [{}] {} ({:?})\nProfile: {}  Device: {}\nUnread:  {}",
                    st.mailbox_id, st.mailbox_url, st.connection, st.profile, st.device_id, st.total_unread
                );
                if let Some(days) = st.cert_days_remaining {
                    println!("Cert:    {days} days remaining");
                }
                if let Some(warn) = st.cert_warning {
                    println!("WARNING: {warn}");
                }
            }
        }
        Command::BarStatus { watch } => {
            run_bar_status(&socket_path, watch).await?;
        }
        Command::Wakeup => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            ipc.request_for_mailbox(selected_mailbox.clone(), IpcCommand::SyncNow)
                .await?;
            println!("Synced.");
        }
        Command::Mailboxes => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            if let IpcResponseData::Mailboxes { mailboxes } =
                ipc.request(IpcCommand::ListMailboxes).await?
            {
                for m in mailboxes {
                    println!(
                        "[{}] {} @ {}  ({:?} | device: {} | unread: {})",
                        m.mailbox_id, m.profile, m.mailbox_url, m.connection, m.device_id, m.total_unread
                    );
                }
            }
        }
        Command::Send { target, message } => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            let IpcResponseData::Conversations { conversations } =
                ipc.request(IpcCommand::ListConversations).await?
            else {
                anyhow::bail!("unexpected daemon response");
            };
            let conv = resolve_unique_conversation(
                &conversations,
                &target,
                selected_mailbox.as_ref(),
                false,
            )
            .map_err(|e| anyhow::anyhow!(e))?;
            if let IpcResponseData::Queued { id } = ipc
                .request_for_mailbox(
                    Some(conv.mailbox_id.clone()),
                    IpcCommand::SendText {
                        conversation_id: conv.conversation_id,
                        text: message,
                        reply_to: None,
                    },
                )
                .await?
            {
                println!("Queued {id} (mailbox '{}')", conv.mailbox_id);
            }
        }
        Command::SendFile {
            target,
            path,
            caption,
        } => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            let IpcResponseData::Conversations { conversations } =
                ipc.request(IpcCommand::ListConversations).await?
            else {
                anyhow::bail!("unexpected daemon response");
            };
            let conv = resolve_unique_conversation(
                &conversations,
                &target,
                selected_mailbox.as_ref(),
                true,
            )
            .map_err(|e| anyhow::anyhow!(e))?;
            let abs = std::fs::canonicalize(&path)?;
            if let IpcResponseData::Queued { id } = ipc
                .request_for_mailbox(
                    Some(conv.mailbox_id.clone()),
                    IpcCommand::SendMedia {
                        conversation_id: conv.conversation_id,
                        kind: oc_proto::MessageKind::File,
                        path: abs.display().to_string(),
                        duration_ms: None,
                        caption,
                        reply_to: None,
                    },
                )
                .await?
            {
                println!("Sent encrypted file (message {id}, mailbox '{}')", conv.mailbox_id);
            }
        }
        Command::SendVoice {
            target,
            path,
            duration_ms,
            caption,
        } => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            let IpcResponseData::Conversations { conversations } =
                ipc.request(IpcCommand::ListConversations).await?
            else {
                anyhow::bail!("unexpected daemon response");
            };
            let conv = resolve_unique_conversation(
                &conversations,
                &target,
                selected_mailbox.as_ref(),
                true,
            )
            .map_err(|e| anyhow::anyhow!(e))?;
            let abs = std::fs::canonicalize(&path)?;
            if let IpcResponseData::Queued { id } = ipc
                .request_for_mailbox(
                    Some(conv.mailbox_id.clone()),
                    IpcCommand::SendMedia {
                        conversation_id: conv.conversation_id,
                        kind: oc_proto::MessageKind::Voice,
                        path: abs.display().to_string(),
                        duration_ms,
                        caption,
                        reply_to: None,
                    },
                )
                .await?
            {
                println!(
                    "Sent encrypted voice note (message {id}, mailbox '{}')",
                    conv.mailbox_id
                );
            }
        }
        Command::Download {
            message_id,
            out_dir,
        } => {
            let mid: oc_proto::MessageId = message_id.parse()?;
            let mut ipc = IpcClient::connect(&socket_path).await?;
            if let IpcResponseData::MediaSaved {
                path,
                filename,
                mime_type,
                size_bytes,
                ..
            } = ipc
                .request_for_mailbox(
                    selected_mailbox.clone(),
                    IpcCommand::DownloadMedia {
                        message_id: mid,
                        output_dir: out_dir.map(|p| p.display().to_string()),
                    },
                )
                .await?
            {
                println!(
                    "Saved '{filename}' ({mime_type}, {size_bytes} bytes, mode 0600 non-executable):\n  {path}\n(Inspect before opening; OC never auto-executes attachments.)"
                );
            }
        }
        Command::Permit { action } => match action {
            PermitAction::Grant {
                sender,
                voice_only,
                files_only,
                online_only,
                max_bytes,
            } => {
                if voice_only && files_only {
                    anyhow::bail!("cannot pass both --voice-only and --files-only");
                }
                let allow_file = !voice_only;
                let allow_voice = !files_only;
                let mut ipc = IpcClient::connect(&socket_path).await?;
                if let IpcResponseData::Permit(p) = ipc
                    .request_for_mailbox(
                        selected_mailbox.clone(),
                        IpcCommand::GrantMediaPermit {
                            sender: ProfileName::parse(sender)?,
                            allow_file,
                            allow_voice,
                            online_only,
                            max_bytes,
                        },
                    )
                    .await?
                {
                    println!(
                        "Granted media permit {} to '{}' (file={} voice={} online_only={} max_bytes={:?})",
                        p.permit_id, p.sender, p.allow_file, p.allow_voice, p.online_only, p.max_bytes
                    );
                }
            }
            PermitAction::Revoke { sender } => {
                let mut ipc = IpcClient::connect(&socket_path).await?;
                ipc.request_for_mailbox(
                    selected_mailbox.clone(),
                    IpcCommand::RevokeMediaPermit {
                        sender: ProfileName::parse(sender)?,
                    },
                )
                .await?;
                println!("Revoked media permit (undelivered media cancelled and blobs purged).");
            }
            PermitAction::List => {
                let mut ipc = IpcClient::connect(&socket_path).await?;
                if let IpcResponseData::Permits(p) = ipc
                    .request_for_mailbox(selected_mailbox.clone(), IpcCommand::ListMediaPermits)
                    .await?
                {
                    println!("Permits granted BY you ({}):", p.granted_by_me.len());
                    for item in &p.granted_by_me {
                        println!(
                            "  <- {}  [file={} voice={} online_only={} max={:?}] ({})",
                            item.sender, item.allow_file, item.allow_voice, item.online_only, item.max_bytes, item.permit_id
                        );
                    }
                    println!("Permits granted TO you ({}):", p.granted_to_me.len());
                    for item in &p.granted_to_me {
                        println!(
                            "  -> {}  [file={} voice={} online_only={} max={:?}] ({})",
                            item.grantor, item.allow_file, item.allow_voice, item.online_only, item.max_bytes, item.permit_id
                        );
                    }
                }
            }
        },
        Command::Contact { action } => match action {
            ContactAction::MyCard => {
                let bundle = KeyStore::new(&client_state, keystore_mode)
                    .load(&active_mailbox)
                    .await?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "mailbox '{}' is not set up yet — run `ochat setup` or `ochat pair` first",
                            active_mailbox
                        )
                    })?;
                let entry = bundle.device_secrets.roster_entry();
                println!("{}", serde_json::to_string_pretty(&entry)?);
                eprintln!(
                    "Safety Fingerprint: {}",
                    format_safety_blocks(&bundle.device_secrets.safety_fingerprint())
                );
            }
            ContactAction::Pin { peer, card_json } => {
                let peer = ProfileName::parse(peer)?;
                let raw = std::fs::read_to_string(&card_json)?;
                let entry: RosterDeviceEntry = serde_json::from_str(&raw)?;
                validate_roster_entry_keys(&entry)?;
                if let Ok(mut ipc) = IpcClient::connect(&socket_path).await {
                    if let IpcResponseData::DeviceFingerprint {
                        device_id,
                        fingerprint,
                        ..
                    } = ipc
                        .request_for_mailbox(
                            selected_mailbox.clone(),
                            IpcCommand::PinDevice {
                                peer: peer.clone(),
                                entry,
                            },
                        )
                        .await?
                    {
                        println!(
                            "Pinned trusted device {device_id} for '{peer}' (via ocd)\nFingerprint: {}",
                            format_safety_blocks(&fingerprint)
                        );
                    }
                } else {
                    let local_store = LocalStore::open(client_state.join("client.db"))?;
                    let fp = oc_crypto::safety_fingerprint(
                        &peer,
                        entry.device_id,
                        &entry.ik_sign_pub,
                        &entry.ik_dh_pub,
                    );
                    local_store.pin_trusted_device(&active_mailbox, &peer, entry)?;
                    println!(
                        "Pinned trusted device for '{peer}' (offline store; start ocd to sync)\nFingerprint: {}",
                        format_safety_blocks(&fp)
                    );
                }
            }
            ContactAction::SetEmail { peer, email } => {
                let mut ipc = IpcClient::connect(&socket_path).await?;
                ipc.request_for_mailbox(
                    selected_mailbox.clone(),
                    IpcCommand::SetContactEmail {
                        peer: ProfileName::parse(peer)?,
                        email: EmailAddress::parse(&email)?,
                    },
                )
                .await?;
                println!("Saved contact email.");
            }
            ContactAction::List => {
                let mut ipc = IpcClient::connect(&socket_path).await?;
                if let IpcResponseData::Conversations { conversations } =
                    ipc.request(IpcCommand::ListConversations).await?
                {
                    for c in conversations {
                        let email = c
                            .email
                            .as_ref()
                            .map(|e| format!(" <{e}>"))
                            .unwrap_or_default();
                        let state = if c.active { "active" } else { "inactive" };
                        println!(
                            "[{}] {}{}  [{state} | unread: {} | verified: {}]",
                            c.mailbox_id, c.title, email, c.unread_count, c.verified
                        );
                    }
                }
            }
        },
        Command::Approve { peer } => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            ipc.request_for_mailbox(
                selected_mailbox.clone(),
                IpcCommand::ApproveContact {
                    peer: ProfileName::parse(peer)?,
                },
            )
            .await?;
            println!("Approved.");
        }
        Command::Remove { peer } => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            ipc.request_for_mailbox(
                selected_mailbox.clone(),
                IpcCommand::RemoveContact {
                    peer: ProfileName::parse(peer)?,
                },
            )
            .await?;
            println!("Removed.");
        }
        Command::Verify {
            peer,
            device_id,
            fingerprint,
            from_qr,
            qr,
        } => {
            if let Some(qr_raw) = from_qr {
                let (qr_peer, qr_dev, qr_fp) = parse_safety_qr(&qr_raw)?;
                if let Some(explicit_peer) = peer {
                    let parsed = ProfileName::parse(explicit_peer)?;
                    if parsed != qr_peer {
                        anyhow::bail!(
                            "QR payload is for '{qr_peer}', not '{parsed}'"
                        );
                    }
                }
                let mut ipc = IpcClient::connect(&socket_path).await?;
                if let IpcResponseData::DeviceFingerprint {
                    device_id,
                    fingerprint,
                    trusted,
                    ..
                } = ipc
                    .request_for_mailbox(
                        selected_mailbox.clone(),
                        IpcCommand::VerifyDevice {
                            peer: qr_peer.clone(),
                            device_id: qr_dev,
                            expected_fingerprint: Some(qr_fp),
                        },
                    )
                    .await?
                {
                    println!(
                        "Verified via QR: {device_id} ({qr_peer}) trusted={trusted}\n  {}",
                        format_safety_blocks(&fingerprint)
                    );
                }
                return Ok(());
            }

            let peer = ProfileName::parse(
                peer.ok_or_else(|| anyhow::anyhow!("specify <peer> or pass --from-qr <oc-fp:...>"))?,
            )?;
            let expected_fp = fingerprint
                .map(|raw| {
                    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
                    oc_proto::Sha256Hex::parse(&compact)
                })
                .transpose()?;

            if let Some(selector) = device_id {
                let mut ipc = IpcClient::connect(&socket_path).await?;
                let (resolved_id, resolved_expected) = if let Ok(full_id) = selector.parse::<DeviceId>() {
                    (full_id, expected_fp)
                } else {
                    let IpcResponseData::PeerDevices { devices, .. } = ipc
                        .request_for_mailbox(
                            selected_mailbox.clone(),
                            IpcCommand::ListPeerDevices { peer: peer.clone() },
                        )
                        .await?
                    else {
                        anyhow::bail!("unexpected daemon response");
                    };
                    let matched = oc_cli::tui::TuiState::resolve_verify_selector(&devices, &selector)
                        .map_err(|e| anyhow::anyhow!(e))?;
                    (
                        matched.device_id,
                        expected_fp.or_else(|| Some(matched.fingerprint.clone())),
                    )
                };

                if let IpcResponseData::DeviceFingerprint {
                    device_id,
                    fingerprint,
                    trusted,
                    ..
                } = ipc
                    .request_for_mailbox(
                        selected_mailbox.clone(),
                        IpcCommand::VerifyDevice {
                            peer: peer.clone(),
                            device_id: resolved_id,
                            expected_fingerprint: resolved_expected,
                        },
                    )
                    .await?
                {
                    println!(
                        "Device {device_id} ({peer}) trusted={trusted}\n  {}",
                        format_safety_blocks(&fingerprint)
                    );
                    if qr {
                        print_terminal_qr(&format!("oc-fp:{peer}:{device_id}:{fingerprint}"));
                    }
                }
            } else if let Ok(mut ipc) = IpcClient::connect(&socket_path).await {
                if let IpcResponseData::PeerDevices {
                    roster_seq,
                    devices,
                    ..
                } = ipc
                    .request_for_mailbox(
                        selected_mailbox.clone(),
                        IpcCommand::ListPeerDevices { peer: peer.clone() },
                    )
                    .await?
                {
                    println!("Devices for '{peer}' (roster_seq={roster_seq}):");
                    for (idx, d) in devices.iter().enumerate() {
                        let tag = if d.trusted {
                            "TRUSTED".to_owned()
                        } else {
                            format!(
                                "UNVERIFIED: {}",
                                d.alert_reason.as_deref().unwrap_or("unverified")
                            )
                        };
                        println!(
                            "  #{} [{tag}] {}  {}",
                            idx + 1,
                            d.device_id,
                            format_safety_blocks(&d.fingerprint)
                        );
                        if qr {
                            print_terminal_qr(&format!(
                                "oc-fp:{peer}:{}:{}",
                                d.device_id, d.fingerprint
                            ));
                        }
                    }
                }
            } else {
                let local_store = LocalStore::open(client_state.join("client.db"))?;
                let rec = local_store.get_trusted_roster(&active_mailbox, &peer)?;
                println!("Trusted devices for '{peer}' (roster_seq={}):", rec.roster_seq);
                for entry in rec.active_devices.values() {
                    let fp = oc_crypto::safety_fingerprint(
                        &peer,
                        entry.device_id,
                        &entry.ik_sign_pub,
                        &entry.ik_dh_pub,
                    );
                    println!("  {}  {}", entry.device_id, format_safety_blocks(&fp));
                    if qr {
                        print_terminal_qr(&format!("oc-fp:{peer}:{}:{fp}", entry.device_id));
                    }
                }
                let alerts = local_store.list_device_alerts(&active_mailbox)?;
                for alert in alerts.into_iter().filter(|a| a.profile == peer) {
                    println!(
                        "  [UNVERIFIED: {}] {}  {}",
                        alert.reason,
                        alert.device_id,
                        format_safety_blocks(&alert.fingerprint)
                    );
                }
            }
        }
        Command::Invite { email } => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            ipc.request_for_mailbox(
                selected_mailbox.clone(),
                IpcCommand::InviteEmail {
                    email: EmailAddress::parse(&email)?,
                },
            )
            .await?;
            println!("Invitation requested.");
        }
        Command::InviteCode { email, print, qr } => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            let own_profile = match ipc
                .request_for_mailbox(selected_mailbox.clone(), IpcCommand::Status)
                .await?
            {
                IpcResponseData::Status(st) => st.profile.to_string(),
                _ => "your contact".to_owned(),
            };
            let IpcResponseData::InviteCode { token, .. } = ipc
                .request_for_mailbox(selected_mailbox.clone(), IpcCommand::IssueInviteCode)
                .await?
            else {
                anyhow::bail!("unexpected daemon response");
            };
            let body = format!(
                "{own_profile} invited you to chat on OC.\n\nOpen `oc` and run:\n  /accept {token}\n\n(Single-use code; expires in 24 hours.)"
            );
            if let Some(addr_str) = email {
                let to = EmailAddress::parse(&addr_str)?;
                let subject = format!("OC chat invite from {own_profile}");
                match handoff_mailto_draft(&to, &subject, &body, print) {
                    ComposeOutcome::OpenedOverlook => {
                        println!(
                            "Opened invite draft in Overlook (To: {to}). Review before sending."
                        );
                    }
                    ComposeOutcome::OpenedXdgMailto => {
                        println!(
                            "Opened invite draft in your default mail app (To: {to}). Review before sending."
                        );
                    }
                    ComposeOutcome::PrintedOnly => {
                        println!("To:      {to}\nSubject: {subject}\n\n{body}");
                    }
                }
            } else {
                println!("Copy and send this invite via email or any private channel:\n\n{body}");
            }
            if qr {
                print_terminal_qr(&token);
            }
        }
        Command::Accept { token } => {
            let mut ipc = IpcClient::connect(&socket_path).await?;
            ipc.request_for_mailbox(selected_mailbox.clone(), IpcCommand::AcceptInvite { token })
                .await?;
            println!("Invitation accepted.");
        }
        Command::ComposeInvite { path, print } => {
            let raw = match path {
                Some(p) => std::fs::read_to_string(&p)?,
                None if !io::stdin().is_terminal() => {
                    let mut buf = String::new();
                    io::stdin().read_to_string(&mut buf)?;
                    if buf.trim().is_empty() {
                        let latest = newest_outgoing_eml(&server_state)?;
                        eprintln!("Using newest outgoing invite: {}", latest.display());
                        std::fs::read_to_string(&latest)?
                    } else {
                        buf
                    }
                }
                None => {
                    let latest = newest_outgoing_eml(&server_state)?;
                    eprintln!("Using newest outgoing invite: {}", latest.display());
                    std::fs::read_to_string(&latest)?
                }
            };
            let parsed = parse_invite_eml(&raw)?;
            match handoff_invite(&parsed, print) {
                ComposeOutcome::OpenedOverlook => {
                    println!(
                        "Opened invitation in Overlook (From: {} -> To: {}). Review before sending.",
                        parsed.from, parsed.to
                    );
                }
                ComposeOutcome::OpenedXdgMailto => {
                    println!(
                        "Opened invitation in default mail app (To: {}). Review before sending.",
                        parsed.to
                    );
                }
                ComposeOutcome::PrintedOnly => {
                    println!("From:    {}\nTo:      {}\nSubject: {}\n\n{}", parsed.from, parsed.to, parsed.subject, parsed.body);
                }
            }
        }
        Command::Device { action } => match action {
            DeviceAction::Authorize { card_json } => {
                let raw = std::fs::read_to_string(&card_json)?;
                let entry: RosterDeviceEntry = serde_json::from_str(&raw)?;
                validate_roster_entry_keys(&entry)?;
                let mut ipc = IpcClient::connect(&socket_path).await?;
                ipc.request_for_mailbox(
                    selected_mailbox.clone(),
                    IpcCommand::AuthorizeOwnDevice {
                        entry: entry.clone(),
                    },
                )
                .await?;
                println!(
                    "Authorized own device {} and published updated signed DeviceRoster.",
                    entry.device_id
                );
            }
            DeviceAction::Revoke { device_id } => {
                let dev: DeviceId = device_id.parse()?;
                let mut ipc = IpcClient::connect(&socket_path).await?;
                ipc.request_for_mailbox(
                    selected_mailbox.clone(),
                    IpcCommand::RevokeOwnDevice { device_id: dev },
                )
                .await?;
                println!(
                    "Revoked own device {dev} (signed DeviceRoster published and server credentials disabled)."
                );
            }
            DeviceAction::RotateCert => {
                let mut ipc = IpcClient::connect(&socket_path).await?;
                if let IpcResponseData::CertRotated {
                    device_id,
                    new_tls_cert_fp,
                    spk_id,
                    cert_days_remaining,
                } = ipc
                    .request_for_mailbox(selected_mailbox.clone(), IpcCommand::RotateCert)
                    .await?
                {
                    println!(
                        "Rotated device {device_id} cleanly (zero downtime):\n  New client TLS fp: sha256:{new_tls_cert_fp}\n  New signed prekey: spk_id={spk_id}\n  Cert validity:     {} days remaining",
                        cert_days_remaining.unwrap_or(365)
                    );
                }
            }
        },
        Command::Group { action } => match action {
            GroupAction::Create { name, members } => {
                let mut ipc = IpcClient::connect(&socket_path).await?;
                let parsed_members = members
                    .into_iter()
                    .map(ProfileName::parse)
                    .collect::<Result<Vec<_>, _>>()?;
                ipc.request_for_mailbox(
                    selected_mailbox.clone(),
                    IpcCommand::CreateGroup {
                        name,
                        members: parsed_members,
                    },
                )
                .await?;
                println!("Group created.");
            }
            GroupAction::Add { group, member } => {
                let mut ipc = IpcClient::connect(&socket_path).await?;
                let (mb, group_id) =
                    resolve_active_group_id(&mut ipc, &group, selected_mailbox.as_ref()).await?;
                let member = ProfileName::parse(member)?;
                ipc.request_for_mailbox(
                    Some(mb),
                    IpcCommand::AddGroupMember {
                        group_id,
                        member: member.clone(),
                    },
                )
                .await?;
                println!("Added '{member}' to group {group_id} (new signed group_epoch published).");
            }
            GroupAction::Remove { group, member } => {
                let mut ipc = IpcClient::connect(&socket_path).await?;
                let (mb, group_id) =
                    resolve_active_group_id(&mut ipc, &group, selected_mailbox.as_ref()).await?;
                let member = ProfileName::parse(member)?;
                ipc.request_for_mailbox(
                    Some(mb),
                    IpcCommand::RemoveGroupMember {
                        group_id,
                        member: member.clone(),
                    },
                )
                .await?;
                println!(
                    "Removed '{member}' from group {group_id} (group_epoch and EpochId rotated)."
                );
            }
            GroupAction::List => {
                let mut ipc = IpcClient::connect(&socket_path).await?;
                if let IpcResponseData::Conversations { conversations } =
                    ipc.request(IpcCommand::ListConversations).await?
                {
                    let groups: Vec<_> = conversations
                        .into_iter()
                        .filter(|c| c.kind == oc_proto::ConversationKind::Group)
                        .collect();
                    if groups.is_empty() {
                        println!("No groups yet.");
                    } else {
                        for g in groups {
                            let state = if g.active { "active" } else { "inactive" };
                            let members: Vec<String> =
                                g.members.iter().map(ToString::to_string).collect();
                            println!(
                                "# {} ({})  [{state} | unread: {} | members: {}]",
                                g.title,
                                g.conversation_id,
                                g.unread_count,
                                members.join(", ")
                            );
                        }
                    }
                }
            }
        },
        Command::Backup { action } => match action {
            BackupAction::Export {
                destination,
                include_downloads,
                passphrase_env,
                passphrase_stdin,
            } => run_backup_export(
                &client_state,
                &destination,
                include_downloads,
                passphrase_env.as_deref(),
                passphrase_stdin,
            )?,
            BackupAction::Import {
                archive,
                passphrase_env,
                passphrase_stdin,
            } => run_backup_import(
                &client_state,
                &archive,
                passphrase_env.as_deref(),
                passphrase_stdin,
            )?,
            BackupAction::Inspect {
                archive,
                passphrase_env,
                passphrase_stdin,
            } => run_backup_inspect(&archive, passphrase_env.as_deref(), passphrase_stdin)?,
        },
        Command::Erase {
            chat,
            all,
            nuke_identity,
            yes,
        } => {
            if chat.is_none() && !all {
                anyhow::bail!("specify `--chat <target>` or `--all` (optionally with `--nuke-identity`)");
            }
            if chat.is_some() && (all || nuke_identity) {
                anyhow::bail!("cannot combine `--chat` with `--all` or `--nuke-identity`");
            }
            if nuke_identity && !all {
                anyhow::bail!("`--nuke-identity` requires `--all`");
            }
            if !yes {
                let desc = if nuke_identity {
                    "PERMANENTLY WIPE ALL local OC chats, downloads, database, AND device keys on THIS machine"
                } else if all {
                    "PERMANENTLY ERASE ALL local OC chat history & downloads on THIS machine"
                } else {
                    "PERMANENTLY ERASE local messages & downloads for this chat on THIS machine"
                };
                println!("WARNING: This will {desc}.");
                println!("(Other participants' devices are unaffected; deleted local data cannot be recovered without an `ocbackup` archive.)");
                let confirm = prompt_line("Type ERASE to confirm: ")?;
                if confirm != "ERASE" {
                    anyhow::bail!("erase cancelled");
                }
            }

            let matching_ipc = connect_matching_daemon(
                should_notify_daemon,
                explicit_socket,
                &socket_path,
                &client_state,
            )
            .await?;

            if let Some(target) = chat {
                if let Some(mut ipc) = matching_ipc {
                    let IpcResponseData::Conversations { conversations } =
                        ipc.request(IpcCommand::ListConversations).await?
                    else {
                        anyhow::bail!("unexpected daemon response");
                    };
                    let conv = resolve_unique_conversation(
                        &conversations,
                        &target,
                        selected_mailbox.as_ref(),
                        false,
                    )
                    .map_err(anyhow::Error::msg)?;
                    let mb = conv.mailbox_id.clone();
                    let cid = conv.conversation_id;
                    let title = conv.title.clone();
                    let resp = ipc
                        .request_for_mailbox(
                            Some(mb.clone()),
                            IpcCommand::EraseConversation {
                                conversation_id: cid,
                            },
                        )
                        .await?;
                    if let IpcResponseData::Erased {
                        messages_deleted,
                        files_shredded,
                    } = resp
                    {
                        println!(
                            "Erased local chat '{title}' (mailbox '{mb}'): {messages_deleted} message(s) wiped, {files_shredded} file(s) shredded."
                        );
                    }
                } else {
                    let store = LocalStore::open(client_state.join("client.db"))?;
                    let conversations = store.list_conversation_views()?;
                    let conv = resolve_unique_conversation(
                        &conversations,
                        &target,
                        selected_mailbox.as_ref(),
                        false,
                    )
                    .map_err(anyhow::Error::msg)?;
                    let (messages_deleted, files_shredded) =
                        store.erase_conversation(&conv.mailbox_id, conv.conversation_id)?;
                    println!(
                        "Erased local chat '{}' (mailbox '{}'): {messages_deleted} message(s) wiped, {files_shredded} file(s) shredded.",
                        conv.title, conv.mailbox_id
                    );
                }
            } else if nuke_identity {
                if let Some(mut ipc) = matching_ipc {
                    let _ = ipc.request(IpcCommand::EraseAll).await;
                    ipc.request(IpcCommand::Shutdown).await?;
                    drop(ipc);
                    // Wait up to 3s for ocd to exit and drop its in-memory keys + ocd.lock!
                    let deadline =
                        std::time::Instant::now() + std::time::Duration::from_secs(3);
                    while std::time::Instant::now() < deadline {
                        let sock_gone = IpcClient::connect(&socket_path).await.is_err();
                        let lock_free = !is_ocd_lock_held(&client_state);
                        if sock_gone && lock_free {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
                if is_ocd_lock_held(&client_state) {
                    anyhow::bail!(
                        "panic wipe aborted: an `ocd` daemon is still running for {} (holding ocd.lock) and keeping keys in memory — pass its `--socket` or stop `ocd` first, then re-run",
                        client_state.display()
                    );
                }
                let report = ocd::nuke_local_state(&client_state, keystore_mode).await?;
                let _ = std::fs::remove_file(client_state.join("ocd.lock"));
                println!(
                    "PANIC WIPE COMPLETE for {}: daemon stopped, {} file(s) shredded, {} keyring entry(ies) deleted.",
                    client_state.display(),
                    report.files_shredded,
                    report.keyring_entries_deleted
                );
            } else if let Some(mut ipc) = matching_ipc {
                let resp = ipc
                    .request_for_mailbox(selected_mailbox.clone(), IpcCommand::EraseAll)
                    .await?;
                if let IpcResponseData::Erased {
                    messages_deleted,
                    files_shredded,
                } = resp
                {
                    println!(
                        "Erased ALL local chat history (secure_delete + VACUUM): {messages_deleted} message(s) wiped, {files_shredded} file(s) shredded."
                    );
                }
            } else {
                let store = LocalStore::open(client_state.join("client.db"))?;
                let (messages_deleted, files_shredded) =
                    store.erase_all_history(selected_mailbox.as_ref())?;
                println!(
                    "Erased ALL local chat history (secure_delete + VACUUM): {messages_deleted} message(s) wiped, {files_shredded} file(s) shredded."
                );
            }
        }
        Command::Server { action } => {
            let store = MailboxStore::open(server_state.join("mailbox.db"))?;
            match action {
                ServerAction::InviteDevice {
                    profile,
                    url,
                    webpki,
                    qr,
                } => {
                    let profile = ProfileName::parse(profile)?;
                    let parsed_url = Url::parse(&url)?;
                    let code = store.create_enroll_code(&profile)?;
                    let uri = if webpki {
                        EnrollUri::new_webpki(parsed_url, code)?
                    } else {
                        let cert_pem =
                            std::fs::read_to_string(server_state.join("server-cert.pem"))?;
                        let pin = cert_pem_fingerprint(&cert_pem)?;
                        EnrollUri::new(parsed_url, pin, code)?
                    };
                    println!("{uri}");
                    if qr {
                        print_terminal_qr(&uri.to_string());
                    }
                }
                ServerAction::Enroll { bundle, ticket_out } => {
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
                    println!("Enrolled {} for '{}'", parsed.device_id, parsed.profile);
                }
                ServerAction::Revoke { device_id } => {
                    let dev: DeviceId = device_id.parse()?;
                    store.revoke_device(dev)?;
                    println!("Revoked {dev}");
                }
                ServerAction::SetInviteEmail { profile, email } => {
                    let p = ProfileName::parse(profile)?;
                    let e = EmailAddress::parse(&email)?;
                    store.bind_invite_email(&p, &e)?;
                    println!("Bound {e} to '{p}'");
                }
            }
        }
    }

    Ok(())
}

fn bar_status_disconnected_json() -> String {
    json!({
        "connected": false,
        "state": "disconnected",
        "total_unread": 0,
        "mailbox_count": 0,
        "conversations": []
    })
    .to_string()
}

fn build_bar_status_json(
    mailboxes: &[oc_proto::StatusSnapshot],
    conversations: &[oc_proto::ConversationView],
) -> String {
    let total_unread: u64 = conversations.iter().map(|c| c.unread_count).sum();
    let state = if mailboxes.is_empty() {
        "connected"
    } else if mailboxes
        .iter()
        .any(|m| m.connection == oc_proto::ConnectionState::Connected)
    {
        "connected"
    } else if mailboxes
        .iter()
        .any(|m| m.connection == oc_proto::ConnectionState::Reconnecting)
    {
        "reconnecting"
    } else {
        "offline"
    };

    // Privacy-safe summary: never include message plaintext or email addresses.
    // Cap conversation count & title length to keep bar popup bounded.
    let mut unread_convs: Vec<_> = conversations
        .iter()
        .filter(|c| c.unread_count > 0)
        .collect();
    unread_convs.sort_by(|a, b| {
        b.last_event_at_ms
            .unwrap_or(0)
            .cmp(&a.last_event_at_ms.unwrap_or(0))
    });
    let conv_json: Vec<_> = unread_convs
        .into_iter()
        .take(12)
        .map(|c| {
            let title: String = c
                .title
                .chars()
                .filter(|ch| !ch.is_control())
                .take(64)
                .collect();
            json!({
                "mailbox_id": c.mailbox_id.as_str(),
                "title": title,
                "kind": c.kind,
                "verified": c.verified,
                "unread_count": c.unread_count,
            })
        })
        .collect();

    json!({
        "connected": true,
        "state": state,
        "total_unread": total_unread,
        "mailbox_count": mailboxes.len(),
        "conversations": conv_json,
    })
    .to_string()
}

async fn fetch_bar_status_once(socket_path: &Path) -> Option<String> {
    let mut ipc = IpcClient::connect(socket_path).await.ok()?;
    let IpcResponseData::Mailboxes { mailboxes } =
        ipc.request(IpcCommand::ListMailboxes).await.ok()?
    else {
        return None;
    };
    let IpcResponseData::Conversations { conversations } =
        ipc.request(IpcCommand::ListConversations).await.ok()?
    else {
        return None;
    };
    Some(build_bar_status_json(&mailboxes, &conversations))
}

async fn emit_line(line: &str, last_emitted: &mut Option<String>) -> anyhow::Result<()> {
    if last_emitted.as_deref() == Some(line) {
        return Ok(());
    }
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")?;
    out.flush()?;
    *last_emitted = Some(line.to_owned());
    Ok(())
}

async fn run_bar_status(socket_path: &Path, watch: bool) -> anyhow::Result<()> {
    let mut last_emitted: Option<String> = None;
    if !watch {
        let line = fetch_bar_status_once(socket_path)
            .await
            .unwrap_or_else(bar_status_disconnected_json);
        emit_line(&line, &mut last_emitted).await?;
        return Ok(());
    }

    let mut backoff_ms = 500u64;
    loop {
        match LiveIpcSession::connect(socket_path).await {
            Ok(mut session) => {
                backoff_ms = 500;
                loop {
                    let mailboxes = match session.request(IpcCommand::ListMailboxes).await {
                        Ok(IpcResponseData::Mailboxes { mailboxes }) => mailboxes,
                        _ => break,
                    };
                    let conversations = match session.request(IpcCommand::ListConversations).await {
                        Ok(IpcResponseData::Conversations { conversations }) => conversations,
                        _ => break,
                    };
                    let line = build_bar_status_json(&mailboxes, &conversations);
                    if emit_line(&line, &mut last_emitted).await.is_err() {
                        return Ok(());
                    }
                    // Sleep purely on ocd IPC push events — zero polling while connected.
                    if session.events_rx.recv().await.is_none() {
                        break;
                    }
                    // Coalesce bursts of simultaneous events before refreshing once.
                    while session.events_rx.try_recv().is_ok() {}
                }
            }
            Err(_) => {
                let line = bar_status_disconnected_json();
                if emit_line(&line, &mut last_emitted).await.is_err() {
                    return Ok(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(5000);
            }
        }
    }
}

/// Parses a scanned Safety Fingerprint QR payload emitted by `oc-app` or `ochat verify --qr`:
/// `oc-fp:<peer>:<device_id>:<64-char-sha256-hex>`.
fn parse_safety_qr(raw: &str) -> anyhow::Result<(ProfileName, DeviceId, oc_proto::Sha256Hex)> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("oc-fp:").ok_or_else(|| {
        anyhow::anyhow!("invalid safety QR payload: expected 'oc-fp:<peer>:<device_id>:<sha256>'")
    })?;
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 3 {
        anyhow::bail!("invalid safety QR payload: expected 'oc-fp:<peer>:<device_id>:<sha256>'");
    }
    let peer = ProfileName::parse(parts[0])?;
    let device_id: DeviceId = parts[1]
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid device UUID in QR payload: {e}"))?;
    let fp = oc_proto::Sha256Hex::parse(parts[2])?;
    Ok((peer, device_id, fp))
}

fn print_terminal_qr(payload: &str) {
    // Pass the payload over stdin (NEVER on argv) so single-use invite tokens and
    // enrollment URIs never appear in `/proc/<pid>/cmdline`.
    let mut child = match std::process::Command::new("qrencode")
        .args(["-t", "UTF8", "-m", "2", "-o", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            eprintln!("(install `qrencode` to render QR codes directly in the terminal)");
            return;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) if out.status.success() => {
            println!("\n{}", String::from_utf8_lossy(&out.stdout));
        }
        _ => {
            eprintln!("(failed to render QR code via `qrencode`)");
        }
    }
}
