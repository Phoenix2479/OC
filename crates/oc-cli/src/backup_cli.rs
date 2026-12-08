//! Shared interactive/non-interactive CLI workflow for `ocbackup` and `ochat backup`.

use std::io::{self, IsTerminal, Write};
use std::path::Path;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use oc_crypto::MIN_BACKUP_PASSPHRASE_LEN;
use ocd::{export_encrypted_backup, import_encrypted_backup, inspect_encrypted_backup};

struct RawModeGuard;
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
    }
}

/// Reads a passphrase without echoing characters when stdin is a TTY; falls back to reading a
/// single line when stdin is piped.
pub fn prompt_hidden(prompt: &str) -> anyhow::Result<String> {
    if !io::stdin().is_terminal() {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        return Ok(line.trim_end_matches(&['\r', '\n'][..]).to_owned());
    }

    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;

    enable_raw_mode()?;
    let _guard = RawModeGuard;

    let mut buf = String::new();
    loop {
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                drop(_guard);
                writeln!(stderr)?;
                anyhow::bail!("cancelled");
            }
            match key.code {
                KeyCode::Enter => break,
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) => buf.push(c),
                _ => {}
            }
        }
    }
    drop(_guard);
    writeln!(stderr)?;
    Ok(buf)
}

/// Resolves a backup passphrase from `--passphrase-env`, `--passphrase-stdin`, or interactive TTY.
/// When `confirm_twice` is true (export), asks the user to type the passphrase twice to prevent
/// typos that would make the backup unrecoverable.
pub fn resolve_passphrase(
    passphrase_env: Option<&str>,
    passphrase_stdin: bool,
    confirm_twice: bool,
) -> anyhow::Result<String> {
    if let Some(var) = passphrase_env {
        let val = std::env::var(var)
            .map_err(|_| anyhow::anyhow!("environment variable '{var}' is not set"))?;
        if confirm_twice && val.len() < MIN_BACKUP_PASSPHRASE_LEN {
            anyhow::bail!(
                "backup passphrase must be at least {MIN_BACKUP_PASSPHRASE_LEN} characters"
            );
        }
        return Ok(val);
    }
    if passphrase_stdin {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let val = line.trim_end_matches(&['\r', '\n'][..]).to_owned();
        if confirm_twice && val.len() < MIN_BACKUP_PASSPHRASE_LEN {
            anyhow::bail!(
                "backup passphrase must be at least {MIN_BACKUP_PASSPHRASE_LEN} characters"
            );
        }
        return Ok(val);
    }

    let first = prompt_hidden("Backup passphrase: ")?;
    if confirm_twice {
        if first.len() < MIN_BACKUP_PASSPHRASE_LEN {
            anyhow::bail!(
                "backup passphrase must be at least {MIN_BACKUP_PASSPHRASE_LEN} characters"
            );
        }
        let second = prompt_hidden("Confirm passphrase: ")?;
        if first != second {
            anyhow::bail!("passphrases do not match");
        }
    }
    Ok(first)
}

pub fn run_backup_export(
    state_dir: &Path,
    dest: &Path,
    include_downloads: bool,
    passphrase_env: Option<&str>,
    passphrase_stdin: bool,
) -> anyhow::Result<()> {
    let pass = resolve_passphrase(passphrase_env, passphrase_stdin, true)?;
    let summary = export_encrypted_backup(state_dir, dest, &pass, include_downloads)?;
    let out = summary
        .output_path
        .as_deref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| dest.display().to_string());
    println!("Encrypted OC backup saved (mode 0600): {out}");
    println!(
        "  Mailboxes: {} | Contacts: {} | Conversations: {} | Messages: {} | Downloads: {} | Size: {} bytes",
        summary.mailbox_count,
        summary.contact_count,
        summary.conversation_count,
        summary.message_count,
        summary.download_count,
        summary.archive_bytes,
    );
    println!("Note: device private keys & live ratchet sessions are intentionally excluded.");
    println!(
        "After an OS reinstall: enroll/pair a fresh device first, then run `ocbackup import \"{out}\"`."
    );
    Ok(())
}

pub fn run_backup_import(
    state_dir: &Path,
    src: &Path,
    passphrase_env: Option<&str>,
    passphrase_stdin: bool,
) -> anyhow::Result<()> {
    let pass = resolve_passphrase(passphrase_env, passphrase_stdin, false)?;
    let report = import_encrypted_backup(state_dir, src, &pass)?;
    println!("Restored OC backup into {}:", state_dir.display());
    println!(
        "  Contacts added: {} | Conversations added: {} | Messages added: {} | Downloads restored (0600): {}",
        report.contacts_imported,
        report.conversations_imported,
        report.messages_imported,
        report.downloads_restored,
    );
    println!("Open `oc` to browse your restored history alongside live conversations.");
    Ok(())
}

pub fn run_backup_inspect(
    src: &Path,
    passphrase_env: Option<&str>,
    passphrase_stdin: bool,
) -> anyhow::Result<()> {
    let pass = resolve_passphrase(passphrase_env, passphrase_stdin, false)?;
    let summary = inspect_encrypted_backup(src, &pass)?;
    println!("Verified OC backup: {}", src.display());
    println!(
        "  Exported at (ms): {} | Archive size: {} bytes",
        summary.exported_at_ms, summary.archive_bytes
    );
    println!(
        "  Mailboxes: {} | Contacts: {} | Conversations: {} | Messages: {} | Downloads: {}",
        summary.mailbox_count,
        summary.contact_count,
        summary.conversation_count,
        summary.message_count,
        summary.download_count,
    );
    Ok(())
}
