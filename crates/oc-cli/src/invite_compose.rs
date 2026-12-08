use std::process::{Command, Stdio};

use oc_proto::EmailAddress;
use url::form_urlencoded;

/// Parsed plain-text OC invitation email (from `<host_state>/outgoing/*.eml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedInviteEmail {
    pub from: EmailAddress,
    pub to: EmailAddress,
    pub subject: String,
    pub body: String,
    pub token: String,
}

/// Strictly parses and validates a plain-text pickup invitation `.eml` (max 8 KiB).
pub fn parse_invite_eml(raw: &str) -> anyhow::Result<ParsedInviteEmail> {
    if raw.len() > 8192 {
        anyhow::bail!("expected a small OC invitation email (<= 8 KiB)");
    }
    let normalized = raw.replace("\r\n", "\n");
    let Some((headers_part, body_part)) = normalized.split_once("\n\n") else {
        anyhow::bail!("malformed .eml: missing blank line separating headers and body");
    };

    let mut from: Option<String> = None;
    let mut to: Option<String> = None;
    let mut subject: Option<String> = None;
    for line in headers_part.lines() {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "from" => from = Some(v.trim().to_owned()),
                "to" => {
                    if to.is_some() {
                        anyhow::bail!("expected exactly one To header");
                    }
                    to = Some(v.trim().to_owned());
                }
                "subject" => subject = Some(v.trim().to_owned()),
                _ => {}
            }
        }
    }

    let from = EmailAddress::parse(
        from.as_deref()
            .ok_or_else(|| anyhow::anyhow!("missing From header"))?,
    )?;
    let to = EmailAddress::parse(
        to.as_deref()
            .ok_or_else(|| anyhow::anyhow!("missing To header"))?,
    )?;
    let subject = subject.ok_or_else(|| anyhow::anyhow!("missing Subject header"))?;
    let body = body_part.trim().to_owned();

    let token = body
        .lines()
        .find_map(|l| l.trim().strip_prefix("/accept "))
        .map(str::trim)
        .filter(|t| {
            t.len() == 43
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .ok_or_else(|| anyhow::anyhow!("invitation email is missing a valid `/accept <token>` line"))?
        .to_owned();

    Ok(ParsedInviteEmail {
        from,
        to,
        subject,
        body,
        token,
    })
}

/// Builds a RFC 6068 `mailto:` URI for handing off to Overlook or any default desktop mail client.
pub fn mailto_uri_parts(to: &EmailAddress, subject: &str, body: &str) -> String {
    let encoded: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("subject", subject)
        .append_pair("body", body)
        .finish()
        .replace('+', "%20");
    format!("mailto:{to}?{encoded}")
}

/// Builds a RFC 6068 `mailto:` URI from a parsed pickup `.eml` invitation.
pub fn mailto_uri(parsed: &ParsedInviteEmail) -> String {
    mailto_uri_parts(&parsed.to, &parsed.subject, &parsed.body)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeOutcome {
    OpenedOverlook,
    OpenedXdgMailto,
    PrintedOnly,
}

/// Overlook-optional invitation handoff from direct `(to, subject, body)` fields
/// (used by `ochat invite-code --email <addr>` without requiring a fake `From` address).
pub fn handoff_mailto_draft(
    to: &EmailAddress,
    subject: &str,
    body: &str,
    print_only: bool,
) -> ComposeOutcome {
    let uri = mailto_uri_parts(to, subject, body);
    if !print_only {
        if command_exists("overlook")
            && Command::new("overlook")
                .arg(&uri)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok()
        {
            return ComposeOutcome::OpenedOverlook;
        }
        let has_gui =
            std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some();
        if has_gui
            && command_exists("xdg-open")
            && Command::new("xdg-open")
                .arg(&uri)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok()
        {
            return ComposeOutcome::OpenedXdgMailto;
        }
    }
    ComposeOutcome::PrintedOnly
}

/// Overlook-optional invitation handoff from a parsed `.eml` file.
pub fn handoff_invite(parsed: &ParsedInviteEmail, print_only: bool) -> ComposeOutcome {
    handoff_mailto_draft(&parsed.to, &parsed.subject, &parsed.body, print_only)
}

fn command_exists(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}
