use std::sync::Arc;
use std::time::Duration;

use oc_proto::{
    AcceptInviteRequest, AcceptInviteResponse, ContactsResponse, ConversationId,
    ConversationSummaryWire, DeviceBundlesResponse, DeviceId, DeviceRoster, EmailAddress,
    EnrollClaimRequest, EnrollClaimResponse, GroupRoster, InboxEnvelope, InboxResponse,
    InviteRequest, MessageId, PrekeyBundle, ProfileName, ReceiptsRequest, ReceiptsResponse,
    SendMessageRequest, SendMessageResponse, Sha256Hex, StaleDevicesError,
};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config};

use crate::tls::build_client_tls_config;

/// Result of `POST /v1/messages` distinguishing `200` from atomic `409 StaleDevices`.
#[derive(Debug)]
pub enum SendOutcome {
    Accepted(MessageId),
    Cancelled,
    StaleDevices(StaleDevicesError),
}

/// Authenticated TLS 1.3 mTLS HTTP + WebSocket client for one `oc-server` mailbox.
#[derive(Clone)]
pub struct MailboxClient {
    base_url: String,
    ws_url: String,
    server_cert_pin: Sha256Hex,
    client_tls_cert_pem: String,
    client_tls_key_pem: String,
    bearer_token: String,
    http: reqwest::Client,
}

impl MailboxClient {
    pub fn new(
        base_url: String,
        server_cert_pin: Sha256Hex,
        client_tls_cert_pem: String,
        client_tls_key_pem: String,
        bearer_token: String,
    ) -> anyhow::Result<Self> {
        let base_url = base_url.trim_end_matches('/').to_owned();
        let ws_url = if let Some(rest) = base_url.strip_prefix("https://") {
            format!("wss://{rest}/v1/stream")
        } else {
            anyhow::bail!("mailbox URL must start with https://");
        };

        let tls_cfg = build_client_tls_config(
            server_cert_pin.clone(),
            Some((&client_tls_cert_pem, &client_tls_key_pem)),
        )?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_cfg)
            .no_proxy()
            .timeout(Duration::from_secs(15))
            .build()?;

        Ok(Self {
            base_url,
            ws_url,
            server_cert_pin,
            client_tls_cert_pem,
            client_tls_key_pem,
            bearer_token,
            http,
        })
    }

    /// Unauthenticated, server-cert-pinned bootstrap claim (`POST /v1/enroll/claim`).
    pub async fn claim_enrollment(
        base_url: &str,
        server_cert_pin: &Sha256Hex,
        req: &EnrollClaimRequest,
    ) -> anyhow::Result<EnrollClaimResponse> {
        let tls_cfg = build_client_tls_config(server_cert_pin.clone(), None)?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_cfg)
            .no_proxy()
            .timeout(Duration::from_secs(15))
            .build()?;

        let url = format!("{}/v1/enroll/claim", base_url.trim_end_matches('/'));
        let resp = http.post(url).json(req).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("enrollment claim failed (HTTP {status}): {body}");
        }
        Ok(resp.json().await?)
    }

    pub async fn connect_stream(
        &self,
    ) -> anyhow::Result<WebSocketStream<MaybeTlsStream<TcpStream>>> {
        let mut req = self.ws_url.as_str().into_client_request()?;
        req.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {}", self.bearer_token))?,
        );
        let tls_cfg = build_client_tls_config(
            self.server_cert_pin.clone(),
            Some((&self.client_tls_cert_pem, &self.client_tls_key_pem)),
        )?;
        let connector = Connector::Rustls(Arc::new(tls_cfg));
        let (stream, _) =
            connect_async_tls_with_config(req, None, false, Some(connector)).await?;
        Ok(stream)
    }

    pub async fn put_prekey_bundle(&self, bundle: &PrekeyBundle) -> anyhow::Result<i64> {
        let resp = self
            .http
            .put(format!("{}/v1/keys/bundle", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(bundle)
            .send()
            .await?;
        let resp = ensure_ok(resp, "PUT /v1/keys/bundle").await?;
        let val: serde_json::Value = resp.json().await?;
        Ok(val["remaining_opks"].as_i64().unwrap_or(0))
    }

    pub async fn put_device_roster(&self, roster: &DeviceRoster) -> anyhow::Result<()> {
        let resp = self
            .http
            .put(format!("{}/v1/roster", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(roster)
            .send()
            .await?;
        ensure_ok(resp, "PUT /v1/roster").await?;
        Ok(())
    }

    pub async fn revoke_own_device(&self, device_id: DeviceId) -> anyhow::Result<()> {
        let resp = self
            .http
            .post(format!("{}/v1/devices/{device_id}/revoke", self.base_url))
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;
        ensure_ok(resp, "POST /v1/devices/revoke").await?;
        Ok(())
    }

    pub async fn fetch_profile_devices(
        &self,
        profile: &ProfileName,
        pop_opk: bool,
    ) -> anyhow::Result<DeviceBundlesResponse> {
        let pop = if pop_opk { 1 } else { 0 };
        let resp = self
            .http
            .get(format!(
                "{}/v1/keys/devices/{profile}?pop_opk={pop}",
                self.base_url
            ))
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;
        let resp = ensure_ok(resp, "GET /v1/keys/devices").await?;
        Ok(resp.json().await?)
    }

    pub async fn get_contacts(&self) -> anyhow::Result<ContactsResponse> {
        let resp = self
            .http
            .get(format!("{}/v1/contacts", self.base_url))
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;
        let resp = ensure_ok(resp, "GET /v1/contacts").await?;
        Ok(resp.json().await?)
    }

    pub async fn approve_contact(&self, peer: &ProfileName) -> anyhow::Result<ContactsResponse> {
        let resp = self
            .http
            .post(format!("{}/v1/contacts/{peer}/approve", self.base_url))
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;
        let resp = ensure_ok(resp, "POST /v1/contacts/approve").await?;
        Ok(resp.json().await?)
    }

    pub async fn remove_contact(&self, peer: &ProfileName) -> anyhow::Result<ContactsResponse> {
        let resp = self
            .http
            .post(format!("{}/v1/contacts/{peer}/remove", self.base_url))
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;
        let resp = ensure_ok(resp, "POST /v1/contacts/remove").await?;
        Ok(resp.json().await?)
    }

    pub async fn send_invite(&self, email: EmailAddress) -> anyhow::Result<()> {
        let resp = self
            .http
            .post(format!("{}/v1/invites", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(&InviteRequest { email })
            .send()
            .await?;
        ensure_ok(resp, "POST /v1/invites").await?;
        Ok(())
    }

    pub async fn accept_invite(&self, token: String) -> anyhow::Result<AcceptInviteResponse> {
        let resp = self
            .http
            .post(format!("{}/v1/invites/accept", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(&AcceptInviteRequest { token })
            .send()
            .await?;
        let resp = ensure_ok(resp, "POST /v1/invites/accept").await?;
        Ok(resp.json().await?)
    }

    pub async fn list_conversations(&self) -> anyhow::Result<Vec<ConversationSummaryWire>> {
        let resp = self
            .http
            .get(format!("{}/v1/conversations", self.base_url))
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;
        let resp = ensure_ok(resp, "GET /v1/conversations").await?;
        let val: serde_json::Value = resp.json().await?;
        Ok(serde_json::from_value(val["conversations"].clone())?)
    }

    pub async fn create_group(&self, roster: &GroupRoster) -> anyhow::Result<ConversationSummaryWire> {
        let resp = self
            .http
            .post(format!("{}/v1/conversations", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(roster)
            .send()
            .await?;
        let resp = ensure_ok(resp, "POST /v1/conversations").await?;
        Ok(resp.json().await?)
    }

    pub async fn update_group_roster(
        &self,
        group_id: ConversationId,
        roster: &GroupRoster,
    ) -> anyhow::Result<ConversationSummaryWire> {
        let resp = self
            .http
            .put(format!("{}/v1/conversations/{group_id}/roster", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(roster)
            .send()
            .await?;
        let resp = ensure_ok(resp, "PUT /v1/conversations/roster").await?;
        Ok(resp.json().await?)
    }

    pub async fn post_message(&self, req: &SendMessageRequest) -> anyhow::Result<SendOutcome> {
        let resp = self
            .http
            .post(format!("{}/v1/messages", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(req)
            .send()
            .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::CONFLICT {
            let text = resp.text().await.unwrap_or_default();
            if let Ok(stale) = serde_json::from_str::<StaleDevicesError>(&text)
                && stale.error == "stale_devices"
            {
                return Ok(SendOutcome::StaleDevices(stale));
            }
            anyhow::bail!("POST /v1/messages conflict (HTTP 409): {text}");
        }
        let resp = ensure_ok(resp, "POST /v1/messages").await?;
        match resp.json::<SendMessageResponse>().await? {
            SendMessageResponse::Accepted { accepted } => Ok(SendOutcome::Accepted(accepted)),
            SendMessageResponse::Cancelled { .. } => Ok(SendOutcome::Cancelled),
        }
    }

    pub async fn fetch_inbox(&self, after: i64, limit: i64) -> anyhow::Result<Vec<InboxEnvelope>> {
        let resp = self
            .http
            .get(format!(
                "{}/v1/inbox?after={after}&limit={limit}",
                self.base_url
            ))
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;
        let resp = ensure_ok(resp, "GET /v1/inbox").await?;
        let body: InboxResponse = resp.json().await?;
        Ok(body.messages)
    }

    pub async fn ack_delivery(
        &self,
        sender: DeviceId,
        message_id: MessageId,
    ) -> anyhow::Result<()> {
        let resp = self
            .http
            .post(format!(
                "{}/v1/deliveries/{sender}/{message_id}/ack",
                self.base_url
            ))
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;
        ensure_ok(resp, "POST /v1/deliveries/ack").await?;
        Ok(())
    }

    pub async fn reject_delivery(
        &self,
        sender: DeviceId,
        message_id: MessageId,
    ) -> anyhow::Result<()> {
        let resp = self
            .http
            .post(format!(
                "{}/v1/deliveries/{sender}/{message_id}/reject",
                self.base_url
            ))
            .bearer_auth(&self.bearer_token)
            .send()
            .await?;
        ensure_ok(resp, "POST /v1/deliveries/reject").await?;
        Ok(())
    }

    pub async fn post_receipts(&self, ids: Vec<MessageId>) -> anyhow::Result<ReceiptsResponse> {
        let resp = self
            .http
            .post(format!("{}/v1/receipts", self.base_url))
            .bearer_auth(&self.bearer_token)
            .json(&ReceiptsRequest { ids })
            .send()
            .await?;
        let resp = ensure_ok(resp, "POST /v1/receipts").await?;
        Ok(resp.json().await?)
    }
}

async fn ensure_ok(resp: reqwest::Response, op: &str) -> anyhow::Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    anyhow::bail!("{op} failed (HTTP {status}): {body}");
}
