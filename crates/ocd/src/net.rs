use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oc_crypto::{DeviceRequestSigner, sha256_digest_hex};
use oc_proto::{
    AcceptInviteRequest, AcceptInviteResponse, BlobId, ContactsResponse, ConversationId,
    ConversationSummaryWire, DeviceBundlesResponse, DeviceId, DeviceRoster, EmailAddress,
    EnrollClaimRequest, EnrollClaimResponse, GrantPermitRequest, GroupRoster,
    HTTP_AUTH_DEVICE_HEADER, HTTP_AUTH_SIGNATURE_HEADER, HTTP_AUTH_TIMESTAMP_HEADER,
    HTTP_MEDIA_PERMIT_HEADER, InboxEnvelope, InboxResponse, InviteRequest,
    IssueInviteCodeResponse, MediaPermitWire, MessageId, PermitId, PermitsResponse, PrekeyBundle,
    ProfileName, ReceiptsRequest, ReceiptsResponse, RotateCertRequest, RotateCertResponse,
    SendMessageRequest, SendMessageResponse, Sha256Hex, StaleDevicesError, UploadBlobResponse,
    canonical_http_auth_bytes,
};
use reqwest::Method;
use serde::Serialize;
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

/// Authenticated TLS 1.3 HTTP + WebSocket client for one `oc-server` mailbox.
///
/// Supports both direct TLS 1.3 mTLS (`server_cert_pin = Some(..)`) and public WebPKI HTTPS
/// (`server_cert_pin = None`, e.g. `nginx` + Let's Encrypt in front of `oc-server --proxy-mode`).
/// Every authenticated HTTP and WebSocket request carries both `Authorization: Bearer` and an
/// Ed25519 request proof (`X-OC-Device-Id`, `X-OC-Timestamp`, `X-OC-Signature`).
#[derive(Clone)]
pub struct MailboxClient {
    base_url: String,
    ws_url: String,
    server_cert_pin: Option<Sha256Hex>,
    client_tls_pem: Arc<StdRwLock<(String, String)>>,
    bearer_token: String,
    signer: DeviceRequestSigner,
    http: Arc<StdRwLock<reqwest::Client>>,
}

impl MailboxClient {
    pub fn new(
        base_url: String,
        server_cert_pin: Option<Sha256Hex>,
        client_tls_cert_pem: String,
        client_tls_key_pem: String,
        bearer_token: String,
        signer: DeviceRequestSigner,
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
            client_tls_pem: Arc::new(StdRwLock::new((client_tls_cert_pem, client_tls_key_pem))),
            bearer_token,
            signer,
            http: Arc::new(StdRwLock::new(http)),
        })
    }

    fn http_client(&self) -> reqwest::Client {
        self.http.read().expect("http client lock poisoned").clone()
    }

    /// Hot-swaps the active client mTLS certificate & key in-place for zero-downtime cert rotation.
    pub fn swap_client_tls_cert(
        &self,
        new_cert_pem: String,
        new_key_pem: String,
    ) -> anyhow::Result<()> {
        let tls_cfg = build_client_tls_config(
            self.server_cert_pin.clone(),
            Some((&new_cert_pem, &new_key_pem)),
        )?;
        let new_http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_cfg)
            .no_proxy()
            .timeout(Duration::from_secs(15))
            .build()?;
        *self.client_tls_pem.write().expect("tls lock poisoned") = (new_cert_pem, new_key_pem);
        *self.http.write().expect("http lock poisoned") = new_http;
        Ok(())
    }

    /// Unauthenticated, TLS 1.3 bootstrap claim (`POST /v1/enroll/claim`).
    pub async fn claim_enrollment(
        base_url: &str,
        server_cert_pin: Option<&Sha256Hex>,
        req: &EnrollClaimRequest,
    ) -> anyhow::Result<EnrollClaimResponse> {
        let tls_cfg = build_client_tls_config(server_cert_pin.cloned(), None)?;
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

    fn sign_request_headers(
        &self,
        method: &str,
        full_url: &str,
        body: &[u8],
    ) -> anyhow::Result<(String, String, String)> {
        let path_and_query = path_and_query_from_url(full_url)?;
        let ts = now_unix();
        let body_sha256 = sha256_digest_hex(body);
        let canonical = canonical_http_auth_bytes(
            self.signer.device_id(),
            method,
            &path_and_query,
            ts,
            body_sha256.as_str(),
        );
        let sig = self.signer.sign(&canonical);
        Ok((self.signer.device_id().to_string(), ts.to_string(), sig))
    }

    async fn send_authed_empty(
        &self,
        method: Method,
        path_and_query: &str,
    ) -> anyhow::Result<reqwest::Response> {
        let url = format!("{}{path_and_query}", self.base_url);
        let (dev_id, ts, sig) = self.sign_request_headers(method.as_str(), &url, &[])?;
        let resp = self
            .http_client()
            .request(method, &url)
            .bearer_auth(&self.bearer_token)
            .header(HTTP_AUTH_DEVICE_HEADER, dev_id)
            .header(HTTP_AUTH_TIMESTAMP_HEADER, ts)
            .header(HTTP_AUTH_SIGNATURE_HEADER, sig)
            .send()
            .await?;
        Ok(resp)
    }

    async fn send_authed_json<T: Serialize>(
        &self,
        method: Method,
        path_and_query: &str,
        payload: &T,
    ) -> anyhow::Result<reqwest::Response> {
        let url = format!("{}{path_and_query}", self.base_url);
        let body = serde_json::to_vec(payload)?;
        let (dev_id, ts, sig) = self.sign_request_headers(method.as_str(), &url, &body)?;
        let resp = self
            .http_client()
            .request(method, &url)
            .bearer_auth(&self.bearer_token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(HTTP_AUTH_DEVICE_HEADER, dev_id)
            .header(HTTP_AUTH_TIMESTAMP_HEADER, ts)
            .header(HTTP_AUTH_SIGNATURE_HEADER, sig)
            .body(body)
            .send()
            .await?;
        Ok(resp)
    }

    pub async fn connect_stream(
        &self,
    ) -> anyhow::Result<WebSocketStream<MaybeTlsStream<TcpStream>>> {
        let (dev_id, ts, sig) = self.sign_request_headers("GET", &self.ws_url, &[])?;
        let mut req = self.ws_url.as_str().into_client_request()?;
        req.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {}", self.bearer_token))?,
        );
        req.headers_mut().insert(
            HTTP_AUTH_DEVICE_HEADER,
            HeaderValue::from_str(&dev_id)?,
        );
        req.headers_mut().insert(
            HTTP_AUTH_TIMESTAMP_HEADER,
            HeaderValue::from_str(&ts)?,
        );
        req.headers_mut().insert(
            HTTP_AUTH_SIGNATURE_HEADER,
            HeaderValue::from_str(&sig)?,
        );
        let (cert_pem, key_pem) = self
            .client_tls_pem
            .read()
            .expect("tls lock poisoned")
            .clone();
        let tls_cfg = build_client_tls_config(
            self.server_cert_pin.clone(),
            Some((&cert_pem, &key_pem)),
        )?;
        let connector = Connector::Rustls(Arc::new(tls_cfg));
        let (stream, _) =
            connect_async_tls_with_config(req, None, false, Some(connector)).await?;
        Ok(stream)
    }

    pub async fn put_prekey_bundle(&self, bundle: &PrekeyBundle) -> anyhow::Result<i64> {
        let resp = self
            .send_authed_json(Method::PUT, "/v1/keys/bundle", bundle)
            .await?;
        let resp = ensure_ok(resp, "PUT /v1/keys/bundle").await?;
        let val: serde_json::Value = resp.json().await?;
        Ok(val["remaining_opks"].as_i64().unwrap_or(0))
    }

    pub async fn put_device_roster(&self, roster: &DeviceRoster) -> anyhow::Result<()> {
        let resp = self
            .send_authed_json(Method::PUT, "/v1/roster", roster)
            .await?;
        ensure_ok(resp, "PUT /v1/roster").await?;
        Ok(())
    }

    pub async fn revoke_own_device(&self, device_id: DeviceId) -> anyhow::Result<()> {
        let resp = self
            .send_authed_empty(Method::POST, &format!("/v1/devices/{device_id}/revoke"))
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
            .send_authed_empty(
                Method::GET,
                &format!("/v1/keys/devices/{profile}?pop_opk={pop}"),
            )
            .await?;
        let resp = ensure_ok(resp, "GET /v1/keys/devices").await?;
        Ok(resp.json().await?)
    }

    pub async fn get_contacts(&self) -> anyhow::Result<ContactsResponse> {
        let resp = self.send_authed_empty(Method::GET, "/v1/contacts").await?;
        let resp = ensure_ok(resp, "GET /v1/contacts").await?;
        Ok(resp.json().await?)
    }

    pub async fn approve_contact(&self, peer: &ProfileName) -> anyhow::Result<ContactsResponse> {
        let resp = self
            .send_authed_empty(Method::POST, &format!("/v1/contacts/{peer}/approve"))
            .await?;
        let resp = ensure_ok(resp, "POST /v1/contacts/approve").await?;
        Ok(resp.json().await?)
    }

    pub async fn remove_contact(&self, peer: &ProfileName) -> anyhow::Result<ContactsResponse> {
        let resp = self
            .send_authed_empty(Method::POST, &format!("/v1/contacts/{peer}/remove"))
            .await?;
        let resp = ensure_ok(resp, "POST /v1/contacts/remove").await?;
        Ok(resp.json().await?)
    }

    pub async fn send_invite(&self, email: EmailAddress) -> anyhow::Result<()> {
        let resp = self
            .send_authed_json(Method::POST, "/v1/invites", &InviteRequest { email })
            .await?;
        ensure_ok(resp, "POST /v1/invites").await?;
        Ok(())
    }

    /// Generates a zero-SMTP single-use copy-paste contact invite token (`POST /v1/invites/code`).
    pub async fn issue_invite_code(&self) -> anyhow::Result<IssueInviteCodeResponse> {
        let resp = self
            .send_authed_empty(Method::POST, "/v1/invites/code")
            .await?;
        let resp = ensure_ok(resp, "POST /v1/invites/code").await?;
        Ok(resp.json().await?)
    }

    pub async fn accept_invite(&self, token: String) -> anyhow::Result<AcceptInviteResponse> {
        let resp = self
            .send_authed_json(
                Method::POST,
                "/v1/invites/accept",
                &AcceptInviteRequest { token },
            )
            .await?;
        let resp = ensure_ok(resp, "POST /v1/invites/accept").await?;
        Ok(resp.json().await?)
    }

    pub async fn list_conversations(&self) -> anyhow::Result<Vec<ConversationSummaryWire>> {
        let resp = self
            .send_authed_empty(Method::GET, "/v1/conversations")
            .await?;
        let resp = ensure_ok(resp, "GET /v1/conversations").await?;
        let val: serde_json::Value = resp.json().await?;
        Ok(serde_json::from_value(val["conversations"].clone())?)
    }

    pub async fn create_group(&self, roster: &GroupRoster) -> anyhow::Result<ConversationSummaryWire> {
        let resp = self
            .send_authed_json(Method::POST, "/v1/conversations", roster)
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
            .send_authed_json(
                Method::PUT,
                &format!("/v1/conversations/{group_id}/roster"),
                roster,
            )
            .await?;
        let resp = ensure_ok(resp, "PUT /v1/conversations/roster").await?;
        Ok(resp.json().await?)
    }

    pub async fn post_message(&self, req: &SendMessageRequest) -> anyhow::Result<SendOutcome> {
        let resp = self
            .send_authed_json(Method::POST, "/v1/messages", req)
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
            .send_authed_empty(Method::GET, &format!("/v1/inbox?after={after}&limit={limit}"))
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
            .send_authed_empty(
                Method::POST,
                &format!("/v1/deliveries/{sender}/{message_id}/ack"),
            )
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
            .send_authed_empty(
                Method::POST,
                &format!("/v1/deliveries/{sender}/{message_id}/reject"),
            )
            .await?;
        ensure_ok(resp, "POST /v1/deliveries/reject").await?;
        Ok(())
    }

    pub async fn post_receipts(&self, ids: Vec<MessageId>) -> anyhow::Result<ReceiptsResponse> {
        let resp = self
            .send_authed_json(Method::POST, "/v1/receipts", &ReceiptsRequest { ids })
            .await?;
        let resp = ensure_ok(resp, "POST /v1/receipts").await?;
        Ok(resp.json().await?)
    }

    pub async fn list_permits(&self) -> anyhow::Result<PermitsResponse> {
        let resp = self.send_authed_empty(Method::GET, "/v1/permits").await?;
        let resp = ensure_ok(resp, "GET /v1/permits").await?;
        Ok(resp.json().await?)
    }

    pub async fn grant_permit(
        &self,
        sender: &ProfileName,
        req: &GrantPermitRequest,
    ) -> anyhow::Result<MediaPermitWire> {
        let resp = self
            .send_authed_json(
                Method::POST,
                &format!("/v1/permits/{sender}/grant"),
                req,
            )
            .await?;
        let resp = ensure_ok(resp, "POST /v1/permits/grant").await?;
        Ok(resp.json().await?)
    }

    pub async fn revoke_permit(
        &self,
        sender: &ProfileName,
        req: &oc_proto::RevokePermitRequest,
    ) -> anyhow::Result<()> {
        let resp = self
            .send_authed_json(Method::POST, &format!("/v1/permits/{sender}/revoke"), req)
            .await?;
        ensure_ok(resp, "POST /v1/permits/revoke").await?;
        Ok(())
    }

    pub async fn put_media_blob(
        &self,
        blob_id: BlobId,
        permit_id: PermitId,
        ciphertext: &[u8],
    ) -> anyhow::Result<UploadBlobResponse> {
        let path = format!("/v1/blobs/{blob_id}");
        let url = format!("{}{path}", self.base_url);
        let (dev_id, ts, sig) = self.sign_request_headers("PUT", &url, ciphertext)?;
        let resp = self
            .http_client()
            .put(&url)
            .bearer_auth(&self.bearer_token)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(HTTP_MEDIA_PERMIT_HEADER, permit_id.to_string())
            .header(HTTP_AUTH_DEVICE_HEADER, dev_id)
            .header(HTTP_AUTH_TIMESTAMP_HEADER, ts)
            .header(HTTP_AUTH_SIGNATURE_HEADER, sig)
            .body(ciphertext.to_vec())
            .send()
            .await?;
        let resp = ensure_ok(resp, "PUT /v1/blobs").await?;
        Ok(resp.json().await?)
    }

    pub async fn get_media_blob(&self, blob_id: BlobId) -> anyhow::Result<Vec<u8>> {
        let resp = self
            .send_authed_empty(Method::GET, &format!("/v1/blobs/{blob_id}"))
            .await?;
        let resp = ensure_ok(resp, "GET /v1/blobs").await?;
        Ok(resp.bytes().await?.to_vec())
    }

    pub async fn rotate_cert(&self, req: &RotateCertRequest) -> anyhow::Result<RotateCertResponse> {
        let resp = self
            .send_authed_json(Method::POST, "/v1/devices/rotate-cert", req)
            .await?;
        let resp = ensure_ok(resp, "POST /v1/devices/rotate-cert").await?;
        Ok(resp.json().await?)
    }
}

fn path_and_query_from_url(raw_url: &str) -> anyhow::Result<String> {
    let parsed = url::Url::parse(raw_url)?;
    let mut pq = parsed.path().to_owned();
    if let Some(q) = parsed.query() {
        pq.push('?');
        pq.push_str(q);
    }
    Ok(pq)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn ensure_ok(resp: reqwest::Response, op: &str) -> anyhow::Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    anyhow::bail!("{op} failed (HTTP {status}): {body}");
}
