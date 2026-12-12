use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{Extensions, HeaderMap, Method, Request};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use oc_proto::{
    AcceptInviteRequest, BlobId, ConversationId, DeviceId, DeviceRoster, EnrollClaimRequest,
    GrantPermitRequest, GroupRoster, HTTP_AUTH_DEVICE_HEADER, HTTP_AUTH_MAX_SKEW_SECS,
    HTTP_AUTH_SIGNATURE_HEADER, HTTP_AUTH_TIMESTAMP_HEADER, HTTP_MEDIA_PERMIT_HEADER,
    InboxResponse, InviteRequest, MAX_MEDIA_BLOB_BYTES, MessageId, PermitId, PrekeyBundle,
    ProfileName, ReceiptsRequest, ReceiptsResponse, RotateCertRequest, SendMessageRequest,
    ServerStreamEvent, Sha256Hex, canonical_http_auth_bytes,
};
use rustls::ServerConfig;
use serde::Deserialize;
use serde_json::json;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::db::{AuthenticatedDevice, MailboxStore, now_unix};
use crate::error::ServerError;
use crate::hub::StreamHub;
use crate::ratelimit::RateLimiter;

/// Maximum JSON request body size accepted by `oc-server` in Milestone 1/2A (2 MiB).
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum simultaneous TCP/TLS connections handled by `oc-server`.
const MAX_CONCURRENT_CONNS: usize = 256;
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Verified client TLS certificate SHA-256 fingerprint extracted from the TLS 1.3 session.
#[derive(Debug, Clone)]
pub struct ClientCertFingerprint(pub Option<Sha256Hex>);

/// Remote TCP peer IP attached by the listener (used for per-IP rate limiting).
#[derive(Debug, Clone, Copy)]
pub struct PeerIp(pub IpAddr);

/// Canonical HTTP request metadata + SHA-256 body hash for Ed25519 request-proof verification.
#[derive(Debug, Clone)]
struct RequestAuthMeta {
    method: String,
    path_and_query: String,
    body_sha256: String,
}

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<MailboxStore>,
    pub hub: Arc<StreamHub>,
    pub mail_wake: Arc<Notify>,
    pub server_cert_pem: String,
    /// When `true`, `oc-server` runs behind a local TLS reverse proxy (`nginx` on `:443`) and
    /// authenticates devices via `Authorization: Bearer` + Ed25519 `X-OC-Signature` headers
    /// instead of TLS client certificates.
    pub proxy_mode: bool,
    pub rate_limiter: Arc<RateLimiter>,
}

/// Builds the complete `/v1/*` Axum router.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/enroll/claim", post(enroll_claim))
        .route("/v1/keys/bundle", put(put_bundle))
        .route("/v1/roster", put(put_roster))
        .route("/v1/devices/rotate-cert", post(rotate_device_cert))
        .route("/v1/devices/{device_id}/revoke", post(revoke_own_device))
        .route("/v1/keys/devices/{profile}", get(get_profile_devices))
        .route("/v1/contacts", get(get_contacts))
        .route("/v1/contacts/{peer}/approve", post(approve_contact))
        .route("/v1/contacts/{peer}/remove", post(remove_contact))
        .route("/v1/invites", post(create_invite))
        .route("/v1/invites/code", post(create_invite_code))
        .route("/v1/invites/accept", post(accept_invite))
        .route("/v1/permits", get(list_permits))
        .route("/v1/permits/{sender}/grant", post(grant_permit))
        .route("/v1/permits/{sender}/revoke", post(revoke_permit))
        .route("/v1/blobs/{blob_id}", put(put_blob).get(get_blob))
        .route(
            "/v1/conversations",
            get(list_conversations).post(create_group_conversation),
        )
        .route("/v1/conversations/{id}/roster", put(update_group_roster))
        .route("/v1/messages", post(post_message))
        .route("/v1/inbox", get(get_inbox))
        .route("/v1/deliveries/{sender}/{id}/ack", post(ack_delivery))
        .route("/v1/deliveries/{sender}/{id}/reject", post(reject_delivery))
        .route("/v1/receipts", post(post_receipts))
        .route("/v1/stream", get(ws_stream))
        .layer(middleware::from_fn(capture_request_auth_meta))
        .layer(DefaultBodyLimit::max(MAX_MEDIA_BLOB_BYTES))
        .with_state(state)
}

async fn capture_request_auth_meta(req: Request<Body>, next: Next) -> Result<Response, ServerError> {
    let method = req.method().as_str().to_owned();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());

    if *req.method() == Method::GET || *req.method() == Method::HEAD {
        // Keep GET/WebSocket upgrade extensions completely untouched.
        let mut req = req;
        req.extensions_mut().insert(RequestAuthMeta {
            method,
            path_and_query,
            body_sha256: EMPTY_SHA256_HEX.to_owned(),
        });
        return Ok(next.run(req).await);
    }

    let (mut parts, body) = req.into_parts();
    let max_body = if path_and_query.starts_with("/v1/blobs/") {
        MAX_MEDIA_BLOB_BYTES
    } else {
        MAX_REQUEST_BODY_BYTES
    };
    let bytes = axum::body::to_bytes(body, max_body)
        .await
        .map_err(|_| ServerError::PayloadTooLarge("request body exceeds size limit".into()))?;
    let body_sha256 = oc_crypto::sha256_digest_hex(&bytes).as_str().to_owned();
    parts.extensions.insert(RequestAuthMeta {
        method,
        path_and_query,
        body_sha256,
    });
    let req = Request::from_parts(parts, Body::from(bytes));
    Ok(next.run(req).await)
}

/// Binds a TCP listener using `socket2`, supporting optional Linux interface restriction
/// with zero `unsafe` code.
pub fn bind_tcp_listener(addr: SocketAddr, interface: Option<&str>) -> anyhow::Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    if let Some(iface) = interface {
        #[cfg(target_os = "linux")]
        sock.bind_device(Some(iface.as_bytes()))?;
        #[cfg(not(target_os = "linux"))]
        let _ = iface;
    }
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    sock.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// Runs the TLS 1.3 + HTTP/1.1 + WebSocket server loop with bounded concurrency and
/// slowloris header timeouts until `shutdown_rx` resolves.
pub async fn serve_tls(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    router: Router,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let acceptor = TlsAcceptor::from(tls_config);
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let (conn_stop_tx, conn_stop_rx) = tokio::sync::watch::channel(false);

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                let _ = conn_stop_tx.send(true);
                break;
            }
            accept_res = listener.accept() => {
                let (tcp_stream, peer_addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "TCP accept failed");
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    tracing::warn!("max concurrent connections reached; dropping incoming TCP");
                    drop(tcp_stream);
                    continue;
                };
                let acceptor = acceptor.clone();
                let router = router.clone();
                let mut stop_rx = conn_stop_rx.clone();
                let peer_ip = peer_addr.ip();

                tokio::spawn(async move {
                    let _permit = permit;
                    let tls_stream = match tokio::time::timeout(
                        Duration::from_secs(12),
                        acceptor.accept(tcp_stream),
                    )
                    .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(err)) => {
                            tracing::debug!(error = %err, "TLS handshake rejected");
                            return;
                        }
                        Err(_) => {
                            tracing::debug!("TLS handshake timed out");
                            return;
                        }
                    };

                    let client_fp = tls_stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certs| certs.first())
                        .map(|der| oc_crypto::sha256_digest_hex(der.as_ref()));

                    let io = TokioIo::new(tls_stream);
                    let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                        let mut router = router.clone();
                        let fp = client_fp.clone();
                        async move {
                            req.extensions_mut().insert(ClientCertFingerprint(fp));
                            req.extensions_mut().insert(PeerIp(peer_ip));
                            let req = req.map(axum::body::Body::new);
                            router.call(req).await
                        }
                    });

                    let conn_fut = http1::Builder::new()
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(15))
                        .serve_connection(io, service)
                        .with_upgrades();

                    tokio::select! {
                        res = conn_fut => {
                            if let Err(err) = res {
                                tracing::debug!(error = %err, "connection closed");
                            }
                        }
                        _ = stop_rx.changed() => {}
                    }
                });
            }
        }
    }
    Ok(())
}

/// Runs the loopback-only HTTP/1.1 + WebSocket listener for `--proxy-mode` behind a TLS 1.3
/// reverse proxy (`nginx` with Let's Encrypt on `:443`). Refuses non-loopback bind addresses!
pub async fn serve_proxy_http(
    listener: TcpListener,
    router: Router,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let local_ip = listener.local_addr()?.ip();
    if !local_ip.is_loopback() {
        anyhow::bail!(
            "--proxy-mode may ONLY bind a loopback address (127.0.0.1 or ::1), got {local_ip}"
        );
    }

    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let (conn_stop_tx, conn_stop_rx) = tokio::sync::watch::channel(false);

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                let _ = conn_stop_tx.send(true);
                break;
            }
            accept_res = listener.accept() => {
                let (tcp_stream, peer_addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "TCP accept failed");
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    tracing::warn!("max concurrent connections reached; dropping incoming TCP");
                    drop(tcp_stream);
                    continue;
                };
                let router = router.clone();
                let mut stop_rx = conn_stop_rx.clone();
                let peer_ip = peer_addr.ip();

                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(tcp_stream);
                    let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                        let mut router = router.clone();
                        async move {
                            req.extensions_mut().insert(ClientCertFingerprint(None));
                            req.extensions_mut().insert(PeerIp(peer_ip));
                            let req = req.map(axum::body::Body::new);
                            router.call(req).await
                        }
                    });

                    let conn_fut = http1::Builder::new()
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(15))
                        .serve_connection(io, service)
                        .with_upgrades();

                    tokio::select! {
                        res = conn_fut => {
                            if let Err(err) = res {
                                tracing::debug!(error = %err, "proxy connection closed");
                            }
                        }
                        _ = stop_rx.changed() => {}
                    }
                });
            }
        }
    }
    Ok(())
}

/// Spawns a periodic background task sweeping expired 30-day envelopes and old tombstones.
pub fn spawn_expiry_worker(store: Arc<MailboxStore>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            let s = Arc::clone(&store);
            let _ = tokio::task::spawn_blocking(move || s.run_expiry_sweep(now_unix())).await;
        }
    })
}

fn extract_client_ip(state: &AppState, headers: &HeaderMap, extensions: &Extensions) -> IpAddr {
    if state.proxy_mode
        && let Some(raw) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
        && let Ok(ip) = raw.trim().parse::<IpAddr>()
    {
        return ip;
    }
    extensions
        .get::<PeerIp>()
        .map(|p| p.0)
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    extensions: &Extensions,
) -> Result<AuthenticatedDevice, ServerError> {
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ServerError::Forbidden("invalid or revoked device credentials".into()))?;
    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| ServerError::Forbidden("invalid or revoked device credentials".into()))?
        .to_owned();

    let auth = if state.proxy_mode {
        let dev_str = headers
            .get(HTTP_AUTH_DEVICE_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ServerError::Forbidden("invalid or revoked device credentials".into()))?;
        let device_id: DeviceId = dev_str
            .parse()
            .map_err(|_| ServerError::Forbidden("invalid or revoked device credentials".into()))?;
        let ts_str = headers
            .get(HTTP_AUTH_TIMESTAMP_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ServerError::Forbidden("invalid or revoked device credentials".into()))?;
        let ts: i64 = ts_str
            .parse()
            .map_err(|_| ServerError::Forbidden("invalid or revoked device credentials".into()))?;
        let now = now_unix();
        if (now - ts).abs() > HTTP_AUTH_MAX_SKEW_SECS {
            return Err(ServerError::Forbidden(
                "request signature timestamp expired or skewed".into(),
            ));
        }
        let sig_b64 = headers
            .get(HTTP_AUTH_SIGNATURE_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ServerError::Forbidden("invalid or revoked device credentials".into()))?
            .to_owned();
        let meta = extensions
            .get::<RequestAuthMeta>()
            .ok_or_else(|| ServerError::Storage("missing request auth metadata".into()))?;
        let signed_bytes = canonical_http_auth_bytes(
            device_id,
            &meta.method,
            &meta.path_and_query,
            ts,
            &meta.body_sha256,
        );
        let store = Arc::clone(&state.store);
        tokio::task::spawn_blocking(move || {
            store.authenticate_device_proxy(&token, device_id, &signed_bytes, &sig_b64)
        })
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??
    } else {
        let cert_fp = extensions
            .get::<ClientCertFingerprint>()
            .and_then(|c| c.0.clone())
            .ok_or_else(|| ServerError::Forbidden("client TLS certificate required".into()))?;

        let store = Arc::clone(&state.store);
        tokio::task::spawn_blocking(move || store.authenticate_device(&token, &cert_fp))
            .await
            .map_err(|e| ServerError::Storage(e.to_string()))??
    };

    if !state.rate_limiter.check_device(auth.device_id) {
        return Err(ServerError::RateLimited(
            "device request rate limit exceeded; retry shortly".into(),
        ));
    }
    Ok(auth)
}

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true }))
}

async fn enroll_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, ServerError> {
    let client_ip = extract_client_ip(&state, &headers, &extensions);
    if !state.rate_limiter.check_enroll_ip(client_ip) {
        return Err(ServerError::RateLimited(
            "too many enrollment attempts from this IP; retry later".into(),
        ));
    }
    let req: EnrollClaimRequest = serde_json::from_slice(&body)
        .map_err(|e| ServerError::BadRequest(format!("invalid enrollment claim payload: {e}")))?;
    let store = Arc::clone(&state.store);
    let cert_pem = state.server_cert_pem.clone();
    let res = tokio::task::spawn_blocking(move || store.claim_enroll_code(&req, &cert_pem))
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(res))
}

async fn put_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Json(bundle): Json<PrekeyBundle>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let remaining_opks =
        tokio::task::spawn_blocking(move || store.put_prekey_bundle(&auth, &bundle))
            .await
            .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(json!({ "ok": true, "remaining_opks": remaining_opks })))
}

async fn put_roster(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Json(roster): Json<DeviceRoster>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let profile = roster.profile.clone();
    let roster_seq = roster.roster_seq;
    let store = Arc::clone(&state.store);
    let notify_devices =
        tokio::task::spawn_blocking(move || store.put_device_roster(&auth, &roster))
            .await
            .map_err(|e| ServerError::Storage(e.to_string()))??;

    state.hub.notify_devices(
        &notify_devices,
        ServerStreamEvent::RosterUpdated {
            profile,
            roster_seq,
        },
    );
    Ok(Json(json!({ "ok": true })))
}

async fn rotate_device_cert(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Json(req): Json<RotateCertRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || store.rotate_device_cert(&auth, &req))
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(res))
}

async fn revoke_own_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(device_raw): Path<String>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let target_device: DeviceId = device_raw
        .parse()
        .map_err(|_| ServerError::BadRequest("invalid device UUID".into()))?;
    let store = Arc::clone(&state.store);
    tokio::task::spawn_blocking(move || store.revoke_own_device(&auth, target_device))
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??;
    state.hub.disconnect_device(target_device);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
struct DevicesQuery {
    #[serde(default = "default_pop_opk")]
    pop_opk: u8,
}

fn default_pop_opk() -> u8 {
    1
}

async fn get_profile_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(profile_raw): Path<String>,
    Query(query): Query<DevicesQuery>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let target = ProfileName::parse(profile_raw)?;
    let pop_opk = query.pop_opk != 0;
    let store = Arc::clone(&state.store);
    let res =
        tokio::task::spawn_blocking(move || store.fetch_profile_devices(&auth, &target, pop_opk))
            .await
            .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(res))
}

async fn get_contacts(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || store.list_contacts(&auth.profile))
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(res))
}

async fn approve_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(peer_raw): Path<String>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let peer = ProfileName::parse(peer_raw)?;
    let store = Arc::clone(&state.store);
    let auth_profile = auth.profile.clone();
    let peer_clone = peer.clone();
    let (contacts, mutual_epoch, targets) =
        tokio::task::spawn_blocking(move || store.approve_contact(&auth_profile, &peer_clone))
            .await
            .map_err(|e| ServerError::Storage(e.to_string()))??;

    if let Some(epoch) = mutual_epoch {
        state.hub.notify_devices(
            &targets.own_devices,
            ServerStreamEvent::ContactUpdated {
                peer,
                epoch: Some(epoch),
            },
        );
        state.hub.notify_devices(
            &targets.peer_devices,
            ServerStreamEvent::ContactUpdated {
                peer: auth.profile,
                epoch: Some(epoch),
            },
        );
    }
    Ok(Json(contacts))
}

async fn remove_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(peer_raw): Path<String>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let peer = ProfileName::parse(peer_raw)?;
    let store = Arc::clone(&state.store);
    let auth_profile = auth.profile.clone();
    let peer_clone = peer.clone();
    let (contacts, targets) =
        tokio::task::spawn_blocking(move || store.remove_contact(&auth_profile, &peer_clone))
            .await
            .map_err(|e| ServerError::Storage(e.to_string()))??;

    state.hub.notify_devices(
        &targets.own_devices,
        ServerStreamEvent::ContactUpdated { peer, epoch: None },
    );
    state.hub.notify_devices(
        &targets.peer_devices,
        ServerStreamEvent::ContactUpdated {
            peer: auth.profile,
            epoch: None,
        },
    );
    Ok(Json(contacts))
}

async fn create_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Json(req): Json<InviteRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let queued = tokio::task::spawn_blocking(move || store.issue_invite(&auth.profile, &req.email))
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??;
    if queued {
        state.mail_wake.notify_one();
    }
    Ok(Json(json!({ "ok": true })))
}

async fn create_invite_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || store.issue_invite_code(&auth.profile))
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(res))
}

async fn accept_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Json(req): Json<AcceptInviteRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let own_profile = auth.profile.clone();
    let (res, targets) =
        tokio::task::spawn_blocking(move || store.redeem_invite(&auth.profile, &req.token))
            .await
            .map_err(|e| ServerError::Storage(e.to_string()))??;

    state.hub.notify_devices(
        &targets.own_devices,
        ServerStreamEvent::ContactUpdated {
            peer: res.peer.clone(),
            epoch: Some(res.epoch),
        },
    );
    state.hub.notify_devices(
        &targets.peer_devices,
        ServerStreamEvent::ContactUpdated {
            peer: own_profile,
            epoch: Some(res.epoch),
        },
    );
    Ok(Json(res))
}

async fn list_conversations(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || store.list_conversations(&auth.profile))
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(json!({ "conversations": res })))
}

async fn create_group_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Json(roster): Json<GroupRoster>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let actor = auth.profile.clone();
    let store = Arc::clone(&state.store);
    let (summary, notify_devices) =
        tokio::task::spawn_blocking(move || store.create_group_conversation(&auth, &roster))
            .await
            .map_err(|e| ServerError::Storage(e.to_string()))??;

    state.hub.notify_devices(
        &notify_devices,
        ServerStreamEvent::ContactUpdated {
            peer: actor,
            epoch: Some(summary.epoch),
        },
    );
    Ok(Json(summary))
}

async fn update_group_roster(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(id_raw): Path<String>,
    Json(roster): Json<GroupRoster>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let cid = id_raw
        .parse::<ConversationId>()
        .map_err(|_| ServerError::BadRequest("invalid conversation UUID".into()))?;
    if roster.group_id != cid {
        return Err(ServerError::BadRequest(
            "group_id in body must match URL path".into(),
        ));
    }
    let actor = auth.profile.clone();
    let store = Arc::clone(&state.store);
    let (summary, notify_devices) =
        tokio::task::spawn_blocking(move || store.update_group_roster(&auth, &roster))
            .await
            .map_err(|e| ServerError::Storage(e.to_string()))??;

    state.hub.notify_devices(
        &notify_devices,
        ServerStreamEvent::ContactUpdated {
            peer: actor,
            epoch: Some(summary.epoch),
        },
    );
    Ok(Json(summary))
}

async fn list_permits(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let permits = tokio::task::spawn_blocking(move || store.list_media_permits(&auth.profile))
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(permits))
}

async fn grant_permit(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(sender_raw): Path<String>,
    Json(req): Json<GrantPermitRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let sender = ProfileName::parse(sender_raw)?;
    let auth_clone = auth.clone();
    let sender_clone = sender.clone();
    let store = Arc::clone(&state.store);
    let (permit, targets) = tokio::task::spawn_blocking(move || {
        store.grant_media_permit_by_device(&auth_clone, &sender_clone, &req)
    })
    .await
    .map_err(|e| ServerError::Storage(e.to_string()))??;

    let ev = ServerStreamEvent::PermitUpdated {
        grantor: auth.profile,
        sender,
        permit_id: Some(permit.permit_id),
    };
    state.hub.notify_devices(&targets.own_devices, ev.clone());
    state.hub.notify_devices(&targets.peer_devices, ev);
    Ok(Json(permit))
}

async fn revoke_permit(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(sender_raw): Path<String>,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let sender = ProfileName::parse(sender_raw)?;
    let parsed_req: Option<oc_proto::RevokePermitRequest> = if body.is_empty() {
        None
    } else {
        Some(
            serde_json::from_slice(&body)
                .map_err(|e| ServerError::BadRequest(format!("invalid revoke payload: {e}")))?,
        )
    };
    let auth_clone = auth.clone();
    let sender_clone = sender.clone();
    let store = Arc::clone(&state.store);
    let targets = tokio::task::spawn_blocking(move || {
        store.revoke_media_permit_by_device(&auth_clone, &sender_clone, parsed_req.as_ref())
    })
    .await
    .map_err(|e| ServerError::Storage(e.to_string()))??;

    let ev = ServerStreamEvent::PermitUpdated {
        grantor: auth.profile,
        sender,
        permit_id: None,
    };
    state.hub.notify_devices(&targets.own_devices, ev.clone());
    state.hub.notify_devices(&targets.peer_devices, ev);
    Ok(Json(json!({ "ok": true })))
}

async fn put_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(blob_raw): Path<String>,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let blob_id: BlobId = blob_raw
        .parse()
        .map_err(|_| ServerError::BadRequest("invalid blob UUID".into()))?;
    let permit_raw = headers
        .get(HTTP_MEDIA_PERMIT_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ServerError::Forbidden("missing X-OC-Permit header".into()))?;
    let permit_id: PermitId = permit_raw
        .parse()
        .map_err(|_| ServerError::BadRequest("invalid X-OC-Permit UUID".into()))?;

    let store = Arc::clone(&state.store);
    let hub_check = Arc::clone(&state.hub);
    let res = tokio::task::spawn_blocking(move || {
        store.put_media_blob_with_presence(&auth, blob_id, permit_id, &body, move |devs| {
            hub_check.is_any_device_online(devs)
        })
    })
    .await
    .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(res))
}

async fn get_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path(blob_raw): Path<String>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let blob_id: BlobId = blob_raw
        .parse()
        .map_err(|_| ServerError::BadRequest("invalid blob UUID".into()))?;
    let store = Arc::clone(&state.store);
    let bytes = tokio::task::spawn_blocking(move || store.get_media_blob(&auth, blob_id))
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
        bytes,
    ))
}

async fn post_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Json(req): Json<SendMessageRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let hub_check = Arc::clone(&state.hub);
    let effect = tokio::task::spawn_blocking(move || {
        store.accept_message_with_presence(&auth, &req, move |devs| {
            hub_check.is_any_device_online(devs)
        })
    })
    .await
    .map_err(|e| ServerError::Storage(e.to_string()))??;

    for (target_device, envelope) in effect.envelopes_to_push {
        state.hub.notify_device(
            target_device,
            ServerStreamEvent::Envelope {
                envelope: Box::new(envelope),
            },
        );
    }
    Ok(Json(effect.response))
}

#[derive(Debug, Deserialize)]
struct InboxQuery {
    #[serde(default)]
    after: i64,
    #[serde(default = "default_inbox_limit")]
    limit: i64,
}

fn default_inbox_limit() -> i64 {
    50
}

async fn get_inbox(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Query(query): Query<InboxQuery>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let messages =
        tokio::task::spawn_blocking(move || store.fetch_inbox(&auth, query.after, query.limit))
            .await
            .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(InboxResponse { messages }))
}

async fn ack_delivery(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path((sender_raw, id_raw)): Path<(String, String)>,
) -> Result<impl IntoResponse, ServerError> {
    handle_delivery_update(state, headers, extensions, sender_raw, id_raw, false).await
}

async fn reject_delivery(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Path((sender_raw, id_raw)): Path<(String, String)>,
) -> Result<impl IntoResponse, ServerError> {
    handle_delivery_update(state, headers, extensions, sender_raw, id_raw, true).await
}

async fn handle_delivery_update(
    state: AppState,
    headers: HeaderMap,
    extensions: Extensions,
    sender_raw: String,
    id_raw: String,
    is_reject: bool,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let sender = sender_raw
        .parse::<DeviceId>()
        .map_err(|_| ServerError::BadRequest("invalid sender UUID".into()))?;
    let mid = id_raw
        .parse::<MessageId>()
        .map_err(|_| ServerError::BadRequest("invalid message UUID".into()))?;
    let store = Arc::clone(&state.store);
    let effect = tokio::task::spawn_blocking(move || {
        store.ack_or_reject_delivery(&auth, sender, mid, is_reject)
    })
    .await
    .map_err(|e| ServerError::Storage(e.to_string()))??;

    if effect.cancelled {
        return Ok(Json(json!({ "cancelled": true })));
    }
    if let (Some(sender_dev), Some(status)) = (effect.sender_device, effect.new_receipt_status) {
        state
            .hub
            .notify_device(sender_dev, ServerStreamEvent::Receipt { id: mid, status });
    }
    Ok(Json(json!({ "ok": true })))
}

async fn post_receipts(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Json(req): Json<ReceiptsRequest>,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let store = Arc::clone(&state.store);
    let receipts = tokio::task::spawn_blocking(move || store.get_receipts(&auth, &req.ids))
        .await
        .map_err(|e| ServerError::Storage(e.to_string()))??;
    Ok(Json(ReceiptsResponse { receipts }))
}

async fn ws_stream(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, ServerError> {
    let auth = authenticate(&state, &headers, &extensions).await?;
    let hub = Arc::clone(&state.hub);
    let store = Arc::clone(&state.store);
    Ok(ws.on_upgrade(move |socket| run_ws_connection(socket, auth.device_id, hub, store)))
}

async fn run_ws_connection(
    socket: WebSocket,
    device_id: DeviceId,
    hub: Arc<StreamHub>,
    store: Arc<MailboxStore>,
) {
    let (conn_id, mut rx) = hub.subscribe(device_id);
    let (mut sink, mut stream) = socket.split();
    let keepalive = Duration::from_secs(30);
    let mut ping_interval =
        tokio::time::interval_at(tokio::time::Instant::now() + keepalive, keepalive);
    let mut awaiting_pong = false;

    loop {
        tokio::select! {
            maybe_event = rx.recv() => {
                let Some(event) = maybe_event else { break; };
                let Ok(text) = serde_json::to_string(&event) else { continue; };
                if sink.send(WsMessage::Text(text.into())).await.is_err() {
                    break;
                }
            }
            _ = ping_interval.tick() => {
                if awaiting_pong {
                    tracing::debug!(%device_id, "WS peer missed pong; closing stale socket");
                    break;
                }
                // Check live SQLite active status so out-of-process `revoke` disconnects promptly.
                let s = Arc::clone(&store);
                let active = tokio::task::spawn_blocking(move || s.is_device_active(device_id))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(false);
                if !active {
                    let _ = sink.send(WsMessage::Close(None)).await;
                    break;
                }
                awaiting_pong = true;
                if sink.send(WsMessage::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(WsMessage::Pong(_))) => {
                        awaiting_pong = false;
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        if sink.send(WsMessage::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }

    hub.unsubscribe(device_id, conn_id);
}
