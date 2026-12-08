use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use oc_proto::StaleDevicesError;
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("stale target device list")]
    StaleDevices(StaleDevicesError),

    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("rate limit exceeded: {0}")]
    RateLimited(String),

    #[error("storage unavailable: {0}")]
    Storage(String),
}

impl From<rusqlite::Error> for ServerError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<oc_proto::ProtoError> for ServerError {
    fn from(err: oc_proto::ProtoError) -> Self {
        Self::BadRequest(err.to_string())
    }
}

impl From<oc_crypto::CryptoError> for ServerError {
    fn from(err: oc_crypto::CryptoError) -> Self {
        Self::BadRequest(err.to_string())
    }
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        match self {
            Self::StaleDevices(payload) => (StatusCode::CONFLICT, Json(payload)).into_response(),
            Self::BadRequest(msg) => {
                (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
            }
            Self::Forbidden(msg) => {
                (StatusCode::FORBIDDEN, Json(json!({ "error": msg }))).into_response()
            }
            Self::NotFound(msg) => {
                (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))).into_response()
            }
            Self::Conflict(msg) => {
                (StatusCode::CONFLICT, Json(json!({ "error": msg }))).into_response()
            }
            Self::PayloadTooLarge(msg) => {
                (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({ "error": msg }))).into_response()
            }
            Self::RateLimited(msg) => {
                (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": msg }))).into_response()
            }
            Self::Storage(msg) => {
                tracing::error!(error = %msg, "mailbox storage error");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "error": "mailbox storage unavailable" })),
                )
                    .into_response()
            }
        }
    }
}
