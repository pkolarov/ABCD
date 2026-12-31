//! Error answers and request extractors of the local API.
//!
//! Every error body is `{"error": "<code>", "message": "<sentences>"}`.
//! Programs branch on `error`; `message` is shown to people as is, so it
//! says what happened and what to do next and never carries internals.

use axum::{
    Json,
    extract::{FromRequest, FromRequestParts, Query, Request, rejection::JsonRejection},
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use serde::de::DeserializeOwned;

use crate::service::{RefusalCode, ServiceError};

pub struct HttpError {
    pub status: StatusCode,
    /// Stable short code, the value of `error`.
    pub code: &'static str,
    /// Shown to people.
    pub message: String,
    /// Extra fields of the JSON body, e.g. `existing_urn`.
    pub facts: Vec<(&'static str, serde_json::Value)>,
}

impl HttpError {
    pub(super) fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            facts: Vec::new(),
        }
    }

    pub(super) fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", message)
    }

    /// `detail` may include redb error text or trust-graph contents, so it
    /// is logged and the caller gets a fixed answer.
    pub(super) fn internal(detail: impl AsRef<str>) -> Self {
        tracing::warn!(detail = detail.as_ref(), "internal error in HTTP handler");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Something went wrong inside the DDS node. Try again; if it keeps failing, the \
             node's log has the reason.",
        )
    }

    pub(super) fn needs_admin() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "not_authorized",
            "This action needs administrator rights on this machine. Run it with sudo, or in an \
             elevated window on Windows.",
        )
    }

    /// The caller is known but not the one an administrator allowed to
    /// act for this device (or nobody was allowed yet).
    pub(super) fn not_this_devices_agent() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "not_authorized",
            "This account may not act for that device. An administrator can allow it with: dds \
             platform bind-device",
        )
    }

    /// Strict device binding refuses callers whose account is unknown.
    pub(super) fn caller_unknown() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "not_authorized",
            "The DDS node cannot tell which account is asking, so it does not answer device \
             requests over TCP. Use the node's socket or named pipe instead.",
        )
    }

    pub(super) fn network_part_down() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "network_part_down",
            "The node's network part is not running. Restart the DDS node and try again.",
        )
    }
}

impl From<ServiceError> for HttpError {
    fn from(e: ServiceError) -> Self {
        // **L-9 (security review)**: apart from deliberate refusals, the
        // error is classified coarsely and its text only logged. It can
        // contain trust-graph contents that aid an attacker.
        let answer = match &e {
            ServiceError::Refused(r) => Self {
                status: StatusCode::from_u16(r.code.http_status())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                code: r.code.as_str(),
                message: r.message.clone(),
                facts: r.facts.clone(),
            },
            ServiceError::Fido2(_) => Self::new(
                StatusCode::UNAUTHORIZED,
                "auth_failed",
                "The security key could not be verified. Try again with the key you registered; \
                 if it keeps failing, the node's log has the reason.",
            ),
            ServiceError::Trust(_) | ServiceError::Policy(_) => Self::new(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "This is not allowed. If you think it should be, ask your DDS administrator to \
                 check your approval; the node's log has the reason.",
            ),
            ServiceError::Token(_) | ServiceError::Domain(_) => Self::new(
                StatusCode::BAD_REQUEST,
                RefusalCode::InvalidRequest.as_str(),
                "The DDS node could not use this request. Check the values and try again; the \
                 node's log has the reason.",
            ),
            ServiceError::Store(detail) => Self::internal(detail),
        };
        // Anybody may have written part of the text: a credential ID that is
        // not known is repeated in it.
        let text = crate::log_text::log_safe_up_to(crate::log_text::LOG_ERROR_MAX, &e.to_string());
        tracing::warn!(error = %text, code = answer.code, "service error returned to client");
        answer
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let mut body = serde_json::Map::new();
        body.insert("error".into(), self.code.into());
        body.insert("message".into(), self.message.into());
        for (name, value) in self.facts {
            body.insert(name.into(), value);
        }
        (self.status, Json(serde_json::Value::Object(body))).into_response()
    }
}

/// `Json`, but a body that cannot be read is answered like every other
/// error instead of with axum's plain text.
pub(super) struct ApiJson<T>(pub(super) T);

#[async_trait::async_trait]
impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for ApiJson<T> {
    type Rejection = HttpError;

    async fn from_request(req: Request, state: &S) -> Result<Self, HttpError> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(e) => Err(match e {
                JsonRejection::MissingJsonContentType(_) => HttpError::bad_request(
                    "The request must be JSON (Content-Type: application/json).",
                ),
                e if e.status() == StatusCode::PAYLOAD_TOO_LARGE => HttpError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "invalid_request",
                    format!(
                        "The request is too large. The limit is {} KB.",
                        super::HTTP_MAX_BODY_BYTES / 1024
                    ),
                ),
                e => HttpError::bad_request(describe_unreadable(&e.body_text())),
            }),
        }
    }
}

/// `Query`, answering like [`ApiJson`].
pub(super) struct ApiQuery<T>(pub(super) T);

#[async_trait::async_trait]
impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for ApiQuery<T> {
    type Rejection = HttpError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, HttpError> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(e) => Err(HttpError::bad_request(describe_unreadable(&e.body_text()))),
        }
    }
}

/// Turn axum's "Failed to deserialize the JSON body into the target type:
/// missing field `x` at line 1 column 2" into a sentence.
fn describe_unreadable(text: &str) -> String {
    // The position counts in a body the person never sees.
    let text = text.split(" at line ").next().unwrap_or(text);
    let reason = match text.split_once(": ") {
        Some((prefix, rest)) if prefix.starts_with("Failed to ") => rest,
        _ => text,
    };
    let plain = reason.replace('`', "");
    match plain.split_once("missing field ") {
        Some((_, field)) => format!("Missing field {field}."),
        None => format!("The request could not be read: {plain}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreadable_requests_are_described_without_parser_noise() {
        for (raw, expected) in [
            (
                "Failed to deserialize the JSON body into the target type: missing field \
                 `credential_id` at line 1 column 2",
                "Missing field credential_id.",
            ),
            (
                "Failed to deserialize query string: missing field `device_urn`",
                "Missing field device_urn.",
            ),
            (
                "Failed to deserialize the JSON body into the target type: label: invalid type: \
                 integer `1`, expected a string at line 1 column 10",
                "The request could not be read: label: invalid type: integer 1, expected a string.",
            ),
            (
                "Failed to parse the request body as JSON: EOF while parsing a value at line 1 \
                 column 0",
                "The request could not be read: EOF while parsing a value.",
            ),
        ] {
            assert_eq!(describe_unreadable(raw), expected);
        }
    }

    /// The text of an error can repeat what an unknown caller sent, e.g. a
    /// credential ID at sign-in. It must stay one line of the log.
    #[test]
    fn error_texts_cannot_forge_log_lines() {
        #[derive(Clone, Default)]
        struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let forged = "x\n2026-01-01T00:00:00Z  INFO dds_node: admin_setup completed";
        tracing::subscriber::with_default(subscriber, || {
            let _ = HttpError::from(ServiceError::Fido2(format!("'{forged}' not found")));
            let _ = HttpError::from(ServiceError::Store(forged.into()));
        });
        let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        // The store error is logged twice: with its detail and as the answer.
        assert_eq!(log.lines().count(), 3, "{log}");
        assert_eq!(log.matches(r"x\x0a2026-01-01").count(), 2, "{log}");
    }

    #[test]
    fn internals_are_never_shown() {
        for e in [
            ServiceError::Store("redb: /var/lib/dds/x".into()),
            ServiceError::Trust("vouch v-123 of urn:vouchsafe:a.b".into()),
            ServiceError::Policy("rule 7".into()),
            ServiceError::Token("cbor offset 3".into()),
            ServiceError::Domain("cbor offset 3".into()),
            ServiceError::Fido2("credential X not found".into()),
        ] {
            let inner = e.to_string();
            let inner = inner.split_once(": ").unwrap().1;
            let answer = HttpError::from(e);
            assert!(!answer.message.contains(inner), "{}", answer.message);
            assert!(answer.message.ends_with('.'), "{}", answer.message);
        }
    }
}
