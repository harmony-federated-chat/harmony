// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The SCIM error response (RFC 7644 section 3.12).

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::error::ApiError;

/// Media type of SCIM bodies.
pub const SCIM_JSON: &str = "application/scim+json";

/// An error rendered as a SCIM error document.
#[derive(Debug, Clone)]
pub struct ScimError {
    /// The HTTP status.
    pub status: StatusCode,
    /// The SCIM `scimType`, such as `uniqueness`.
    pub scim_type: Option<&'static str>,
    /// A human-readable explanation. Never contains internals.
    pub detail: String,
    www_authenticate: bool,
}

impl ScimError {
    /// Creates an error.
    pub fn new(
        status: StatusCode,
        scim_type: Option<&'static str>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status,
            scim_type,
            detail: detail.into(),
            www_authenticate: false,
        }
    }

    /// 400 with a `scimType`.
    pub fn bad(scim_type: &'static str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some(scim_type), detail)
    }

    /// 404.
    #[must_use]
    pub fn not_found(what: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, None, format!("{what} not found"))
    }

    /// 409 `uniqueness`.
    pub fn uniqueness(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, Some("uniqueness"), detail)
    }

    /// 401, asking for a bearer token.
    #[must_use]
    pub fn unauthorized() -> Self {
        let mut err = Self::new(
            StatusCode::UNAUTHORIZED,
            None,
            "a valid bearer token is required",
        );
        err.www_authenticate = true;
        err
    }
}

impl From<sqlx::Error> for ScimError {
    fn from(err: sqlx::Error) -> Self {
        let api = ApiError::from(err);
        let detail = if api.code().status().is_server_error() {
            "the service could not complete the request"
        } else {
            "the request could not be completed"
        };
        Self::new(api.code().status(), None, detail)
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let mut body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status": self.status.as_u16().to_string(),
            "detail": self.detail,
        });
        if let Some(kind) = self.scim_type {
            body["scimType"] = kind.into();
        }
        let mut response = (self.status, body.to_string()).into_response();
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(SCIM_JSON));
        if self.www_authenticate {
            headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}
