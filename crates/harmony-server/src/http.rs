// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! HTTP conventions (§5.4-5.6): request context, error normalisation,
//! zstd compression, body limit and timeout.

use std::{pin::Pin, time::Duration};

use axum::{
    Router,
    body::{Body, Bytes, HttpBody},
    extract::{DefaultBodyLimit, Request, State},
    http::{Extensions, HeaderMap, HeaderValue, Method, StatusCode, Version, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use tower::ServiceBuilder;
use tower_http::{
    compression::{
        CompressionLayer,
        predicate::{DefaultPredicate, Predicate},
    },
    decompression::RequestDecompressionLayer,
    limit::RequestBodyLimitLayer,
};

use crate::{
    Config,
    capabilities::CORE_BASE_PATH,
    error::{ApiError, ErrorCode},
    telemetry,
};

/// Why the body of an upload could not be read.
pub(crate) enum BodyError {
    /// It is longer than the route's limit.
    TooLarge,
    /// It broke off or does not decompress.
    Broken,
}

impl From<BodyError> for ApiError {
    fn from(err: BodyError) -> Self {
        match err {
            BodyError::TooLarge => Self::new(ErrorCode::PayloadTooLarge),
            BodyError::Broken => {
                Self::new(ErrorCode::BadRequest).detail("the body could not be read")
            }
        }
    }
}

/// The next piece of an upload, or `None` at its end. `read` counts the bytes so far; more than
/// `limit` of them (after decompression) is an error.
///
/// The upload routes take [`Body`] and read it with this or [`read_body`] only after they have
/// checked the caller, so that nobody else can make the server hold a large body.
pub(crate) async fn next_chunk(
    body: &mut Body,
    read: &mut u64,
    limit: u64,
) -> Result<Option<Bytes>, BodyError> {
    loop {
        let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
        else {
            return Ok(None);
        };
        // Anything but data (trailers) is skipped.
        if let Ok(data) = frame.map_err(|_| BodyError::Broken)?.into_data() {
            *read = read.saturating_add(data.len() as u64);
            if *read > limit {
                return Err(BodyError::TooLarge);
            }
            return Ok(Some(data));
        }
    }
}

/// The whole body, of at most `limit` bytes. See [`next_chunk`].
pub(crate) async fn read_body(mut body: Body, limit: usize) -> Result<Bytes, BodyError> {
    let limit = limit as u64;
    // A declared length over the limit needs no reading.
    if body.size_hint().lower() > limit {
        return Err(BodyError::TooLarge);
    }
    let (mut all, mut read) = (Vec::new(), 0);
    while let Some(chunk) = next_chunk(&mut body, &mut read, limit).await? {
        all.extend_from_slice(&chunk);
    }
    Ok(all.into())
}

/// An export archive is gzip already, and a second layer of compression would only serve to make
/// a small request large. Runs before the decompression, which removes the header.
async fn plain_import(request: Request, next: Next) -> Response {
    let encoded = request
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| v != HeaderValue::from_static("identity"));
    if encoded && request.uri().path().strip_prefix(CORE_BASE_PATH) == Some("/import") {
        return ApiError::new(ErrorCode::UnsupportedMediaType)
            .detail("send the archive without Content-Encoding")
            .into_response();
    }
    next.run(request).await
}

/// In a response's extensions: it is sent as it is, not compressed.
#[derive(Clone, Copy)]
pub(crate) struct NoCompression;

/// The slowest connection an attachment upload is waited for, in bytes per second.
const SLOWEST_UPLOAD: u64 = 32 * 1024;
/// And the longest one is waited for: below the hour a slot lives, after which it is swept.
const LONGEST_UPLOAD: Duration = Duration::from_mins(50);

/// How long a request may take: `request_timeout`, and for the upload of an attachment (which
/// arrives while the handler runs) also the time the largest one needs on a slow line.
fn time_for(
    method: &Method,
    path: &str,
    request_timeout: Duration,
    max_attachment_bytes: u64,
) -> Duration {
    let upload = *method == Method::PUT
        && path.ends_with("/content")
        && path
            .strip_prefix(crate::chat::BASE_PATH)
            .is_some_and(|p| p.starts_with("/attachments/"));
    if upload {
        let slow = Duration::from_secs(max_attachment_bytes / SLOWEST_UPLOAD);
        request_timeout.saturating_add(slow).min(LONGEST_UPLOAD)
    } else {
        request_timeout
    }
}

async fn time_limit(
    State((request_timeout, max_attachment_bytes)): State<(Duration, u64)>,
    request: Request,
    next: Next,
) -> Response {
    let time = time_for(
        request.method(),
        request.uri().path(),
        request_timeout,
        max_attachment_bytes,
    );
    match tokio::time::timeout(time, next.run(request)).await {
        Ok(response) => response,
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
}

/// Wraps the router in the shared HTTP layers. From outside to inside:
/// request ID and logging, response compression (zstd is offered, plain
/// responses stay available), error normalisation, timeout, request
/// decompression, and the body limit. The limit sits inside decompression, so
/// it counts decompressed bytes.
pub fn apply(router: Router, config: &Config) -> Router {
    // The extractor-level limit is the configured one; the hard limit below is larger so that
    // the upload routes, which read the body themselves up to their own limit (see `next_chunk`),
    // and MLS commits (hybrid ML-KEM trees are large) can take bigger bodies.
    let hard_limit = config
        .max_body_bytes
        .max(
            usize::try_from(config.chat.max_attachment_bytes)
                .unwrap_or(usize::MAX)
                .saturating_add(1024),
        )
        .max(crate::chat::COMMIT_BODY_LIMIT)
        .max(config.migration.import_max_bytes.saturating_add(1024))
        .max(config.migration.rawr_max_bytes.saturating_add(1024));
    router
        .layer(DefaultBodyLimit::max(config.max_body_bytes))
        .layer(
            ServiceBuilder::new()
                .layer(middleware::from_fn(telemetry::request_context))
                .layer(
                    CompressionLayer::new().compress_when(DefaultPredicate::new().and(
                        |_: StatusCode, _: Version, _: &HeaderMap, extensions: &Extensions| {
                            extensions.get::<NoCompression>().is_none()
                        },
                    )),
                )
                .layer(middleware::from_fn(problem_for_protocol_errors))
                .layer(middleware::from_fn_with_state(
                    (config.request_timeout, config.chat.max_attachment_bytes),
                    time_limit,
                ))
                .layer(middleware::from_fn(plain_import))
                .layer(RequestDecompressionLayer::new())
                .layer(RequestBodyLimitLayer::new(hard_limit)),
        )
        .layer(middleware::from_fn(browser_cors))
}

/// CORS for every protocol route (`/.p2/` and `/.well-known/`), so that a web app served from one
/// server can call the others directly (DMs, profiles, read states, push, account moves). The
/// routes take a bearer token in a header, never a cookie, so any origin may call them and
/// credentials stay off. The spec has no allowed-origins policy. Operational and static routes
/// are not opened. The protocol routes also say `nosniff`: they serve files that users supply,
/// on the origin of the web client.
async fn browser_cors(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if !(path.starts_with("/.p2/") || path.starts_with("/.well-known/")) {
        return next.run(request).await;
    }
    let mut response = if request.method() == axum::http::Method::OPTIONS {
        let requested = request
            .headers()
            .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
            .cloned();
        let mut preflight = StatusCode::NO_CONTENT.into_response();
        let h = preflight.headers_mut();
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            requested.unwrap_or(HeaderValue::from_static("authorization, content-type")),
        );
        h.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        preflight
    } else {
        next.run(request).await
    };
    let h = response.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("*"),
    );
    response
}

/// Turns the bare error responses of axum and the tower layers (404, 405, 408,
/// 413, ...) into problem documents on protocol paths, so clients see one
/// error format. Operational and static routes keep their plain responses.
async fn problem_for_protocol_errors(request: Request, next: Next) -> Response {
    let protocol = {
        let path = request.uri().path();
        path.starts_with("/.p2/") || path.starts_with("/.well-known/")
    };
    let response = next.run(request).await;
    if !protocol || !(response.status().is_client_error() || response.status().is_server_error()) {
        return response;
    }
    let is_problem = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| {
            v == HeaderValue::from_static("application/problem+json")
                || v == HeaderValue::from_static("application/scim+json")
                // The sensitive action challenge (core 6.6.1) has a body shape
                // the spec fixes, so it is sent as plain JSON.
                || v == HeaderValue::from_static("application/json")
                // A page for a browser (the identity provider's addresses).
                || v.as_bytes().starts_with(b"text/html")
        });
    let Some(code) = ErrorCode::from_status(response.status()).filter(|_| !is_problem) else {
        return response;
    };
    let mut replacement = ApiError::new(code).into_response();
    // Keep headers such as Allow.
    for (name, value) in response.headers() {
        if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH {
            replacement
                .headers_mut()
                .append(name.clone(), value.clone());
        }
    }
    replacement
}

#[cfg(test)]
mod timeout_tests {
    use super::*;

    #[test]
    fn an_upload_of_an_attachment_has_longer_than_other_requests() {
        let short = Duration::from_secs(30);
        let time = |method: Method, path: &str| time_for(&method, path, short, 50 << 20);
        let upload = "/.p2/harmony-chat/v0/attachments/01ABC/content";
        assert_eq!(time(Method::PUT, upload), short + Duration::from_secs(1600));
        assert_eq!(time(Method::GET, upload), short);
        assert_eq!(time(Method::PUT, "/.p2/harmony-chat/v0/channels/x"), short);
        // A slot lives an hour: an upload that outlived it would be thrown away.
        let huge = time_for(&Method::PUT, upload, short, 1 << 40);
        assert_eq!(huge, Duration::from_mins(50));
    }
}
