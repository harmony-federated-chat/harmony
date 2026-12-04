// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Private key backups (core §9.8), under `/.p2/core/v1/session/keymaterial`. The server stores
//! what the client encrypted and has no means to read it.
//!
//! - `POST   /session/keymaterial`: upload backups, one per ID-Cert serial (replaces).
//! - `GET    /session/keymaterial[?serials=1,2]`: download them; 204 if there are none.
//! - `DELETE /session/keymaterial?serials=1,2`: delete them (sensitive action, §6.6).
//! - `GET    /session/keymaterial/size`: public; the largest upload, in `X-MAX-PAYLOAD-SIZE`.

use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use harmony_core::{certs::Serial, services::KeyBackup};

use super::services::{caller, sensitive};
use crate::{
    AppState,
    capabilities::{CORE_BASE_PATH, Capabilities, Endpoint},
    error::{ApiError, ApiJson, ErrorCode, FieldError},
    repo::KeyBackupRepo,
};

/// The most key data (the summed `keyData` of an upload), in bytes.
pub const MAX_PAYLOAD: usize = 16 * 1024;
/// The most entries in an upload.
const MAX_ENTRIES: usize = 64;
/// The most serials in a query.
const MAX_SERIALS: usize = 256;

pub fn register(capabilities: &mut Capabilities) {
    for (method, path) in [
        (Method::POST, "/session/keymaterial"),
        (Method::GET, "/session/keymaterial"),
        (Method::DELETE, "/session/keymaterial"),
        (Method::GET, "/session/keymaterial/size"),
    ] {
        capabilities.register_endpoint(Endpoint::new(&method, format!("{CORE_BASE_PATH}{path}")));
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/session/keymaterial",
            get(download).post(upload).delete(delete),
        )
        .route("/session/keymaterial/size", get(size))
}

fn invalid(field: &str, why: impl std::fmt::Display) -> ApiError {
    ApiError::validation(vec![FieldError::new(field, why.to_string())])
}

/// A serial as the database stores it.
fn db_serial(serial: u64) -> Option<i64> {
    i64::try_from(serial).ok()
}

/// `serials=1,2,3`, as database numbers. `None` if the parameter is absent.
fn serials(query: &HashMap<String, String>) -> Result<Option<Vec<i64>>, ApiError> {
    let Some(raw) = query.get("serials") else {
        return Ok(None);
    };
    let list: Vec<i64> = raw
        .split(',')
        .map(|s| {
            s.parse::<u64>()
                .ok()
                .and_then(db_serial)
                .ok_or_else(|| invalid("serials", "must be a comma-separated list of numbers"))
        })
        .collect::<Result<_, _>>()?;
    if list.len() > MAX_SERIALS {
        return Err(invalid("serials", "too many serial numbers"));
    }
    Ok(Some(list))
}

async fn size() -> Response {
    let mut response = StatusCode::OK.into_response();
    response.headers_mut().insert(
        "x-max-payload-size",
        HeaderValue::from_str(&MAX_PAYLOAD.to_string()).unwrap_or(HeaderValue::from_static("0")),
    );
    response
}

async fn upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(entries): ApiJson<Vec<KeyBackup>>,
) -> Result<StatusCode, ApiError> {
    let (fid, _) = caller(&state, &headers).await?;
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(invalid(
            "body",
            format!("must have 1 to {MAX_ENTRIES} entries"),
        ));
    }
    let mut payload = 0usize;
    let mut checked = Vec::with_capacity(entries.len());
    for entry in &entries {
        entry.validate().map_err(|e| invalid("keymaterial", e))?;
        payload += entry.key_data.len();
        checked.push((
            entry.serial().map_err(|e| invalid("serialNumber", e))?,
            entry,
        ));
    }
    if payload > MAX_PAYLOAD {
        return Err(ApiError::new(ErrorCode::PayloadTooLarge).detail(format!(
            "at most {MAX_PAYLOAD} bytes of key data per upload"
        )));
    }
    // Every backup belongs to an ID-Cert of this actor.
    let certs = state.actor_certs();
    let mut rows = Vec::with_capacity(checked.len());
    for (serial, entry) in checked {
        let owned = match (db_serial(serial), Serial::try_from(serial)) {
            (Some(db), Ok(serial)) => certs
                .by_serial(&serial)
                .await?
                .filter(|(owner, _, _)| *owner == fid)
                .map(|_| db),
            _ => None,
        };
        let Some(db) = owned else {
            return Err(invalid(
                "serialNumber",
                format!("{serial} is not the serial of one of your ID-Certs"),
            ));
        };
        rows.push((db, entry));
    }
    if !KeyBackupRepo::new(state.pool.clone())
        .put(&fid.to_string(), &rows)
        .await?
    {
        return Err(ApiError::new(ErrorCode::Conflict).detail("too many key backups stored"));
    }
    Ok(StatusCode::CREATED)
}

async fn download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let (fid, _) = caller(&state, &headers).await?;
    let wanted = serials(&query)?;
    let found = KeyBackupRepo::new(state.pool.clone())
        .get(&fid.to_string(), wanted.as_deref())
        .await?;
    Ok(if found.is_empty() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        Json(found).into_response()
    })
}

async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let (fid, session) = caller(&state, &headers).await?;
    let wanted = serials(&query)?.ok_or_else(|| invalid("serials", "is required"))?;
    sensitive(&state, &headers, &fid, &session).await?;
    KeyBackupRepo::new(state.pool.clone())
        .delete(&fid.to_string(), &wanted)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
