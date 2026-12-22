// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The SCIM 2.0 service provider (core 6.2): the identity provider pushes
//! users and groups here, and this is the only way local actor accounts are
//! created, changed and removed. Mounted at [`crate::idp::SCIM_BASE_PATH`],
//! behind the bearer token that `idp_config` holds.
//!
//! - A `userName` becomes the FID localpart (lowercased, validated with
//!   `harmony-core`); a clash is `409 uniqueness`.
//! - `active: false` deactivates an account. `DELETE` tombstones it, so its
//!   FID and `externalId` are never reused. See `docs/spec-notes.md`.
//! - The localpart is fixed from the first ID-Cert on: a later rename only changes the
//!   `userName` this server reports back. A localpart that ever belonged to an actor is never
//!   given to another one.
//! - `ETag`s and `If-Match` follow `meta.version`.

pub mod error;
pub mod filter;
mod patch;
mod resources;
mod schemas;

use std::collections::HashMap;

use axum::{
    Router,
    body::Bytes,
    extract::{Path, Query, Request, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::Value;
use uuid::Uuid;

pub use error::ScimError;
use filter::Filter;

use crate::{
    AppState,
    capabilities::{Capabilities, Endpoint},
    idp::SCIM_BASE_PATH,
    repo::{ListError, unique_violation},
};

const DEFAULT_COUNT: i64 = 100;
const MAX_COUNT: i64 = 200;
const USER_ATTRIBUTES: &[&str] = &[
    "userName",
    "externalId",
    "name",
    "displayName",
    "emails",
    "active",
];
const GROUP_ATTRIBUTES: &[&str] = &["displayName", "externalId", "members"];

/// Lists the SCIM endpoints in the capabilities response.
pub fn register(capabilities: &mut Capabilities) {
    for resource in ["Users", "Groups"] {
        let path = format!("/.p2/core/v1/scim/v2/{resource}");
        capabilities.register_endpoint(Endpoint::get(&path));
        capabilities.register_endpoint(Endpoint::post(&path));
    }
}

/// The SCIM routes, relative to [`SCIM_BASE_PATH`].
pub fn routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/ServiceProviderConfig", get(service_provider_config))
        .route("/ResourceTypes", get(resource_types))
        .route("/ResourceTypes/{id}", get(resource_type))
        .route("/Schemas", get(schemas_list))
        .route("/Schemas/{id}", get(schema))
        .route("/Users", get(list_users).post(create_user))
        .route(
            "/Users/{id}",
            get(get_user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route("/Groups", get(list_groups).post(create_group))
        .route(
            "/Groups/{id}",
            get(get_group)
                .put(replace_group)
                .patch(patch_group)
                .delete(delete_group),
        )
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
}

/// Compares two byte strings without stopping at the first difference.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

async fn authenticate(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let presented = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, token) = v.split_once(' ')?;
            scheme
                .eq_ignore_ascii_case("bearer")
                .then_some(token.trim())
        });
    let stored: Result<Option<String>, sqlx::Error> =
        sqlx::query_scalar("SELECT scim_token FROM idp_config WHERE id = 1")
            .fetch_optional(&state.pool)
            .await;
    let stored = match stored {
        Ok(stored) => stored,
        Err(err) => return ScimError::from(err).into_response(),
    };
    let ok = match (presented, stored.as_deref()) {
        (Some(presented), Some(stored)) if !stored.is_empty() => {
            constant_time_eq(presented.as_bytes(), stored.as_bytes())
        }
        _ => {
            // Still spend the comparison time when there is nothing to compare.
            constant_time_eq(presented.unwrap_or("").as_bytes(), b"-");
            false
        }
    };
    if ok {
        next.run(request).await
    } else {
        ScimError::unauthorized().into_response()
    }
}

fn base_url(state: &AppState) -> String {
    format!(
        "{}{SCIM_BASE_PATH}",
        state.config.public_url.trim_end_matches('/')
    )
}

fn respond(
    status: StatusCode,
    body: &Value,
    version: Option<i64>,
    location: Option<&str>,
) -> Response {
    let mut response = (status, body.to_string()).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(error::SCIM_JSON),
    );
    if let Some(version) = version
        && let Ok(value) = HeaderValue::from_str(&resources::etag(version))
    {
        headers.insert(header::ETAG, value);
    }
    if let Some(location) = location
        && let Ok(value) = HeaderValue::from_str(location)
    {
        headers.insert(header::LOCATION, value);
    }
    response
}

fn parse_id(id: &str, what: &str) -> Result<Uuid, ScimError> {
    Uuid::parse_str(id).map_err(|_| ScimError::not_found(what))
}

fn parse_body(body: &Bytes) -> Result<Value, ScimError> {
    serde_json::from_slice(body)
        .map_err(|_| ScimError::bad("invalidSyntax", "the body is not valid JSON"))
}

fn check_if_match(headers: &HeaderMap, version: i64) -> Result<(), ScimError> {
    let Some(sent) = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()) else {
        return Ok(());
    };
    let current = resources::etag(version);
    let matches = sent
        .split(',')
        .map(str::trim)
        .any(|tag| tag == "*" || tag == current || tag.trim_start_matches("W/") == &current[2..]);
    if matches {
        Ok(())
    } else {
        Err(ScimError::new(
            StatusCode::PRECONDITION_FAILED,
            None,
            "the resource changed; fetch it again",
        ))
    }
}

fn write_error(err: sqlx::Error) -> ScimError {
    match unique_violation(&err) {
        Some("actors_external_id_key" | "groups_external_id_key") => {
            ScimError::uniqueness("externalId is already in use")
        }
        Some("actors_localpart_key" | "actors_user_name_key") => {
            ScimError::uniqueness("userName is already in use")
        }
        Some(_) => ScimError::uniqueness("the resource already exists"),
        None => err.into(),
    }
}

/// [`write_error`] for a user, saying in the log why the identity provider was refused.
fn user_write_error(err: sqlx::Error, user_name: &str) -> ScimError {
    if name_is_taken(&err) {
        warn_taken(user_name);
    }
    write_error(err)
}

fn name_is_taken(err: &sqlx::Error) -> bool {
    matches!(
        unique_violation(err),
        Some("actors_localpart_key" | "actors_user_name_key")
    )
}

fn warn_taken(user_name: &str) {
    tracing::warn!(
        "SCIM: refused userName {user_name:?}: it belongs or belonged to another account"
    );
}

struct Page {
    filter: Option<Filter>,
    start: i64,
    count: i64,
}

fn page_params(
    query: Result<Query<HashMap<String, String>>, QueryRejection>,
) -> Result<Page, ScimError> {
    let Query(query) =
        query.map_err(|_| ScimError::bad("invalidSyntax", "the query string is malformed"))?;
    let number = |key: &str, default: i64| -> Result<i64, ScimError> {
        query.get(key).map_or(Ok(default), |v| {
            v.parse::<i64>()
                .map_err(|_| ScimError::bad("invalidValue", format!("{key} must be an integer")))
        })
    };
    let filter = query
        .get("filter")
        .filter(|f| !f.trim().is_empty())
        .map(|f| Filter::parse(f).map_err(|e| ScimError::bad("invalidFilter", e.to_string())))
        .transpose()?;
    Ok(Page {
        filter,
        start: number("startIndex", 1)?.max(1),
        count: number("count", DEFAULT_COUNT)?.clamp(0, MAX_COUNT),
    })
}

fn list_error(err: ListError) -> ScimError {
    match err {
        ListError::Filter(e) => ScimError::bad("invalidFilter", e.to_string()),
        ListError::Db(e) => e.into(),
    }
}

fn list_body(total: i64, start: i64, items: &[Value]) -> Value {
    serde_json::json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": items.len(),
        "Resources": items,
    })
}

// Discovery.

async fn service_provider_config(State(state): State<AppState>) -> Response {
    let body = schemas::service_provider_config(&base_url(&state), 200);
    respond(StatusCode::OK, &body, None, None)
}

async fn resource_types(State(state): State<AppState>) -> Response {
    let body = schemas::list(&schemas::resource_types(&base_url(&state)));
    respond(StatusCode::OK, &body, None, None)
}

async fn resource_type(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, ScimError> {
    let found = schemas::resource_types(&base_url(&state))
        .into_iter()
        .find(|t| {
            t["id"]
                .as_str()
                .is_some_and(|i| i.eq_ignore_ascii_case(&id))
        })
        .ok_or_else(|| ScimError::not_found("resource type"))?;
    Ok(respond(StatusCode::OK, &found, None, None))
}

async fn schemas_list(State(state): State<AppState>) -> Response {
    let body = schemas::list(&schemas::schemas(&base_url(&state)));
    respond(StatusCode::OK, &body, None, None)
}

async fn schema(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, ScimError> {
    let found = schemas::schemas(&base_url(&state))
        .into_iter()
        .find(|s| s["id"].as_str() == Some(id.as_str()))
        .ok_or_else(|| ScimError::not_found("schema"))?;
    Ok(respond(StatusCode::OK, &found, None, None))
}

// Users.

/// Pocket ID's internal static API user: its SCIM `externalId`, and the ID
/// under which Harmony pretends to have stored it.
const STATIC_API_USER_ID: Uuid = Uuid::nil();
/// The `userName` prefix of Pocket ID's static API user.
const STATIC_API_USER_PREFIX: &str = "static-api-user";

fn is_static_api_user(body: &Value) -> bool {
    body["externalId"].as_str() == Some(&STATIC_API_USER_ID.to_string())
        || body["userName"]
            .as_str()
            .is_some_and(|name| name.starts_with(STATIC_API_USER_PREFIX))
}

/// The answer for the static API user: it is acknowledged so that Pocket ID
/// does not retry, but no actor is stored, because it is no person.
fn ignored_user(state: &AppState, status: StatusCode, body: &Value) -> Response {
    let user_name = body["userName"].as_str().unwrap_or(STATIC_API_USER_PREFIX);
    let base = base_url(state);
    let epoch = "1970-01-01T00:00:00Z";
    let json = serde_json::json!({
        "schemas": [resources::USER_SCHEMA],
        "id": STATIC_API_USER_ID.to_string(),
        "externalId": STATIC_API_USER_ID.to_string(),
        "userName": user_name,
        "active": false,
        "meta": {
            "resourceType": "User",
            "created": epoch,
            "lastModified": epoch,
            "location": format!("{base}/Users/{STATIC_API_USER_ID}"),
            "version": resources::etag(1),
        },
    });
    let location = format!("{base}/Users/{STATIC_API_USER_ID}");
    respond(status, &json, Some(1), Some(&location))
}

async fn create_user(State(state): State<AppState>, body: Bytes) -> Result<Response, ScimError> {
    let body = parse_body(&body)?;
    if is_static_api_user(&body) {
        return Ok(ignored_user(&state, StatusCode::CREATED, &body));
    }
    let data = resources::user_from_json(&body, &state.config.domain)?;
    let actor = state
        .actors()
        .create(&data)
        .await
        .map_err(|err| user_write_error(err, &data.user_name))?;
    let base = base_url(&state);
    let json = resources::user_to_json(&actor, &base);
    let location = format!("{base}/Users/{}", actor.id);
    Ok(respond(
        StatusCode::CREATED,
        &json,
        Some(actor.version),
        Some(&location),
    ))
}

async fn get_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, ScimError> {
    let id = parse_id(&id, "user")?;
    if id == STATIC_API_USER_ID {
        return Ok(ignored_user(&state, StatusCode::OK, &Value::Null));
    }
    let actor = state
        .actors()
        .find_by_id(id)
        .await?
        .ok_or_else(|| ScimError::not_found("user"))?;
    Ok(respond(
        StatusCode::OK,
        &resources::user_to_json(&actor, &base_url(&state)),
        Some(actor.version),
        None,
    ))
}

async fn list_users(
    State(state): State<AppState>,
    query: Result<Query<HashMap<String, String>>, QueryRejection>,
) -> Result<Response, ScimError> {
    let page = page_params(query)?;
    let (total, actors) = state
        .actors()
        .list(page.filter.as_ref(), page.start, page.count)
        .await
        .map_err(list_error)?;
    let base = base_url(&state);
    let items: Vec<Value> = actors
        .iter()
        .map(|a| resources::user_to_json(a, &base))
        .collect();
    Ok(respond(
        StatusCode::OK,
        &list_body(total, page.start, &items),
        None,
        None,
    ))
}

async fn replace_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ScimError> {
    let id = parse_id(&id, "user")?;
    let body = parse_body(&body)?;
    if id == STATIC_API_USER_ID || is_static_api_user(&body) {
        return Ok(ignored_user(&state, StatusCode::OK, &body));
    }
    let data = resources::user_from_json(&body, &state.config.domain)?;
    save_user(&state, id, &headers, &data).await
}

async fn save_user(
    state: &AppState,
    id: Uuid,
    headers: &HeaderMap,
    data: &crate::repo::ActorData,
) -> Result<Response, ScimError> {
    let repo = state.actors();
    let current = repo
        .find_by_id(id)
        .await?
        .ok_or_else(|| ScimError::not_found("user"))?;
    check_if_match(headers, current.version)?;
    // A new name must be free even when the localpart stays (after the first ID-Cert).
    let mut taken = !data.user_name.eq_ignore_ascii_case(&current.user_name)
        && data.localpart != current.localpart
        && repo
            .localpart_is_reserved(&data.localpart, Some(id))
            .await?;
    // HOOK(localpart-migration): a localpart change should start the
    // localpart-only migration of core section 12.
    let mut written = None;
    if !taken {
        match repo.replace(id, data).await {
            Ok(actor) => written = Some(actor),
            Err(err) if name_is_taken(&err) => taken = true,
            Err(err) => return Err(write_error(err)),
        }
    }
    // Only the name is refused. The rest, a deactivation above all, is stored.
    let written = match written {
        Some(actor) => actor,
        None => {
            warn_taken(&data.user_name);
            let mut kept = data.clone();
            kept.user_name.clone_from(&current.user_name);
            kept.localpart.clone_from(&current.localpart);
            repo.replace(id, &kept).await.map_err(write_error)?
        }
    };
    let actor = written.ok_or_else(|| ScimError::not_found("user"))?;
    // The old FID is nobody's now.
    if actor.localpart != current.localpart || (current.active && !actor.active) {
        end_sessions(state, &current.localpart).await;
    }
    if taken {
        return Err(ScimError::uniqueness("userName is already in use"));
    }
    Ok(respond(
        StatusCode::OK,
        &resources::user_to_json(&actor, &base_url(state)),
        Some(actor.version),
        None,
    ))
}

/// Ends every session of a deactivated or deleted actor at once.
async fn end_sessions(state: &AppState, localpart: &str) {
    if let Ok(fid) = format!("{localpart}@{}", state.config.domain).parse() {
        crate::auth::end_actor_sessions(state, &fid).await;
    }
}

async fn patch_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ScimError> {
    let id = parse_id(&id, "user")?;
    let message = parse_body(&body)?;
    if id == STATIC_API_USER_ID {
        return Ok(ignored_user(&state, StatusCode::OK, &Value::Null));
    }
    let current = state
        .actors()
        .find_by_id(id)
        .await?
        .ok_or_else(|| ScimError::not_found("user"))?;
    let mut resource = resources::user_to_json(&current, &base_url(&state));
    patch::apply(&mut resource, &message, USER_ATTRIBUTES)?;
    let data = resources::user_from_json(&resource, &state.config.domain)?;
    save_user(&state, id, &headers, &data).await
}

async fn delete_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ScimError> {
    let id = parse_id(&id, "user")?;
    if id == STATIC_API_USER_ID {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let repo = state.actors();
    let current = repo
        .find_by_id(id)
        .await?
        .ok_or_else(|| ScimError::not_found("user"))?;
    check_if_match(&headers, current.version)?;
    if repo.delete(id).await? {
        end_sessions(&state, &current.localpart).await;
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(ScimError::not_found("user"))
    }
}

// Groups.

async fn checked_group(
    state: &AppState,
    value: &Value,
) -> Result<crate::repo::GroupData, ScimError> {
    let data = resources::group_from_json(value)?;
    let known = state.groups().existing_actors(&data.members).await?;
    if data.members.iter().any(|m| !known.contains(m)) {
        return Err(ScimError::bad(
            "invalidValue",
            "members.value names an unknown user",
        ));
    }
    Ok(data)
}

async fn create_group(State(state): State<AppState>, body: Bytes) -> Result<Response, ScimError> {
    let data = checked_group(&state, &parse_body(&body)?).await?;
    let group = state.groups().create(&data).await.map_err(write_error)?;
    let base = base_url(&state);
    let location = format!("{base}/Groups/{}", group.id);
    Ok(respond(
        StatusCode::CREATED,
        &resources::group_to_json(&group, &base),
        Some(group.version),
        Some(&location),
    ))
}

async fn get_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, ScimError> {
    let id = parse_id(&id, "group")?;
    let group = state
        .groups()
        .find_by_id(id)
        .await?
        .ok_or_else(|| ScimError::not_found("group"))?;
    Ok(respond(
        StatusCode::OK,
        &resources::group_to_json(&group, &base_url(&state)),
        Some(group.version),
        None,
    ))
}

async fn list_groups(
    State(state): State<AppState>,
    query: Result<Query<HashMap<String, String>>, QueryRejection>,
) -> Result<Response, ScimError> {
    let page = page_params(query)?;
    let (total, groups) = state
        .groups()
        .list(page.filter.as_ref(), page.start, page.count)
        .await
        .map_err(list_error)?;
    let base = base_url(&state);
    let items: Vec<Value> = groups
        .iter()
        .map(|g| resources::group_to_json(g, &base))
        .collect();
    Ok(respond(
        StatusCode::OK,
        &list_body(total, page.start, &items),
        None,
        None,
    ))
}

async fn save_group(
    state: &AppState,
    id: Uuid,
    headers: &HeaderMap,
    value: &Value,
) -> Result<Response, ScimError> {
    let repo = state.groups();
    let current = repo
        .find_by_id(id)
        .await?
        .ok_or_else(|| ScimError::not_found("group"))?;
    check_if_match(headers, current.version)?;
    let data = checked_group(state, value).await?;
    let group = repo
        .replace(id, &data)
        .await
        .map_err(write_error)?
        .ok_or_else(|| ScimError::not_found("group"))?;
    Ok(respond(
        StatusCode::OK,
        &resources::group_to_json(&group, &base_url(state)),
        Some(group.version),
        None,
    ))
}

async fn replace_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ScimError> {
    let id = parse_id(&id, "group")?;
    save_group(&state, id, &headers, &parse_body(&body)?).await
}

async fn patch_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ScimError> {
    let id = parse_id(&id, "group")?;
    let message = parse_body(&body)?;
    let current = state
        .groups()
        .find_by_id(id)
        .await?
        .ok_or_else(|| ScimError::not_found("group"))?;
    let mut resource = resources::group_to_json(&current, &base_url(&state));
    patch::apply(&mut resource, &message, GROUP_ATTRIBUTES)?;
    save_group(&state, id, &headers, &resource).await
}

async fn delete_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ScimError> {
    let id = parse_id(&id, "group")?;
    let repo = state.groups();
    let current = repo
        .find_by_id(id)
        .await?
        .ok_or_else(|| ScimError::not_found("group"))?;
    check_if_match(&headers, current.version)?;
    if repo.delete(id).await? {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(ScimError::not_found("group"))
    }
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn constant_time_eq_compares_content_and_length() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secre"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }
}
