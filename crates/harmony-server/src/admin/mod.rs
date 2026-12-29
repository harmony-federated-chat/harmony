// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! User administration and account self-service (Harmony's own extension `harmony-admin`).
//!
//! The server proxies the Pocket ID admin API (see [`crate::idp::pocket_admin`]) with the API
//! key it already holds, so clients never talk to Pocket ID's admin API. The routes live under
//! [`BASE_PATH`]; `docs/admin-api.md` documents them.
//!
//! - `/me/...`: every signed-in user, for their own account.
//! - `/admin/...`: server administrators only (403 for everybody else). A server administrator
//!   is the user with the `ADMIN_EMAIL` address, or a Pocket ID administrator (its admin flag,
//!   which a Pocket ID admin group grants).
//! - Destructive actions (disable, delete, removing passkeys, revoking sessions, blocking and
//!   unblocking a server) need the
//!   sensitive action step-up of core §6.6 after the admin check, so a non-admin never gets a
//!   challenge.
//! - Changes happen at Pocket ID and reach Harmony through SCIM as ever; a sync is requested
//!   right away, and the sessions of a disabled or deleted user are ended at once.
//! - Links (one-time login, signup) are rate limited per signed-in user.

mod bots;
mod communities;
mod dto;
mod limit;
mod reports;
mod servers;

use std::sync::Arc;

use axum::{
    Extension as AxumExtension, Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::{delete, get, post, put},
};
use harmony_core::fid::Fid;

use crate::config::{ForeignCreation, LocalCreation};
use uuid::Uuid;

use self::{
    dto::{
        AdminBody, AdminProfileBody, LinkBody, LinkDto, ListQuery, MeDto, NewUserBody, PasskeyDto,
        PasskeyList, ProfileBody, RevokedDto, SettingsDto, SettingsPatch, SignupLinkBody,
        SignupLinkDto, SignupLinkList, UserDetailDto, UserDto, UserListDto,
    },
    limit::Limiter,
};
use crate::{
    AppState,
    auth::{AuthSession, end_actor_sessions, sensitive_session, terminate_gateway_sessions},
    capabilities::{Endpoint, Extension},
    error::{ApiError, ApiJson, ErrorCode, FieldError},
    idp::{
        pocket_admin::{AdminError, PocketAdmin, PocketUser, UserFields},
        pocket_id::{PgStore, Store as _, same_email},
    },
    repo::sessions::{AuthenticatedSession, SessionRepo},
};

/// Base path of the extension.
pub const BASE_PATH: &str = "/.p2/harmony-admin/v0";
/// Namespace of the extension in the capabilities response.
pub const SERVICE: &str = "harmony-admin";
/// The extension's version.
pub const VERSION: &str = "0.1.0";

/// Every route: method and path relative to [`BASE_PATH`].
pub const ROUTES: &[(&str, &str)] = &[
    ("GET", "/me"),
    ("PATCH", "/me"),
    ("POST", "/me/login-link"),
    ("DELETE", "/me/login-link/{token}"),
    ("GET", "/me/login-links"),
    ("GET", "/me/passkeys"),
    ("POST", "/me/passkey-link"),
    ("DELETE", "/me/passkeys/{id}"),
    ("GET", "/me/bots"),
    ("POST", "/me/bots"),
    ("DELETE", "/me/bots/{id}"),
    ("POST", "/me/bots/{id}/keys"),
    ("DELETE", "/me/bots/{id}/keys/{key}"),
    ("GET", "/admin/users"),
    ("POST", "/admin/users"),
    ("GET", "/admin/users/{id}"),
    ("PATCH", "/admin/users/{id}"),
    ("DELETE", "/admin/users/{id}"),
    ("POST", "/admin/users/{id}/disable"),
    ("POST", "/admin/users/{id}/enable"),
    ("PUT", "/admin/users/{id}/admin"),
    ("POST", "/admin/users/{id}/login-link"),
    ("DELETE", "/admin/users/{id}/passkeys/{passkey}"),
    ("DELETE", "/admin/users/{id}/sessions"),
    ("DELETE", "/admin/users/{id}/sessions/{session}"),
    ("GET", "/admin/signup-links"),
    ("POST", "/admin/signup-links"),
    ("DELETE", "/admin/signup-links/{id}"),
    ("GET", "/admin/settings"),
    ("PATCH", "/admin/settings"),
    ("GET", "/admin/servers"),
    ("PUT", "/admin/servers/{domain}"),
    ("DELETE", "/admin/servers/{domain}"),
    ("GET", "/admin/reports"),
    ("GET", "/admin/reports/{kind}/{id}"),
    ("PATCH", "/admin/reports/{kind}/{id}"),
    ("GET", "/admin/communities"),
    ("PUT", "/admin/communities/{id}/closed"),
    ("DELETE", "/admin/communities/{id}/closed"),
    ("DELETE", "/admin/communities/{id}"),
];

/// The extension, to mount with the others.
///
/// # Panics
///
/// Never in practice: the methods of [`ROUTES`] are valid.
#[must_use]
pub fn extension() -> Extension {
    let router = Router::new()
        .route("/me", get(me).patch(update_me))
        .route("/me/login-link", post(my_login_link))
        .route("/me/login-link/{token}", delete(cancel_login_link))
        .route("/me/login-links", get(my_login_links))
        .route("/me/passkeys", get(my_passkeys))
        .route("/me/passkey-link", post(my_passkey_link))
        .route("/me/passkeys/{id}", delete(remove_my_passkey))
        .route("/me/bots", get(bots::list).post(bots::create))
        .route("/me/bots/{id}", delete(bots::delete))
        .route("/me/bots/{id}/keys", post(bots::add_key))
        .route("/me/bots/{id}/keys/{key}", delete(bots::delete_key))
        .route("/admin/users", get(list_users).post(create_user))
        .route(
            "/admin/users/{id}",
            get(user_detail).patch(update_user).delete(delete_user),
        )
        .route("/admin/users/{id}/disable", post(disable_user))
        .route("/admin/users/{id}/enable", post(enable_user))
        .route("/admin/users/{id}/admin", put(set_user_admin))
        .route("/admin/users/{id}/login-link", post(user_login_link))
        .route(
            "/admin/users/{id}/passkeys/{passkey}",
            delete(remove_user_passkey),
        )
        .route("/admin/users/{id}/sessions", delete(revoke_user_sessions))
        .route(
            "/admin/users/{id}/sessions/{session}",
            delete(revoke_user_session),
        )
        .route(
            "/admin/signup-links",
            get(list_signup_links).post(create_signup_link),
        )
        .route("/admin/signup-links/{id}", delete(delete_signup_link))
        .route("/admin/servers", get(servers::list))
        .route(
            "/admin/servers/{domain}",
            put(servers::block).delete(servers::unblock),
        )
        .route("/admin/reports", get(reports::list))
        .route(
            "/admin/reports/{kind}/{id}",
            get(reports::show).patch(reports::update),
        )
        .route("/admin/communities", get(communities::list))
        .route(
            "/admin/communities/{id}/closed",
            put(communities::close).delete(communities::open),
        )
        .route("/admin/communities/{id}", delete(communities::delete))
        .route("/admin/settings", get(get_settings).patch(patch_settings))
        .layer(AxumExtension(Arc::new(Limiter::default())));
    let mut extension = Extension::versioned(SERVICE, VERSION, BASE_PATH, router);
    for (method, path) in ROUTES {
        let method = axum::http::Method::from_bytes(method.as_bytes()).expect("a valid method");
        extension = extension.endpoint(Endpoint::new(&method, format!("{BASE_PATH}{path}")));
    }
    extension
}

// ---------------------------------------------------------------- shared helpers

fn pocket(state: &AppState) -> Result<PocketAdmin, ApiError> {
    state
        .config
        .pocket_id
        .as_ref()
        .map(PocketAdmin::new)
        .ok_or_else(|| {
            ApiError::new(ErrorCode::NotConfigured)
                .detail("user administration needs the bundled Pocket ID")
        })
}

impl From<AdminError> for ApiError {
    fn from(err: AdminError) -> Self {
        match err {
            AdminError::NotFound => ApiError::new(ErrorCode::NotFound).detail("no such user"),
            AdminError::Rejected {
                status: 409,
                message,
            } => ApiError::new(ErrorCode::Conflict).detail(message),
            AdminError::Rejected {
                status: 400 | 422,
                message,
            } => ApiError::new(ErrorCode::ValidationFailed).detail(message),
            AdminError::Rejected { status, message } => {
                tracing::warn!(status, "Pocket ID refused an admin request: {message}");
                ApiError::new(ErrorCode::Unavailable)
                    .detail("the identity provider refused the request")
            }
            AdminError::Unavailable(why) => {
                tracing::warn!("Pocket ID unavailable: {why}");
                ApiError::new(ErrorCode::Unavailable).detail("the identity provider is unavailable")
            }
            AdminError::Unexpected(why) => {
                tracing::error!("{why}");
                ApiError::new(ErrorCode::Internal)
            }
        }
    }
}

/// The caller's Pocket ID record, and whether they are a server administrator.
async fn caller(
    state: &AppState,
    pocket: &PocketAdmin,
    session: &AuthenticatedSession,
) -> Result<(PocketUser, bool), ApiError> {
    let user = pocket.user(&session.oidc_sub).await?;
    let is_admin = is_admin_user(appointed_admin(&state.pool).await?.as_deref(), &user);
    Ok((user, is_admin))
}

/// The user ID of the administrator appointed through `ADMIN_EMAIL` (stored at start-up).
async fn appointed_admin(pool: &sqlx::PgPool) -> Result<Option<String>, ApiError> {
    let stored = PgStore(pool.clone()).load_admin().await.map_err(|err| {
        tracing::error!("could not load the appointed administrator: {err}");
        ApiError::new(ErrorCode::Internal)
    })?;
    Ok(stored.map(|a| a.user_id).filter(|id| !id.is_empty()))
}

/// Administrators are the appointed one and those with Pocket ID's flag. An e-mail address,
/// which users choose, never counts.
fn is_admin_user(appointed: Option<&str>, user: &PocketUser) -> bool {
    user.is_admin || appointed == Some(user.id.as_str())
}

fn is_admin_email(state: &AppState, email: &str) -> bool {
    state
        .config
        .pocket_id
        .as_ref()
        .and_then(|p| p.admin_email.as_deref())
        .is_some_and(|want| same_email(want, email))
}

/// Whether an enabled user other than `id` is an administrator.
async fn has_other_admin(
    pocket: &PocketAdmin,
    appointed: Option<&str>,
    id: &str,
) -> Result<bool, ApiError> {
    let mut page = 1;
    loop {
        let users = pocket.list_users(None, page, 100).await?;
        if users
            .users
            .iter()
            .any(|u| u.id != id && !u.disabled && is_admin_user(appointed, u))
        {
            return Ok(true);
        }
        if page >= users.pages {
            return Ok(false);
        }
        page += 1;
    }
}

/// Refuses to delete the account of the user `id` if it is the last administrator's: nobody
/// could manage the server then.
pub(crate) async fn keep_an_admin(state: &AppState, id: &str) -> Result<(), ApiError> {
    let Some(config) = state.config.pocket_id.as_ref() else {
        return Ok(());
    };
    let pocket = PocketAdmin::new(config);
    let user = match pocket.user(id).await {
        Ok(user) => user,
        Err(AdminError::NotFound) => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    let appointed = appointed_admin(&state.pool).await?;
    let appointed = appointed.as_deref();
    if is_admin_user(appointed, &user) && !has_other_admin(&pocket, appointed, id).await? {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("the last server administrator cannot delete their account"));
    }
    Ok(())
}

/// What it takes to change the address of the user `id`, if `email` is a new one: the step-up
/// (whoever reads the mail can sign in), and `ADMIN_EMAIL` goes to nobody but the appointed
/// administrator, because a later start would take the address as theirs.
async fn check_email_change(
    state: &AppState,
    pocket: &PocketAdmin,
    id: &str,
    email: Option<&str>,
) -> Result<bool, ApiError> {
    let Some(email) = email else {
        return Ok(false);
    };
    let user = pocket.user(id).await?;
    if user.email.is_some_and(|have| same_email(&have, email)) {
        return Ok(false);
    }
    if is_admin_email(state, email) && appointed_admin(&state.pool).await?.as_deref() != Some(id) {
        return Err(ApiError::new(ErrorCode::Conflict).detail("that email address is reserved"));
    }
    Ok(true)
}

/// Tells chat which local actors are server administrators: the actor's identity provider
/// user is an administrator (or the one appointed through `ADMIN_EMAIL`).
pub struct PocketAdmins {
    pool: sqlx::PgPool,
    config: Arc<crate::Config>,
}

impl PocketAdmins {
    /// For the server `state` belongs to.
    #[must_use]
    pub fn new(state: &AppState) -> Self {
        Self {
            pool: state.pool.clone(),
            config: Arc::clone(&state.config),
        }
    }
}

impl crate::chat::ServerAdmins for PocketAdmins {
    fn is_admin<'a>(&'a self, fid: &'a str) -> crate::gateway::BoxFuture<'a, bool> {
        Box::pin(async move {
            let Some(pocket_config) = self.config.pocket_id.as_ref() else {
                return false;
            };
            let localpart = fid.split('@').next().unwrap_or_default();
            let Ok(Some(actor)) = crate::repo::ActorRepo::new(self.pool.clone())
                .find_by_localpart(localpart)
                .await
            else {
                return false;
            };
            let appointed = appointed_admin(&self.pool).await.unwrap_or_default();
            match PocketAdmin::new(pocket_config)
                .user(&actor.external_id)
                .await
            {
                Ok(user) => is_admin_user(appointed.as_deref(), &user),
                Err(err) => {
                    tracing::warn!("could not tell whether {fid} is an administrator: {err}");
                    false
                }
            }
        })
    }
}

/// The pocket client for a server administrator who is not disabled; everybody else gets 403.
async fn admin(state: &AppState, session: &AuthenticatedSession) -> Result<PocketAdmin, ApiError> {
    let pocket = pocket(state)?;
    match caller(state, &pocket, session).await {
        Ok((user, true)) if !user.disabled => Ok(pocket),
        Ok(_) => Err(forbidden()),
        Err(err) if err.code() == ErrorCode::NotFound => Err(forbidden()),
        Err(err) => Err(err),
    }
}

fn forbidden() -> ApiError {
    ApiError::new(ErrorCode::Forbidden).detail("this needs a server administrator")
}

/// The core §6.6 step-up for the session of `headers`.
async fn step_up(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    sensitive_session(state, headers)
        .await
        .map(drop)
        .map_err(crate::auth::SensitiveRejection::into_api_error)
}

fn not_yourself(session: &AuthenticatedSession, id: &str) -> Result<(), ApiError> {
    if session.oidc_sub == id {
        Err(ApiError::new(ErrorCode::Conflict)
            .detail("you cannot do this to your own account; ask another administrator"))
    } else {
        Ok(())
    }
}

/// Ends every session of the person `sub` now: tokens revoked, certificates invalidated,
/// gateway connections closed, chat devices retired.
async fn end_sessions_of(state: &AppState, iss: &str, sub: &str) {
    let fids = match SessionRepo::new(state.pool.clone())
        .fids_for_sub(iss, sub)
        .await
    {
        Ok(fids) => fids,
        Err(err) => {
            tracing::error!(error = %err, "could not look up the sessions of a disabled user");
            return;
        }
    };
    let actors = crate::repo::ActorRepo::new(state.pool.clone());
    for fid in fids {
        let Ok(fid) = fid.parse::<Fid>() else {
            continue;
        };
        // An old name of this person may be somebody else's account by now.
        match actors.find_by_localpart(fid.local_name()).await {
            Ok(Some(actor)) if actor.external_id != sub => {}
            Ok(_) => end_actor_sessions(state, &fid).await,
            Err(err) => tracing::error!(error = %err, "could not end the sessions of {fid}"),
        }
    }
}

fn bad_field(field: &str, message: &str) -> ApiError {
    ApiError::validation(vec![FieldError::new(field, message)])
}

/// The longest display name, in characters.
pub(crate) const MAX_NAME: usize = 64;

fn check_name(field: &str, value: &str) -> Result<(), ApiError> {
    let chars = value.trim().chars().count();
    if (1..=MAX_NAME).contains(&chars) {
        Ok(())
    } else {
        Err(bad_field(field, "must be 1 to 64 characters"))
    }
}

fn check_email(value: &str) -> Result<(), ApiError> {
    let ok = value.len() <= 254
        && value.split_once('@').is_some_and(|(local, host)| {
            !local.is_empty() && host.contains('.') && !value.contains(char::is_whitespace)
        });
    if ok {
        Ok(())
    } else {
        Err(bad_field("email", "must be an email address"))
    }
}

/// The longest username.
pub(crate) const MAX_USERNAME: usize = 32;

/// What [`valid_username`] takes, in words.
pub(crate) const USERNAME_RULE: &str = "1 to 32 letters, digits, dots, hyphens or underscores, \
     starting and ending with a letter or digit";

/// Whether `value` can be the username of a new user, and so the local part of their address.
pub(crate) fn valid_username(value: &str) -> bool {
    (1..=MAX_USERNAME).contains(&value.len())
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && value.ends_with(|c: char| c.is_ascii_alphanumeric())
}

fn check_username(value: &str) -> Result<(), ApiError> {
    if valid_username(value) {
        Ok(())
    } else {
        Err(bad_field("username", USERNAME_RULE))
    }
}

async fn user_dto(state: &AppState, iss: &str, user: &PocketUser) -> Result<UserDto, ApiError> {
    let seen = SessionRepo::new(state.pool.clone())
        .last_seen_by_sub(iss, std::slice::from_ref(&user.id))
        .await?;
    let appointed = appointed_admin(&state.pool).await?;
    let mut dto =
        UserDto::new(user, seen.first().map(|(_, at)| *at)).with_config(appointed.as_deref());
    let blocked = blocked(state, std::slice::from_ref(user)).await?;
    dto.problem = blocked.contains(&user.id).then_some(RESERVED_NAME);
    Ok(dto)
}

/// The `problem` of a user whose name Harmony never gives out again.
const RESERVED_NAME: &str = "username_reserved";

/// Which of `users` cannot get an account because of their name.
async fn blocked(state: &AppState, users: &[PocketUser]) -> Result<Vec<String>, ApiError> {
    let names: Vec<(&str, &str)> = users
        .iter()
        .map(|u| (u.id.as_str(), u.username.as_str()))
        .collect();
    Ok(state.actors().blocked_by_reserved_name(&names).await?)
}

/// A new username for the user `id`: only before their first ID-Cert, under the rules for a
/// new user, and after the step-up.
async fn check_rename(
    state: &AppState,
    pocket: &PocketAdmin,
    id: &str,
    username: &str,
) -> Result<bool, ApiError> {
    if pocket.user(id).await?.username == username {
        return Ok(false);
    }
    check_username(username)?;
    let actors = state.actors();
    let actor = actors.find_by_external_id(id).await?.map(|a| a.id);
    if let Some(actor) = actor
        && actors.localpart_is_frozen(actor).await?
    {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("the username is fixed once the user has a certificate"));
    }
    if actors.localpart_is_reserved(username, actor).await? {
        return Err(ApiError::new(ErrorCode::Conflict).detail("that username is already in use"));
    }
    Ok(true)
}

// ---------------------------------------------------------------- own account

async fn me(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<MeDto>, ApiError> {
    let pocket = pocket(&state)?;
    let (user, is_admin) = caller(&state, &pocket, &session).await?;
    let passkeys = pocket.passkeys(&user.id).await?;
    Ok(Json(MeDto {
        user: UserDto::new(&user, None),
        is_admin,
        passkeys: passkeys.iter().map(PasskeyDto::from).collect(),
    }))
}

async fn update_me(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    ApiJson(body): ApiJson<ProfileBody>,
) -> Result<Json<UserDto>, ApiError> {
    let pocket = pocket(&state)?;
    let fields = body.into_fields()?;
    if check_email_change(&state, &pocket, &session.oidc_sub, fields.email.as_deref()).await? {
        step_up(&state, &headers).await?;
    }
    let user = pocket.update_user(&session.oidc_sub, &fields).await?;
    pocket.sync_scim().await;
    Ok(Json(UserDto::new(&user, None)))
}

async fn my_login_link(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    AxumExtension(limiter): AxumExtension<Arc<Limiter>>,
    body: Bytes,
) -> Result<Json<LinkDto>, ApiError> {
    // The link signs in at the identity provider, where a passkey can be added.
    step_up(&state, &headers).await?;
    limiter.check(&session.actor_fid)?;
    let pocket = pocket(&state)?;
    let minutes = link_minutes(&body)?;
    let link = link_for(&pocket, &session.oidc_sub, minutes).await?;
    record_link(&state, &session.oidc_sub, "own", &session, link.expires_at).await?;
    Ok(Json(link))
}

/// Records a login link, so that the sign-in it makes is labelled (harmony-chat §4.2.7).
async fn record_link(
    state: &AppState,
    sub: &str,
    kind: &str,
    by: &AuthenticatedSession,
    expires_at: u64,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO login_links (id, oidc_sub, kind, created_by, created_by_session, expires_at) \
         VALUES ($1, $2, $3, $4, $5, to_timestamp($6::bigint))",
    )
    .bind(Uuid::new_v4())
    .bind(sub)
    .bind(kind)
    .bind(&by.actor_fid)
    .bind((kind == "own").then_some(by.id))
    .bind(i64::try_from(expires_at).unwrap_or(i64::MAX))
    .execute(&state.pool)
    .await?;
    Ok(())
}

/// The login links made for the caller in the last 30 days, newest first: administrators'
/// links, so that the user sees a server that signs in as them.
async fn my_login_links(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rows: Vec<(String, String, i64, i64, Option<Uuid>)> = sqlx::query_as(
        "SELECT kind, created_by, extract(epoch from created_at)::bigint, \
         extract(epoch from expires_at)::bigint, session_record FROM login_links \
         WHERE oidc_sub = $1 AND kind = 'admin' AND created_at > now() - interval '30 days' \
         ORDER BY created_at DESC LIMIT 50",
    )
    .bind(&session.oidc_sub)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(serde_json::json!({
        "items": rows.iter().map(|(kind, by, at, exp, record)| serde_json::json!({
            "kind": kind, "created_by": by, "created_at": at, "expires_at": exp,
            "session_record": record.map(|r| r.to_string()),
        })).collect::<Vec<_>>(),
    })))
}

/// Cancels a one-time link by using it up: Pocket ID cannot delete a token, but a token it has
/// redeemed is gone. Whoever holds the token can do this, so no further check is needed.
async fn cancel_login_link(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    AxumExtension(limiter): AxumExtension<Arc<Limiter>>,
    Path(token): Path<String>,
) -> Result<StatusCode, ApiError> {
    limiter.check(&session.actor_fid)?;
    pocket(&state)?.redeem_one_time_token(&token).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The optional `{"minutes": n}` body of a link request.
fn link_minutes(body: &[u8]) -> Result<Option<u64>, ApiError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice::<LinkBody>(body)
        .map_err(|_| {
            ApiError::new(ErrorCode::BadRequest).detail("the body is not valid JSON for this route")
        })?
        .minutes()
}

async fn link_for(
    pocket: &PocketAdmin,
    id: &str,
    minutes: Option<u64>,
) -> Result<LinkDto, ApiError> {
    let minutes = minutes.unwrap_or(15);
    let token = pocket.one_time_token(id, &format!("{minutes}m")).await?;
    Ok(LinkDto {
        url: pocket.login_link(&token),
        token,
        expires_at: crate::auth::unix_now() + minutes * 60,
    })
}

async fn my_passkeys(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<PasskeyList>, ApiError> {
    let pocket = pocket(&state)?;
    let passkeys = pocket.passkeys(&session.oidc_sub).await?;
    Ok(Json(PasskeyList {
        passkeys: passkeys.iter().map(PasskeyDto::from).collect(),
        required: state.config.pocket_id.as_ref().is_some_and(|p| {
            // The issuer of the caller's sign-in: not for another login service.
            p.require_passkey && p.is_issuer(&session.oidc_iss)
        }),
    }))
}

/// How long a link to add a first passkey works: it is opened as soon as it is made.
const PASSKEY_LINK_TTL: &str = "60s";

/// A one-time link that signs the caller in at Pocket ID, so that an account without a passkey
/// can add one when its sign-in there has run out. No step-up, as there is nothing to give it
/// with; so only where a passkey is required, while the account has none, and never for an
/// administrator.
async fn my_passkey_link(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    AxumExtension(limiter): AxumExtension<Arc<Limiter>>,
) -> Result<impl IntoResponse, ApiError> {
    let pocket = pocket(&state)?;
    // Not for a bot, nor for a sign-in through another login service.
    if !state
        .config
        .pocket_id
        .as_ref()
        .is_some_and(|p| p.require_passkey && p.is_issuer(&session.oidc_iss))
    {
        return Err(ApiError::new(ErrorCode::NotConfigured).detail(
            "passkey links need a required passkey and a sign-in through the bundled Pocket ID",
        ));
    }
    limiter.check(&session.actor_fid)?;
    // Asked now; without an answer there is no link.
    if !pocket.passkeys(&session.oidc_sub).await?.is_empty() {
        return Err(ApiError::new(ErrorCode::Conflict).detail("you already have a passkey"));
    }
    if caller(&state, &pocket, &session).await?.1 {
        return Err(
            ApiError::new(ErrorCode::Forbidden).detail("no passkey link for an administrator")
        );
    }
    let token = pocket
        .one_time_token(&session.oidc_sub, PASSKEY_LINK_TTL)
        .await?;
    tracing::info!(
        actor = %session.actor_fid,
        session = %session.id,
        "made a one-time link for a first passkey"
    );
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "url": pocket.login_link(&token) })),
    ))
}

async fn remove_my_passkey(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pocket = pocket(&state)?;
    let passkeys = pocket.passkeys(&session.oidc_sub).await?;
    if !passkeys.iter().any(|p| p.id == id) {
        return Err(ApiError::new(ErrorCode::NotFound).detail("no such passkey"));
    }
    if passkeys.len() < 2 {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("this is your only passkey; add another one first"));
    }
    step_up(&state, &headers).await?;
    pocket.delete_passkey(&session.oidc_sub, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- users

async fn list_users(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Query(query): Query<ListQuery>,
) -> Result<Json<UserListDto>, ApiError> {
    let pocket = admin(&state, &session).await?;
    let limit = query.limit.unwrap_or(25).clamp(1, 100);
    let page = pocket
        .list_users(
            query.search.as_deref(),
            query.page.unwrap_or(1).max(1),
            limit,
        )
        .await?;
    let subs: Vec<String> = page.users.iter().map(|u| u.id.clone()).collect();
    let seen = SessionRepo::new(state.pool.clone())
        .last_seen_by_sub(&session.oidc_iss, &subs)
        .await?;
    let appointed = appointed_admin(&state.pool).await?;
    let blocked = blocked(&state, &page.users).await?;
    let users = page
        .users
        .iter()
        .map(|u| {
            let mut dto = UserDto::new(u, seen.iter().find(|(s, _)| *s == u.id).map(|(_, at)| *at))
                .with_config(appointed.as_deref());
            dto.problem = blocked.contains(&u.id).then_some(RESERVED_NAME);
            dto
        })
        .collect();
    Ok(Json(UserListDto {
        users,
        total: page.total,
        page: page.page,
        pages: page.pages,
    }))
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    ApiJson(body): ApiJson<NewUserBody>,
) -> Result<(StatusCode, Json<UserDto>), ApiError> {
    let pocket = admin(&state, &session).await?;
    check_username(&body.username)?;
    check_email(&body.email)?;
    // Only the setup at a start gives anybody this address.
    if is_admin_email(&state, &body.email) {
        return Err(ApiError::new(ErrorCode::Conflict).detail("that email address is reserved"));
    }
    check_name("display_name", &body.display_name)?;
    // The identity provider would take the name, and Harmony would then refuse the account.
    if state
        .actors()
        .localpart_is_reserved(&body.username, None)
        .await?
    {
        return Err(ApiError::new(ErrorCode::Conflict).detail("that username is already in use"));
    }
    if body.is_admin {
        step_up(&state, &headers).await?;
    }
    let user = pocket
        .create_user(&UserFields {
            username: Some(body.username),
            email: Some(body.email),
            first_name: Some(body.display_name.clone()),
            display_name: Some(body.display_name),
            is_admin: Some(body.is_admin),
            ..UserFields::default()
        })
        .await?;
    pocket.sync_scim().await;
    Ok((StatusCode::CREATED, Json(UserDto::new(&user, None))))
}

async fn user_detail(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<Json<UserDetailDto>, ApiError> {
    let pocket = admin(&state, &session).await?;
    let user = pocket.user(&id).await?;
    let passkeys = pocket.passkeys(&id).await?;
    let sessions = SessionRepo::new(state.pool.clone())
        .list_for_sub(&session.oidc_iss, &id)
        .await?;
    Ok(Json(UserDetailDto {
        user: user_dto(&state, &session.oidc_iss, &user).await?,
        passkeys: passkeys.iter().map(PasskeyDto::from).collect(),
        sessions,
    }))
}

async fn update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<AdminProfileBody>,
) -> Result<Json<UserDto>, ApiError> {
    let pocket = admin(&state, &session).await?;
    let profile = ProfileBody {
        display_name: body.display_name,
        email: body.email,
    };
    // A rename alone gives neither.
    let mut fields = match body.username {
        Some(_) if profile.display_name.is_none() && profile.email.is_none() => {
            UserFields::default()
        }
        _ => profile.into_fields()?,
    };
    let mut sensitive = check_email_change(&state, &pocket, &id, fields.email.as_deref()).await?;
    if let Some(username) = body.username {
        sensitive |= check_rename(&state, &pocket, &id, &username).await?;
        fields.username = Some(username);
    }
    // One proof is used once, whatever it is asked for.
    if sensitive {
        step_up(&state, &headers).await?;
    }
    let user = pocket.update_user(&id, &fields).await?;
    pocket.sync_scim().await;
    Ok(Json(user_dto(&state, &session.oidc_iss, &user).await?))
}

async fn disable_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<Json<UserDto>, ApiError> {
    let pocket = admin(&state, &session).await?;
    not_yourself(&session, &id)?;
    pocket.user(&id).await?;
    step_up(&state, &headers).await?;
    // Two administrators may be at each other: one at a time, and the second is checked again.
    let _one_at_a_time = state.admin_removal.lock().await;
    admin(&state, &session).await?;
    let user = pocket
        .update_user(
            &id,
            &UserFields {
                disabled: Some(true),
                ..UserFields::default()
            },
        )
        .await?;
    end_sessions_of(&state, &session.oidc_iss, &id).await;
    pocket.sync_scim().await;
    Ok(Json(user_dto(&state, &session.oidc_iss, &user).await?))
}

async fn enable_user(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<Json<UserDto>, ApiError> {
    let pocket = admin(&state, &session).await?;
    let user = pocket
        .update_user(
            &id,
            &UserFields {
                disabled: Some(false),
                ..UserFields::default()
            },
        )
        .await?;
    pocket.sync_scim().await;
    Ok(Json(user_dto(&state, &session.oidc_iss, &user).await?))
}

/// Grants or removes the Pocket ID administrator flag. The appointed administrator stays an
/// administrator whatever the flag; the last administrator cannot be removed. Chat asks
/// Pocket ID on every check ([`PocketAdmins`]), so the change is effective at once.
async fn set_user_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<AdminBody>,
) -> Result<Json<UserDto>, ApiError> {
    let pocket = admin(&state, &session).await?;
    // Against an administrator deleting their account at the same moment.
    let _one_at_a_time = state.admin_removal.lock().await;
    let target = pocket.user(&id).await?;
    if body.admin && !target.is_admin {
        step_up(&state, &headers).await?;
    }
    let appointed = appointed_admin(&state.pool).await?;
    let appointed = appointed.as_deref();
    if !body.admin && is_admin_user(appointed, &target) {
        let other = has_other_admin(&pocket, appointed, &id).await?;
        // Dropping the flag of the appointed administrator changes nothing, so it is always allowed.
        let by_config = is_admin_user(
            appointed,
            &PocketUser {
                is_admin: false,
                ..target.clone()
            },
        );
        if !other && !by_config {
            return Err(ApiError::new(ErrorCode::Conflict)
                .detail("the last server administrator cannot be removed"));
        }
    }
    let user = pocket
        .update_user(
            &id,
            &UserFields {
                is_admin: Some(body.admin),
                ..UserFields::default()
            },
        )
        .await?;
    tracing::info!(
        actor = %session.actor_fid,
        target = %id,
        admin = body.admin,
        "server administrator flag changed"
    );
    Ok(Json(user_dto(&state, &session.oidc_iss, &user).await?))
}

async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pocket = admin(&state, &session).await?;
    not_yourself(&session, &id)?;
    pocket.user(&id).await?;
    step_up(&state, &headers).await?;
    let _one_at_a_time = state.admin_removal.lock().await;
    admin(&state, &session).await?;
    // Sessions first: once the user is gone nothing maps their sessions back to them.
    end_sessions_of(&state, &session.oidc_iss, &id).await;
    pocket.delete_user(&id).await?;
    pocket.sync_scim().await;
    Ok(StatusCode::NO_CONTENT)
}

async fn user_login_link(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    AxumExtension(limiter): AxumExtension<Arc<Limiter>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<LinkDto>, ApiError> {
    let pocket = admin(&state, &session).await?;
    step_up(&state, &headers).await?;
    limiter.check(&session.actor_fid)?;
    let minutes = link_minutes(&body)?;
    let link = link_for(&pocket, &id, minutes).await?;
    record_link(&state, &id, "admin", &session, link.expires_at).await?;
    Ok(Json(link))
}

async fn remove_user_passkey(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path((id, passkey)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let pocket = admin(&state, &session).await?;
    step_up(&state, &headers).await?;
    pocket
        .delete_passkey(&id, &passkey)
        .await
        .map_err(|err| match err {
            AdminError::NotFound => ApiError::new(ErrorCode::NotFound).detail("no such passkey"),
            other => other.into(),
        })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_user_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<Json<RevokedDto>, ApiError> {
    admin(&state, &session).await?;
    step_up(&state, &headers).await?;
    let repo = SessionRepo::new(state.pool.clone());
    let count = repo.list_for_sub(&session.oidc_iss, &id).await?.len();
    end_sessions_of(&state, &session.oidc_iss, &id).await;
    Ok(Json(RevokedDto { revoked: count }))
}

async fn revoke_user_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path((id, record)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    admin(&state, &session).await?;
    let not_found = || ApiError::new(ErrorCode::NotFound).detail("no such session");
    let record: Uuid = record.parse().map_err(|_| not_found())?;
    step_up(&state, &headers).await?;
    let revoked = SessionRepo::new(state.pool.clone())
        .revoke_for_sub(&session.oidc_iss, &id, record)
        .await?
        .ok_or_else(not_found)?;
    terminate_gateway_sessions(&state, &[revoked]).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- signup links and settings

async fn list_signup_links(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<SignupLinkList>, ApiError> {
    let pocket = admin(&state, &session).await?;
    let tokens = pocket.signup_tokens().await?;
    Ok(Json(SignupLinkList {
        links: tokens
            .iter()
            .map(|t| SignupLinkDto::new(t, &pocket))
            .collect(),
    }))
}

async fn create_signup_link(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    AxumExtension(limiter): AxumExtension<Arc<Limiter>>,
    ApiJson(body): ApiJson<SignupLinkBody>,
) -> Result<(StatusCode, Json<SignupLinkDto>), ApiError> {
    let pocket = admin(&state, &session).await?;
    limiter.check(&session.actor_fid)?;
    let (hours, uses) = body.validated()?;
    let token = pocket
        .create_signup_token(&format!("{hours}h"), uses)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(SignupLinkDto::new(&token, &pocket)),
    ))
}

async fn delete_signup_link(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pocket = admin(&state, &session).await?;
    pocket.delete_signup_token(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

const SIGNUPS: &str = "allowUserSignups";
const LOGIN_CODES: &str = "emailOneTimeAccessAsUnauthenticatedEnabled";

async fn settings_dto(state: &AppState, pocket: &PocketAdmin) -> Result<SettingsDto, ApiError> {
    let policy = crate::chat::creation::current(&state.pool, &state.config.chat.creation).await?;
    let settings = pocket.settings().await?;
    let text = |key: &str| {
        settings
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
    };
    Ok(SettingsDto {
        community_creation: crate::chat::creation::policy_json(&policy),
        allow_signups: text(SIGNUPS).to_owned(),
        email_login_codes: text(LOGIN_CODES) == "true",
        smtp_configured: !text("smtpHost").is_empty(),
    })
}

async fn get_settings(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<SettingsDto>, ApiError> {
    let pocket = admin(&state, &session).await?;
    settings_dto(&state, &pocket).await.map(Json)
}

async fn patch_settings(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    ApiJson(body): ApiJson<SettingsPatch>,
) -> Result<Json<SettingsDto>, ApiError> {
    let pocket = admin(&state, &session).await?;
    let mut changes: Vec<(&str, &str)> = Vec::new();
    if let Some(mode) = body.allow_signups.as_deref() {
        if !matches!(mode, "disabled" | "withToken") {
            return Err(bad_field(
                "allow_signups",
                "must be \"disabled\" or \"withToken\"",
            ));
        }
        changes.push((SIGNUPS, mode));
    }
    if let Some(on) = body.email_login_codes {
        changes.push((LOGIN_CODES, if on { "true" } else { "false" }));
    }
    if !changes.is_empty() {
        pocket.update_settings(&changes).await?;
    }
    if let Some(change) = body.community_creation {
        let mut policy =
            crate::chat::creation::current(&state.pool, &state.config.chat.creation).await?;
        if let Some(local) = change.local {
            policy.local = LocalCreation::parse(&local).ok_or_else(|| {
                bad_field(
                    "community_creation.local",
                    "must be \"everyone\" or \"admins\"",
                )
            })?;
        }
        if let Some(foreign) = change.foreign {
            policy.foreign = ForeignCreation::parse(&foreign).ok_or_else(|| {
                bad_field(
                    "community_creation.foreign",
                    "must be \"nobody\", \"everyone\" or \"allowlist\"",
                )
            })?;
        }
        if let Some(allow) = change.foreign_allow {
            policy.foreign_allow = allow
                .iter()
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect();
            if policy
                .foreign_allow
                .iter()
                .any(|d| d.contains(['/', ' ', '@']))
            {
                return Err(bad_field(
                    "community_creation.foreign_allow",
                    "must be domain names",
                ));
            }
        }
        crate::chat::creation::store(&state.pool, &policy).await?;
    }
    settings_dto(&state, &pocket).await.map(Json)
}
