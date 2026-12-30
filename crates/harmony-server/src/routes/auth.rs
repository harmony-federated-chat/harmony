// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The witnessed login and session routes, below `/.p2/core/v1/`. The spec
//! (core §6) fixes no paths, see `docs/spec-notes.md`.

use std::time::Instant;

use axum::{
    Form, Json, Router,
    extract::{FromRequest, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use harmony_core::{
    auth::{CLIENT_HINT_MAX_CHARS, SessionRecord, TOKEN_TYPE, TokenResponse},
    pkce,
};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::{
    AppState,
    auth::{
        AuthSession, CODE_TTL_SECS, LOGIN_TTL_SECS, PASSKEY_WAIT_TTL_SECS, external_id,
        hash_secret, new_hsat,
        oidc::{AuthorizationRequest, OidcError},
        random_string,
        redirect::{self, RedirectError},
        terminate_gateway_sessions, unix_now,
    },
    capabilities::{CORE_BASE_PATH, Capabilities, Endpoint},
    error::{ApiError, ErrorCode, FieldError},
    idp::{OIDC_BACKCHANNEL_LOGOUT_PATH, OIDC_CALLBACK_PATH, pocket_admin::PocketAdmin},
    repo::sessions::{CodeOutcome, LoginAttempt, NewCode, NewSession, SessionRepo},
    routes::invite_page::{escape, html, limit_starts},
};

const AUTHORIZE: &str = "/auth/authorize";
const TOKEN: &str = "/auth/token";
const LOGOUT: &str = "/auth/logout";
const STEP_UP: &str = "/auth/step-up";
/// Where the identity provider's pages are: a web client cannot find it itself, because the
/// browser does not let it follow [`AUTHORIZE`] to another origin.
const PASSKEYS: &str = "/auth/passkeys";
const ONE_TIME_CODE: &str = "/auth/code/{code}";
/// Where a sign-in waits for the person's first passkey.
const ADD_PASSKEY: &str = "/auth/add-passkey";
/// Marks a login attempt that is a step-up (core §6.6.2): in `code_challenge`, followed by the
/// session's record ID. A login's own challenge never contains a colon.
const STEP_UP_MARK: &str = "step-up:";
const SESSIONS: &str = "/sessions";
const MAX_CLIENT_STATE: usize = 512;
/// How long a logout token ID is remembered against replay.
const JTI_TTL_SECS: i64 = 3600;

/// Lists the endpoints in the capabilities response.
pub fn register(capabilities: &mut Capabilities) {
    let full = |path: &str| format!("{CORE_BASE_PATH}{path}");
    capabilities.register_endpoint(Endpoint::get(full(AUTHORIZE)));
    capabilities.register_endpoint(Endpoint::get(OIDC_CALLBACK_PATH));
    capabilities.register_endpoint(Endpoint::post(full(TOKEN)));
    capabilities.register_endpoint(Endpoint::post(OIDC_BACKCHANNEL_LOGOUT_PATH));
    capabilities.register_endpoint(Endpoint::post(full(LOGOUT)));
    capabilities.register_endpoint(Endpoint::post(full(STEP_UP)));
    capabilities.register_endpoint(Endpoint::get(full(PASSKEYS)));
    capabilities.register_endpoint(Endpoint::get(full(ONE_TIME_CODE)));
    capabilities.register_endpoint(Endpoint::get(full(SESSIONS)));
    capabilities.register_endpoint(Endpoint::new(&axum::http::Method::DELETE, full(SESSIONS)));
    capabilities.register_endpoint(Endpoint::new(
        &axum::http::Method::DELETE,
        full("/sessions/{id}"),
    ));
}

/// Relative to the core base path.
fn relative(full: &str) -> &str {
    full.strip_prefix(CORE_BASE_PATH)
        .expect("path is below core")
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(AUTHORIZE, get(authorize))
        .route(relative(OIDC_CALLBACK_PATH), get(callback))
        .route(TOKEN, post(token))
        .route(
            relative(OIDC_BACKCHANNEL_LOGOUT_PATH),
            post(backchannel_logout),
        )
        .route(LOGOUT, post(logout))
        .route(STEP_UP, post(step_up))
        .route(PASSKEYS, get(passkeys_page))
        .route(ADD_PASSKEY, get(add_passkey_page))
        .route(ONE_TIME_CODE, get(one_time_code_page))
        .route(SESSIONS, get(list_sessions).delete(revoke_all))
        .route("/sessions/{id}", delete(revoke_one))
}

/// `Form` whose rejections are `ApiError`s.
struct ApiForm<T>(T);

impl<T: serde::de::DeserializeOwned, S: Send + Sync> FromRequest<S> for ApiForm<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        Form::<T>::from_request(request, state)
            .await
            .map(|Form(value)| Self(value))
            .map_err(|_| {
                ApiError::new(ErrorCode::BadRequest)
                    .detail("expected a form-encoded body with the documented fields")
            })
    }
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The identity provider's page where the user adds and renames passkeys.
async fn passkeys_page(State(state): State<AppState>) -> Response {
    identity_provider_page(&state, "settings/account")
}

/// Signs in at the identity provider with a one-time code. Only what has the form of such a
/// code is passed on, so this redirects nowhere else.
async fn one_time_code_page(
    State(state): State<AppState>,
    Path(code): Path<String>,
) -> Result<Response, ApiError> {
    let is_code = (4..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !is_code {
        return Err(ApiError::new(ErrorCode::NotFound));
    }
    Ok(identity_provider_page(&state, &format!("lc/{code}")))
}

/// A redirect to `page` of the bundled identity provider, as browsers reach it.
fn identity_provider_page(state: &AppState, page: &str) -> Response {
    let Some(pocket_id) = state.config.pocket_id.as_ref() else {
        // A browser shows this: the apps open these addresses in a tab.
        return super::invite_page::html(
            StatusCode::NOT_FOUND,
            "Not available on this server",
            "<p>This server has no passkey page or one-time codes of its own. Change passkeys \
             at the identity provider you sign in with.</p>",
        );
    };
    let url = format!("{}/{page}", pocket_id.public_url.trim_end_matches('/'));
    let headers = [
        (header::LOCATION, url),
        (header::REFERRER_POLICY, "no-referrer".to_owned()),
    ];
    no_store((StatusCode::FOUND, headers).into_response())
}

#[derive(Deserialize)]
struct AuthorizeParams {
    response_type: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    client_hint: Option<String>,
}

/// Step 1: a public client starts the login (core §6.7). Everything is
/// validated before anything is stored, and an invalid request is answered
/// directly, never redirected, because its redirect URI cannot be trusted.
async fn authorize(
    State(state): State<AppState>,
    Query(params): Query<AuthorizeParams>,
    request: Request,
) -> Result<Response, ApiError> {
    limit_starts(&state, "sign-ins", request.headers(), request.extensions())?;
    let mut errors = Vec::new();
    let mut bad = |field: &str, message: &str| errors.push(FieldError::new(field, message));
    if params.response_type.as_deref() != Some("code") {
        bad("response_type", "must be `code`");
    }
    let redirect_uri = params.redirect_uri.unwrap_or_default();
    if let Err(err) = redirect::validate(&redirect_uri, &state.config.public_url) {
        bad(
            "redirect_uri",
            match err {
                RedirectError::Invalid => "not a URL",
                RedirectError::Forbidden => "must not have a query, fragment or credentials",
                RedirectError::NotAllowed => {
                    "must be this server's web client callback or http://127.0.0.1:<port>/callback"
                }
            },
        );
    }
    let challenge = params.code_challenge.unwrap_or_default();
    if !pkce::is_valid_challenge(&challenge) {
        bad("code_challenge", "must be a 43 character S256 challenge");
    }
    if params.code_challenge_method.as_deref() != Some(pkce::METHOD_S256) {
        bad(
            "code_challenge_method",
            "must be `S256`; `plain` is not allowed",
        );
    }
    if params
        .state
        .as_ref()
        .is_some_and(|s| s.len() > MAX_CLIENT_STATE)
    {
        bad("state", "too long");
    }
    if params
        .client_hint
        .as_ref()
        .is_some_and(|h| h.chars().count() > CLIENT_HINT_MAX_CHARS)
    {
        bad("client_hint", "at most 128 characters");
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(errors));
    }

    let (_, url) = start_sign_in(
        &state,
        ClientLogin {
            redirect_uri,
            client_state: params.state,
            code_challenge: challenge,
            client_hint: params.client_hint.filter(|h| !h.is_empty()),
        },
        LOGIN_TTL_SECS,
    )
    .await?;
    Ok(no_store(Redirect::to(&url).into_response()))
}

/// What a client sent to start a login, already checked.
struct ClientLogin {
    redirect_uri: String,
    client_state: Option<String>,
    code_challenge: String,
    client_hint: Option<String>,
}

/// The same client again, for a new login.
impl From<LoginAttempt> for ClientLogin {
    fn from(attempt: LoginAttempt) -> Self {
        Self {
            redirect_uri: attempt.redirect_uri,
            client_state: attempt.client_state,
            code_challenge: attempt.code_challenge,
            client_hint: attempt.client_hint,
        }
    }
}

/// Stores a new login attempt and returns its `IdP` state and the `IdP` URL the browser goes to
/// for it.
async fn start_sign_in(
    state: &AppState,
    client: ClientLogin,
    ttl_secs: i64,
) -> Result<(String, String), ApiError> {
    let oidc = state.auth.oidc(&state.config, &state.pool).await?;
    let (idp_state, nonce) = (random_string(32), random_string(32));
    let verifier = pkce::verifier_from_random(&random_bytes());
    let attempt = LoginAttempt {
        nonce: nonce.clone(),
        idp_code_verifier: verifier.clone(),
        redirect_uri: client.redirect_uri,
        client_state: client.client_state,
        code_challenge: client.code_challenge,
        client_hint: client.client_hint,
    };
    SessionRepo::new(state.pool.clone())
        .create_login_attempt(&hash_secret(&idp_state), &attempt, ttl_secs)
        .await?;
    let url = oidc.authorization_url(&AuthorizationRequest {
        redirect_uri: &callback_url(state),
        state: &idp_state,
        nonce: &nonce,
        code_challenge: &pkce::challenge_s256(&verifier),
        fresh_login: false,
    });
    Ok((idp_state, url))
}

#[derive(Deserialize)]
struct StepUpBody {
    nonce: String,
    redirect_uri: String,
    state: Option<String>,
}

/// The client leg of a sensitive action (core §6.6.2). The client cannot talk to the `IdP`
/// itself: the server is the `IdP`'s confidential client and the only party whose callback the
/// `IdP` knows. So the client hands over the challenge nonce and its redirect URI, the server
/// answers with the `IdP` URL (`prompt=login`, `max_age=0`, that nonce), and after the browser
/// came back the callback redirects the client with the validated ID token, which the client
/// presents in `X-P2-Sensitive-Solution`. Requires the HSAT the challenge was issued to.
async fn step_up(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Json(body): Json<StepUpBody>,
) -> Result<Response, ApiError> {
    let mut errors = Vec::new();
    if !harmony_core::auth::SensitiveChallenge::nonce_is_valid(&body.nonce) {
        errors.push(FieldError::new("nonce", "not a challenge nonce"));
    }
    if redirect::validate(&body.redirect_uri, &state.config.public_url).is_err() {
        errors.push(FieldError::new(
            "redirect_uri",
            "must be this server's web client callback or http://127.0.0.1:<port>/callback",
        ));
    }
    if body
        .state
        .as_ref()
        .is_some_and(|s| s.len() > MAX_CLIENT_STATE)
    {
        errors.push(FieldError::new("state", "too long"));
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(errors));
    }
    let oidc = state.auth.oidc(&state.config, &state.pool).await?;
    let idp_state = random_string(32);
    let verifier = pkce::verifier_from_random(&random_bytes());
    SessionRepo::new(state.pool.clone())
        .create_login_attempt(
            &hash_secret(&idp_state),
            &LoginAttempt {
                nonce: body.nonce.clone(),
                idp_code_verifier: verifier.clone(),
                redirect_uri: body.redirect_uri,
                client_state: body.state,
                code_challenge: format!("{STEP_UP_MARK}{}", session.id),
                client_hint: None,
            },
            LOGIN_TTL_SECS,
        )
        .await?;
    let url = oidc.authorization_url(&AuthorizationRequest {
        redirect_uri: &callback_url(&state),
        state: &idp_state,
        nonce: &body.nonce,
        code_challenge: &pkce::challenge_s256(&verifier),
        fresh_login: true,
    });
    Ok(no_store(
        Json(serde_json::json!({ "authorize_url": url })).into_response(),
    ))
}

fn random_bytes() -> [u8; 32] {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

fn callback_url(state: &AppState) -> String {
    format!(
        "{}{OIDC_CALLBACK_PATH}",
        state.config.public_url.trim_end_matches('/')
    )
}

/// Redirects to the client with the given query pairs.
fn to_client(redirect_uri: &str, pairs: &[(&str, &str)]) -> Response {
    let mut url = Url::parse(redirect_uri).expect("stored redirect URIs are validated");
    url.query_pairs_mut().extend_pairs(pairs);
    no_store(Redirect::to(url.as_str()).into_response())
}

#[derive(Deserialize)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// What the client is told when the account cannot exist because of its name.
const NAME_TAKEN: &str = "this username is not available on this server; ask an administrator \
                          to change it";

/// Whether the bundled Pocket ID's user `sub` got no account because Harmony never gives their
/// name to a second one. `false` when that cannot be told.
async fn has_reserved_name(state: &AppState, sub: &str) -> bool {
    let Some(config) = &state.config.pocket_id else {
        return false;
    };
    let Ok(user) = PocketAdmin::new(config).user(sub).await else {
        return false;
    };
    state
        .actors()
        .blocked_by_reserved_name(&[(sub, &user.username)])
        .await
        .is_ok_and(|blocked| !blocked.is_empty())
}

/// Whether the bundled Pocket ID's user `sub` has to add a passkey before they can sign in.
/// `false` when that cannot be told: nobody is locked out because Pocket ID does not answer.
async fn lacks_passkey(state: &AppState, sub: &str) -> bool {
    let Some(config) = &state.config.pocket_id else {
        return false;
    };
    if !config.require_passkey {
        return false;
    }
    match PocketAdmin::new(config).passkeys(sub).await {
        Ok(passkeys) => passkeys.is_empty(),
        Err(err) => {
            tracing::warn!(error = %err, "passkeys unknown, the sign-in goes through");
            false
        }
    }
}

/// Sends somebody without a passkey to [`add_passkey_page`] instead of back to the client, with
/// a new login for the same client behind its "Continue". The page has its own address, so that
/// it survives a reload, which the callback's single-use state would not.
async fn wait_for_passkey(state: &AppState, client: ClientLogin) -> Result<Response, ApiError> {
    let (idp_state, _) = start_sign_in(state, client, PASSKEY_WAIT_TTL_SECS).await?;
    let url = format!(
        "{}{CORE_BASE_PATH}{ADD_PASSKEY}?state={idp_state}",
        state.config.public_url.trim_end_matches('/')
    );
    Ok(no_store(Redirect::to(&url).into_response()))
}

#[derive(Deserialize)]
struct AddPasskeyParams {
    state: String,
}

/// "Continue" opens the `IdP` for the waiting login attempt, so the passkeys are looked up
/// again. The attempt is only read here.
async fn add_passkey_page(
    State(state): State<AppState>,
    Query(params): Query<AddPasskeyParams>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let attempt = SessionRepo::new(state.pool.clone())
        .login_attempt(&hash_secret(&params.state))
        .await?
        // A step-up is not a sign-in that waits here.
        .filter(|a| !a.code_challenge.starts_with(STEP_UP_MARK));
    let Some(attempt) = attempt else {
        return unknown_login(&headers);
    };
    let oidc = state.auth.oidc(&state.config, &state.pool).await?;
    let continue_url = oidc.authorization_url(&AuthorizationRequest {
        redirect_uri: &callback_url(&state),
        state: &params.state,
        nonce: &attempt.nonce,
        code_challenge: &pkce::challenge_s256(&attempt.idp_code_verifier),
        fresh_login: false,
    });
    let passkeys = format!(
        "{}{CORE_BASE_PATH}{PASSKEYS}",
        state.config.public_url.trim_end_matches('/')
    );
    Ok(html(
        StatusCode::OK,
        "Add a passkey",
        &format!(
            "<p>You need a passkey to sign in to this server.</p>\
             <p><a class=\"button\" href=\"{}\" target=\"_blank\" rel=\"noopener\">\
             Add a passkey</a> <a class=\"button second\" href=\"{}\">Continue</a></p>",
            escape(&passkeys),
            escape(&continue_url),
        ),
    ))
}

/// Whether `issuer` is the bundled Pocket ID.
fn is_bundled(state: &AppState, issuer: &str) -> bool {
    state
        .config
        .pocket_id
        .as_ref()
        .is_some_and(|p| p.is_issuer(issuer))
}

/// The answer for a login attempt that is not there: a page for a browser, the problem document
/// for anything else.
fn unknown_login(headers: &HeaderMap) -> Result<Response, ApiError> {
    let browser = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));
    if browser {
        return Ok(html(
            StatusCode::BAD_REQUEST,
            "This sign-in has expired",
            "<p>Go back to the app and sign in again.</p>",
        ));
    }
    Err(ApiError::new(ErrorCode::BadRequest)
        .detail("this login is unknown or has expired, start again"))
}

/// Takes the login attempt that the `IdP`'s `state` names, if it is still waiting.
async fn take_attempt(
    repo: &SessionRepo,
    idp_state: Option<&str>,
) -> Result<Option<LoginAttempt>, ApiError> {
    Ok(match idp_state {
        Some(s) => repo.take_login_attempt(&hash_secret(s)).await?,
        None => None,
    })
}

/// Step 2: the `IdP` sends the browser back. A phone with the app installed may open this address
/// twice at once, in the browser and in the app, and either may be the one that is left: the
/// same address gets the same answer for a short time ([`LoginAnswers`]).
async fn callback(
    State(state): State<AppState>,
    Query(params): Query<CallbackParams>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let key =
        hash_secret(&serde_json::json!([params.state, params.code, params.error]).to_string());
    let slot = state.login_answers.slot(&key, Instant::now());
    let mut answer = slot.lock_owned().await;
    if let Some(location) = answer.as_deref() {
        return Ok(no_store(Redirect::to(location).into_response()));
    }
    // A task of its own: the login is used up even if the browser that asked first gives up.
    tokio::spawn(async move {
        let response = answer_callback(&state, params, &headers).await;
        *answer = response
            .as_ref()
            .ok()
            .and_then(|r| r.headers().get(header::LOCATION))
            .and_then(|l| l.to_str().ok())
            .map(str::to_owned);
        if answer.is_none() {
            state.login_answers.forget(&key);
        }
        response
    })
    .await
    .unwrap_or_else(|err| {
        tracing::error!(error = %err, "the login callback failed");
        Err(ApiError::new(ErrorCode::Internal))
    })
}

/// The server, not the client, exchanges the code (core §6.1), maps the identity to an actor,
/// commits a pending session record and hands the client its own authorization code.
async fn answer_callback(
    state: &AppState,
    params: CallbackParams,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let repo = SessionRepo::new(state.pool.clone());
    let Some(attempt) = take_attempt(&repo, params.state.as_deref()).await? else {
        return unknown_login(headers);
    };
    let client_state = attempt.client_state.as_deref();
    let deny = |error: &str| {
        let mut pairs = vec![("error", error)];
        pairs.extend(client_state.map(|s| ("state", s)));
        to_client(&attempt.redirect_uri, &pairs)
    };

    if params.error.is_some() {
        return Ok(deny("access_denied"));
    }
    let Some(code) = params.code else {
        return Ok(deny("access_denied"));
    };
    let oidc = state.auth.oidc(&state.config, &state.pool).await?;
    let login = match oidc
        .exchange_code(
            &code,
            &attempt.idp_code_verifier,
            &callback_url(state),
            &attempt.nonce,
            unix_now(),
        )
        .await
    {
        Ok(login) => login,
        Err(err) => {
            tracing::warn!(error = %err, "OIDC code exchange failed");
            return Ok(deny(match err {
                OidcError::Unavailable(_) => "temporarily_unavailable",
                _ => "access_denied",
            }));
        }
    };

    if attempt.code_challenge.starts_with(STEP_UP_MARK) {
        // A step-up proves a fresh login of an identity the session already has; the
        // session check happens when the proof is presented.
        let mut pairs = vec![("id_token", login.id_token.as_str())];
        pairs.extend(client_state.map(|s| ("state", s)));
        return Ok(to_client(&attempt.redirect_uri, &pairs));
    }
    let Some(actors) = state.auth.actors() else {
        tracing::error!("no actor lookup is installed, login is impossible");
        return Ok(deny("temporarily_unavailable"));
    };
    let sub = login.claims.sub.as_deref().unwrap_or_default();
    let bundled = is_bundled(state, oidc.issuer());
    let external = external_id(&login.claims.iss, sub, bundled);
    let mut found = actors.find_by_external_id(&external).await?;
    if found.is_none() && bundled {
        // A user created at Pocket ID reaches Harmony only when it pushes
        // SCIM, so ask it to now and wait briefly.
        found = state.auth.find_after_sync(&*actors, &external).await?;
    }
    let Some(fid) = found else {
        tracing::info!("login of an identity without an actor");
        if bundled && has_reserved_name(state, sub).await {
            let mut pairs = vec![
                ("error", "access_denied"),
                ("error_description", NAME_TAKEN),
            ];
            pairs.extend(client_state.map(|s| ("state", s)));
            return Ok(to_client(&attempt.redirect_uri, &pairs));
        }
        return Ok(deny("access_denied"));
    };

    if bundled && lacks_passkey(state, sub).await {
        return wait_for_passkey(state, attempt.into()).await;
    }

    let hs_code = random_string(32);
    let session = repo
        .create_pending_session(
            &NewSession {
                actor_fid: &fid.to_string(),
                iss: &login.claims.iss,
                sub,
                sid: login.claims.sid.as_deref(),
                scopes: &login.scopes,
                client_hint: attempt.client_hint.as_deref(),
            },
            &NewCode {
                code_hash: &hash_secret(&hs_code),
                redirect_uri: &attempt.redirect_uri,
                code_challenge: &attempt.code_challenge,
                ttl_secs: CODE_TTL_SECS,
            },
        )
        .await?;
    tracing::info!(%session, "pending session committed");
    let mut pairs = vec![("code", hs_code.as_str())];
    pairs.extend(client_state.map(|s| ("state", s)));
    Ok(to_client(&attempt.redirect_uri, &pairs))
}

#[derive(Deserialize)]
struct TokenParams {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
}

/// Step 3: the client redeems its code with the PKCE verifier and receives an
/// HSAT. The session record is committed (with the token hash) before the
/// token leaves the server (core §6.4.1).
async fn token(
    State(state): State<AppState>,
    ApiForm(params): ApiForm<TokenParams>,
) -> Result<Response, ApiError> {
    let grant = || ApiError::new(ErrorCode::BadRequest).detail("invalid_grant");
    if params.grant_type.as_deref() != Some("authorization_code") {
        return Err(ApiError::new(ErrorCode::BadRequest).detail("unsupported_grant_type"));
    }
    let (Some(code), Some(redirect_uri), Some(verifier)) =
        (params.code, params.redirect_uri, params.code_verifier)
    else {
        return Err(ApiError::new(ErrorCode::BadRequest)
            .detail("code, redirect_uri and code_verifier are required"));
    };
    let repo = SessionRepo::new(state.pool.clone());
    let redeemed = match repo.redeem_code(&hash_secret(&code)).await? {
        CodeOutcome::Redeemed(redeemed) => redeemed,
        CodeOutcome::Invalid => return Err(grant()),
        CodeOutcome::Reused(ended) => {
            terminate_gateway_sessions(&state, ended.as_slice()).await;
            return Err(grant());
        }
    };
    // A wrong verifier or redirect URI burns the code and the pending session.
    if redeemed.redirect_uri != redirect_uri || !pkce::verify(&verifier, &redeemed.code_challenge) {
        repo.revoke_by_id(redeemed.session).await?;
        return Err(grant());
    }
    let (access_token, hash) = new_hsat();
    let session: SessionRecord = repo
        .set_token(redeemed.session, &hash)
        .await?
        .ok_or_else(grant)?;
    let body = TokenResponse {
        access_token,
        token_type: TOKEN_TYPE.to_owned(),
        session,
    };
    Ok(no_store(Json(body).into_response()))
}

#[derive(Deserialize)]
struct LogoutParams {
    logout_token: Option<String>,
}

/// OIDC Back-Channel Logout 1.0: the `IdP` tells the server that a user logged
/// out; the matching sessions are revoked and their gateway connections
/// closed.
async fn backchannel_logout(
    State(state): State<AppState>,
    ApiForm(params): ApiForm<LogoutParams>,
) -> Result<Response, ApiError> {
    let bad = |why: &str| ApiError::new(ErrorCode::BadRequest).detail(why.to_owned());
    let token = params
        .logout_token
        .ok_or_else(|| bad("logout_token is required"))?;
    let oidc = state.auth.oidc(&state.config, &state.pool).await?;
    let claims = oidc
        .validator()
        .validate_logout_token(&token, unix_now())
        .await
        .map_err(|err| {
            tracing::info!(error = %err, "logout token rejected");
            bad("invalid logout token")
        })?;
    let repo = SessionRepo::new(state.pool.clone());
    let jti = claims.jti.as_deref().unwrap_or_default();
    let revoked = repo
        .logout_once(
            &claims.iss,
            jti,
            JTI_TTL_SECS,
            claims.sub.as_deref(),
            claims.sid.as_deref(),
        )
        .await?
        .ok_or_else(|| bad("logout token was already used"))?;
    tracing::info!(count = revoked.len(), "back-channel logout");
    terminate_gateway_sessions(&state, &revoked).await;
    Ok(no_store(StatusCode::OK.into_response()))
}

/// Revokes the calling session.
async fn logout(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<StatusCode, ApiError> {
    let revoked = SessionRepo::new(state.pool.clone())
        .revoke(&session.actor_fid, session.id)
        .await?
        .into_iter()
        .collect::<Vec<_>>();
    terminate_gateway_sessions(&state, &revoked).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct SessionList {
    sessions: Vec<SessionRecord>,
}

/// Core §6.4.1: the calling actor's own sessions, never their tokens.
async fn list_sessions(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<SessionList>, ApiError> {
    let sessions = SessionRepo::new(state.pool.clone())
        .list(&session.actor_fid, session.id)
        .await?;
    Ok(Json(SessionList { sessions }))
}

/// Revokes one of the caller's sessions.
async fn revoke_one(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let not_found = || ApiError::new(ErrorCode::NotFound).detail("no such session");
    let id: Uuid = id.parse().map_err(|_| not_found())?;
    let revoked = SessionRepo::new(state.pool.clone())
        .revoke(&session.actor_fid, id)
        .await?
        .ok_or_else(not_found)?;
    terminate_gateway_sessions(&state, &[revoked]).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RevokeAllParams {
    #[serde(default)]
    keep_current: bool,
}

#[derive(Serialize)]
struct Revoked {
    revoked: usize,
}

/// Revokes all of the caller's sessions, or all but the calling one with
/// `?keep_current=true`.
async fn revoke_all(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Query(params): Query<RevokeAllParams>,
) -> Result<Json<Revoked>, ApiError> {
    let keep = params.keep_current.then_some(session.id);
    let revoked = SessionRepo::new(state.pool.clone())
        .revoke_all(&session.actor_fid, keep)
        .await?;
    terminate_gateway_sessions(&state, &revoked).await;
    Ok(Json(Revoked {
        revoked: revoked.len(),
    }))
}
