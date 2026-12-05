// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Automated actors of the signed-in person (core §6.9): `/me/bots`. Making and deleting a bot
//! and its keys are sensitive actions (core §6.6), because a bot is a standing way into
//! whatever its owner lets it join. Bots themselves cannot use these routes.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use harmony_core::{device_auth::generate_bot_key, fid::Fid};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{bad_field, step_up};
use crate::{
    AppState,
    auth::{AuthSession, hash_secret, terminate_gateway_sessions},
    error::{ApiError, ApiJson, ErrorCode},
    repo::{BOT_ISS, BotRepo, BotRow, CreateError, KeyRow, NewKey, sessions::AuthenticatedSession},
};

#[derive(Serialize)]
pub struct KeyDto {
    id: String,
    name: String,
    hint: String,
    created_at: i64,
    last_used_at: Option<i64>,
}

#[derive(Serialize)]
pub struct BotDto {
    id: String,
    username: String,
    fid: String,
    name: String,
    created_at: i64,
    keys: Vec<KeyDto>,
}

#[derive(Serialize)]
pub struct BotList {
    bots: Vec<BotDto>,
}

#[derive(Serialize)]
pub struct Created {
    bot: BotDto,
    /// The new key's secret. Shown this once; only a hash is kept.
    secret: String,
}

#[derive(Serialize)]
pub struct KeyCreated {
    key: KeyDto,
    secret: String,
}

#[derive(Deserialize)]
pub struct NewBot {
    username: String,
    name: Option<String>,
}

#[derive(Deserialize)]
pub struct NewKeyBody {
    name: Option<String>,
}

fn key_dto(key: KeyRow) -> KeyDto {
    KeyDto {
        id: key.id.to_string(),
        name: key.name,
        hint: key.hint,
        created_at: key.created_at,
        last_used_at: key.last_used_at,
    }
}

fn bot_dto(bot: BotRow, keys: Vec<KeyRow>, domain: &str) -> BotDto {
    BotDto {
        id: bot.id.to_string(),
        fid: format!("{}@{domain}", bot.localpart),
        username: bot.localpart,
        name: bot.name,
        created_at: bot.created_at,
        keys: keys.into_iter().map(key_dto).collect(),
    }
}

fn people_only(session: &AuthenticatedSession) -> Result<(), ApiError> {
    if session.oidc_iss == BOT_ISS {
        Err(ApiError::new(ErrorCode::Forbidden)
            .detail("an automated actor cannot manage automated actors"))
    } else {
        Ok(())
    }
}

fn not_found() -> ApiError {
    ApiError::new(ErrorCode::NotFound).detail("no such bot")
}

fn parse_id(id: &str) -> Result<Uuid, ApiError> {
    id.parse().map_err(|_| not_found())
}

fn label(name: Option<&str>, field: &str, default: &str) -> Result<String, ApiError> {
    let name = name.map_or(default, str::trim);
    let name = if name.is_empty() { default } else { name };
    if name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(bad_field(
            field,
            "at most 64 characters, without control characters",
        ));
    }
    Ok(name.to_owned())
}

/// A key with its secret, ready to store.
struct Secret {
    id: Uuid,
    value: String,
    hash: Vec<u8>,
    hint: String,
}

fn new_secret() -> Secret {
    let secret = generate_bot_key(&mut OsRng);
    Secret {
        id: Uuid::new_v4(),
        hash: hash_secret(&secret),
        hint: secret.chars().skip(secret.chars().count() - 4).collect(),
        value: secret,
    }
}

impl Secret {
    fn stored<'a>(&'a self, name: &'a str) -> NewKey<'a> {
        NewKey {
            id: self.id,
            name,
            hash: &self.hash,
            hint: &self.hint,
        }
    }
}

fn create_error(err: CreateError, what: &str) -> ApiError {
    match err {
        CreateError::Taken => ApiError::new(ErrorCode::Conflict).detail("this username is taken"),
        CreateError::Limit => ApiError::new(ErrorCode::Conflict)
            .detail(format!("the limit of {what} is reached; delete one first")),
        CreateError::Db(err) => err.into(),
    }
}

pub async fn list(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
) -> Result<Json<BotList>, ApiError> {
    people_only(&session)?;
    let repo = BotRepo::new(state.pool.clone());
    let mut bots = Vec::new();
    for bot in repo.list(&session.actor_fid).await? {
        let keys = repo.keys(bot.id).await?;
        bots.push(bot_dto(bot, keys, &state.config.domain));
    }
    Ok(Json(BotList { bots }))
}

pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    ApiJson(body): ApiJson<NewBot>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    people_only(&session)?;
    let username = body.username.trim().to_lowercase();
    let fid: Result<Fid, _> = format!("{username}@{}", state.config.domain).parse();
    if fid.is_err() || username.is_empty() {
        return Err(bad_field(
            "username",
            "letters, digits and . _ % + - only, at most 160 characters",
        ));
    }
    let name = label(body.name.as_deref(), "name", &username)?;
    step_up(&state, &headers).await?;
    let secret = new_secret();
    let id = Uuid::new_v4();
    let repo = BotRepo::new(state.pool.clone());
    repo.create(
        id,
        &session.actor_fid,
        &username,
        &name,
        &secret.stored("default"),
    )
    .await
    .map_err(|err| create_error(err, "bots"))?;
    let bot = repo
        .get(&session.actor_fid, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::Internal))?;
    let keys = repo.keys(id).await?;
    Ok((
        StatusCode::CREATED,
        Json(Created {
            bot: bot_dto(bot, keys, &state.config.domain),
            secret: secret.value,
        }),
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    people_only(&session)?;
    let id = parse_id(&id)?;
    let repo = BotRepo::new(state.pool.clone());
    repo.get(&session.actor_fid, id)
        .await?
        .ok_or_else(not_found)?;
    step_up(&state, &headers).await?;
    let ended = repo
        .delete(&session.actor_fid, id)
        .await?
        .ok_or_else(not_found)?;
    terminate_gateway_sessions(&state, &ended).await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn add_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<NewKeyBody>,
) -> Result<(StatusCode, Json<KeyCreated>), ApiError> {
    people_only(&session)?;
    let id = parse_id(&id)?;
    let name = label(body.name.as_deref(), "name", "key")?;
    let repo = BotRepo::new(state.pool.clone());
    repo.get(&session.actor_fid, id)
        .await?
        .ok_or_else(not_found)?;
    step_up(&state, &headers).await?;
    let secret = new_secret();
    repo.add_key(id, &secret.stored(&name))
        .await
        .map_err(|err| create_error(err, "keys"))?;
    let key = repo
        .keys(id)
        .await?
        .into_iter()
        .find(|k| k.id == secret.id)
        .ok_or_else(|| ApiError::new(ErrorCode::Internal))?;
    Ok((
        StatusCode::CREATED,
        Json(KeyCreated {
            key: key_dto(key),
            secret: secret.value,
        }),
    ))
}

pub async fn delete_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path((id, key)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    people_only(&session)?;
    let (id, key) = (parse_id(&id)?, parse_id(&key)?);
    let repo = BotRepo::new(state.pool.clone());
    repo.get(&session.actor_fid, id)
        .await?
        .ok_or_else(not_found)?;
    step_up(&state, &headers).await?;
    let ended = repo
        .revoke_key(id, key)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound).detail("no such key"))?;
    terminate_gateway_sessions(&state, &ended).await;
    Ok(StatusCode::NO_CONTENT)
}
