// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The HTTP routes of §7. Conventions, auth and errors are harmony-chat's (chat §5.1).

use axum::{
    Json, Router,
    extract::{FromRequestParts, Path, Query, State},
    http::{Method, StatusCode, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use harmony_core::gateway::ContinuityProfile;
use serde_json::Value;

use super::state::{CallsQuery, JoinBody, ModerateBody, RingBody, SelfBody, Voice};
use crate::chat::{
    Caller, ChatCode, ChatError,
    auth::{ChatJson, authenticate},
};

/// Runs the work of a request that changes something in its own task and waits for it: a client
/// that goes away (axum drops the handler's future) does not leave the change half done. A panic
/// of the work is an error answer.
async fn detached<T: Send + 'static>(
    work: impl Future<Output = Result<T, ChatError>> + Send + 'static,
) -> Result<T, ChatError> {
    tokio::spawn(work)
        .await
        .unwrap_or_else(|_| Err(ChatError::new(ChatCode::Internal, "internal error")))
}

pub(crate) fn routes() -> Router<Voice> {
    Router::new()
        .route("/ice-servers", get(ice_servers))
        .route("/channels/{cid}/voice", get(list).post(join).delete(leave))
        .route("/channels/{cid}/voice/me", patch(patch_self))
        .route("/channels/{cid}/voice/{fid}", patch(moderate))
        .route("/communities/{id}/members/{fid}/voice", patch(member_flags))
        .route("/channels/{cid}/call", get(call))
        .route("/channels/{cid}/call/ring", post(call_ring))
        .route("/channels/{cid}/call/decline", post(call_decline))
        .route("/channels/{cid}/calls", get(calls))
}

/// What a session under a continuity profile may do here (§9.2): read, and in the
/// availability profile also join, leave and change its own state. Ringing and moderation are
/// `CONTINUITY_RESTRICTED`.
fn continuity_allows(profile: ContinuityProfile, method: &Method, path: &str) -> bool {
    use harmony_core::continuity::Operation;
    if matches!(*method, Method::GET | Method::HEAD) {
        return profile.allows(Operation::ReadStoredData);
    }
    let live = (matches!(*method, Method::POST | Method::DELETE) && path.ends_with("/voice"))
        || (*method == Method::PATCH && path.ends_with("/voice/me"))
        || (*method == Method::POST && path.ends_with("/call/decline"));
    live && profile.allows(Operation::SendMessage)
}

/// The authenticated device, with the continuity rules of §9.2.
pub(crate) struct VoiceCaller(Caller);

impl FromRequestParts<Voice> for VoiceCaller {
    type Rejection = ChatError;

    async fn from_request_parts(parts: &mut Parts, voice: &Voice) -> Result<Self, ChatError> {
        authenticate(parts, voice.chat(), continuity_allows)
            .await
            .map(Self)
    }
}

async fn ice_servers(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
) -> Result<Json<Value>, ChatError> {
    voice.ice_servers_for(&caller).map(Json)
}

async fn list(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
    Path(cid): Path<String>,
) -> Result<Json<Value>, ChatError> {
    voice.list(&caller, &cid).await.map(Json)
}

async fn join(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
    Path(cid): Path<String>,
    ChatJson(body): ChatJson<JoinBody>,
) -> Result<Json<Value>, ChatError> {
    detached(async move { voice.join(&caller, &cid, body).await })
        .await
        .map(Json)
}

async fn leave(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
    Path(cid): Path<String>,
) -> Result<StatusCode, ChatError> {
    detached(async move { voice.leave(&caller, &cid).await }).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn patch_self(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
    Path(cid): Path<String>,
    ChatJson(body): ChatJson<SelfBody>,
) -> Result<Json<Value>, ChatError> {
    voice.patch_self(&caller, &cid, body).await.map(Json)
}

async fn moderate(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
    Path((cid, fid)): Path<(String, String)>,
    ChatJson(body): ChatJson<ModerateBody>,
) -> Result<Response, ChatError> {
    let moderated =
        detached(async move { voice.moderate(&caller, &cid, &fid, body).await }).await?;
    Ok(match moderated {
        Some(state) => Json(state).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

async fn member_flags(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
    Path((id, fid)): Path<(String, String)>,
    ChatJson(body): ChatJson<ModerateBody>,
) -> Result<Json<Value>, ChatError> {
    detached(async move { voice.member_flags(&caller, &id, &fid, body).await })
        .await
        .map(Json)
}

async fn call(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
    Path(cid): Path<String>,
) -> Result<Json<Value>, ChatError> {
    voice.call_get(&caller, &cid).await.map(Json)
}

async fn call_ring(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
    Path(cid): Path<String>,
    ChatJson(body): ChatJson<RingBody>,
) -> Result<Json<Value>, ChatError> {
    voice.call_ring(&caller, &cid, body).await.map(Json)
}

async fn call_decline(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
    Path(cid): Path<String>,
) -> Result<StatusCode, ChatError> {
    voice.call_decline(&caller, &cid).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn calls(
    State(voice): State<Voice>,
    VoiceCaller(caller): VoiceCaller,
    Path(cid): Path<String>,
    Query(query): Query<CallsQuery>,
) -> Result<Json<Value>, ChatError> {
    voice.calls_list(&caller, &cid, query).await.map(Json)
}
