// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Helpers for tests of code that uses the chat extension: a token directory that implements
//! [`SessionAuthenticator`]. Not for production use.

use std::{collections::HashMap, sync::Mutex};

use harmony_core::{fid::Fid, session_id::SessionId};

use harmony_core::gateway::ContinuityProfile;

use crate::gateway::{
    AuthError, AuthenticatedSession, BoxFuture, SessionAuthenticator, SessionKey,
};

use super::{ChatHandle, access, error::ChatResult, scope, util};

/// Who can view which channel of the community, computed in one pass as [`super::util`] does it
/// for its diffs, and channel by channel. The two must agree.
///
/// # Errors
///
/// The database error.
pub async fn visibility_both(
    handle: &ChatHandle,
    community_id: &str,
) -> ChatResult<(util::Visibility, util::Visibility)> {
    let state = &handle.state;
    let mut each = util::Visibility::new();
    for channel in access::channels(state.pool(), community_id).await? {
        let viewers = access::channel_viewers(state, &channel).await?;
        each.insert(channel.id, viewers.into_iter().collect());
    }
    Ok((util::visibility(state, community_id).await?, each))
}

/// Whether `fid` is served the group, asked both ways: for that one actor, and by looking it up
/// among all who are served. The two must agree.
///
/// # Errors
///
/// The database error.
///
/// # Panics
///
/// If there is no such group.
pub async fn served_both(
    handle: &ChatHandle,
    group_id: &str,
    fid: &str,
) -> ChatResult<(bool, bool)> {
    let state = handle.state();
    let group = scope::group(state, group_id).await?.expect("the group");
    Ok((
        scope::serves_actor(state, &group, fid).await?,
        scope::served_actors(state, &group).await?.contains(fid),
    ))
}

/// Maps bearer tokens to devices.
#[derive(Debug, Default)]
pub struct StaticTokens {
    tokens: Mutex<HashMap<String, SessionKey>>,
    profiles: Mutex<HashMap<String, ContinuityProfile>>,
}

impl StaticTokens {
    /// Registers `token` for `(fid, session)`.
    ///
    /// # Panics
    ///
    /// If `fid` or `session` is invalid.
    pub fn insert(&self, token: &str, fid: &str, session: &str) {
        let key = SessionKey::new(
            fid.parse::<Fid>().expect("valid FID"),
            session.parse::<SessionId>().expect("valid session ID"),
        );
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(token.to_owned(), key);
    }

    /// Puts the session of `token` under a continuity profile (`None`: normal rules).
    pub fn set_profile(&self, token: &str, profile: Option<ContinuityProfile>) {
        let mut profiles = self
            .profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match profile {
            Some(p) => profiles.insert(token.to_owned(), p),
            None => profiles.remove(token),
        };
    }

    /// Forgets a token.
    pub fn remove(&self, token: &str) {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(token);
    }
}

impl SessionAuthenticator for StaticTokens {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        let found = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(token)
            .cloned();
        Box::pin(async move { found.ok_or(AuthError::Invalid) })
    }

    fn authenticate_session<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, Result<AuthenticatedSession, AuthError>> {
        let continuity = self
            .profiles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(token)
            .copied();
        let found = self.authenticate(token);
        Box::pin(async move {
            Ok(AuthenticatedSession {
                key: found.await?,
                continuity,
            })
        })
    }
}

/// A list of server administrators by FID.
#[derive(Debug, Default)]
pub struct StaticAdmins {
    fids: Mutex<Vec<String>>,
}

impl StaticAdmins {
    /// Makes `fid` a server administrator.
    pub fn insert(&self, fid: &str) {
        self.fids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(fid.to_owned());
    }
}

impl super::creation::ServerAdmins for StaticAdmins {
    fn is_admin<'a>(&'a self, fid: &'a str) -> BoxFuture<'a, bool> {
        let found = self
            .fids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|f| f == fid);
        Box::pin(async move { found })
    }
}
