// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Custom status and activities (chat spec §2.19, §5.18). Both are plaintext to the host and
//! stored per host, so a change goes to every host the client uses, like read-receipt settings.

use std::sync::Arc;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::client::ChatClient;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::hosts::Registry;
use super::inner::{ClientStorage, Inner};

/// The emoji of a custom status (§2.19.2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusEmoji {
    /// A Unicode emoji sequence (at most 32 bytes).
    Unicode(String),
    /// An emoji of a community of the host. Viewers who cannot see it show `:name:`.
    Custom {
        /// The community that owns it.
        community_id: String,
        /// The emoji's id.
        id: String,
        /// The emoji's name.
        name: String,
    },
}

/// A custom status: an emoji and/or a text of up to 128 characters.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct CustomStatus {
    /// The emoji.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emoji: Option<StatusEmoji>,
    /// The text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// When the host clears it (ms since the epoch; at most 7 days ahead). None: never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

/// The kind of an activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    /// "Playing …".
    Playing,
    /// "Listening to …".
    Listening,
    /// "Watching …".
    Watching,
    /// "Working on …".
    WorkingOn,
}

impl ActivityKind {
    /// The phrase before the text: "Playing", "Listening to", "Watching" or "Working on".
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Playing => "Playing",
            Self::Listening => "Listening to",
            Self::Watching => "Watching",
            Self::WorkingOn => "Working on",
        }
    }
}

/// What the actor is doing, typed by the actor.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Activity {
    /// The kind.
    pub kind: ActivityKind,
    /// The text, 1 to 128 characters.
    pub text: String,
}

/// An actor's custom status and activity on one host (§2.19.2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct UserStatus {
    /// The custom status, if any.
    #[serde(default)]
    pub custom: Option<CustomStatus>,
    /// The activity, if any.
    #[serde(default)]
    pub activity: Option<Activity>,
}

/// A change of the status: a part left at "unchanged" stays as it is; `Some(None)` clears it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[allow(clippy::option_option)]
pub struct StatusUpdate {
    #[serde(skip_serializing_if = "Option::is_none")]
    custom: Option<Option<CustomStatus>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    activity: Option<Option<Activity>>,
}

impl StatusUpdate {
    /// Sets (`Some`) or clears (`None`) the custom status.
    #[must_use]
    pub fn custom(mut self, custom: Option<CustomStatus>) -> Self {
        self.custom = Some(custom);
        self
    }

    /// Sets (`Some`) or clears (`None`) the activity.
    #[must_use]
    pub fn activity(mut self, activity: Option<Activity>) -> Self {
        self.activity = Some(activity);
        self
    }
}

impl<S: ClientStorage> ChatClient<S> {
    /// This actor's custom status and activity on its home server.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn status(&self) -> ChatResult<UserStatus> {
        self.inner
            .api
            .typed(Method::GET, "/me/status", &[], None)
            .await
    }

    /// Changes the custom status and/or activity. Every host stores its own copy, so the change
    /// goes to every host the client uses; a host that does not know the custom emoji gets it
    /// without (§2.19.2). Returns the home server's status.
    ///
    /// # Errors
    ///
    /// On any API error of the home server (other hosts that fail are skipped).
    pub async fn set_status(&self, update: &StatusUpdate) -> ChatResult<UserStatus> {
        for host in self.registry.all() {
            if !Arc::ptr_eq(&host, &self.inner) {
                let _ = put_status(&host, update).await;
            }
        }
        put_status(&self.inner, update).await
    }
}

/// `PUT /me/status` on `host`. A host takes only emoji of its own communities: one that refuses
/// the emoji gets the status without it, with `:name:` as the text if there is none.
async fn put_status<S: ClientStorage>(
    host: &Inner<S>,
    update: &StatusUpdate,
) -> ChatResult<UserStatus> {
    let put = async |update: &StatusUpdate| {
        let body = serde_json::to_value(update).unwrap_or_default();
        host.api
            .typed::<UserStatus>(Method::PUT, "/me/status", &[], Some(&body))
            .await
    };
    let refused = match put(update).await {
        Err(err) if refuses_emoji(&err) => err,
        other => return other,
    };
    let mut plain = update.clone();
    let Some(Some(custom)) = &mut plain.custom else {
        return Err(refused);
    };
    let Some(StatusEmoji::Custom { name, .. }) = custom.emoji.take() else {
        return Err(refused);
    };
    if custom.text.as_deref().is_none_or(|t| t.trim().is_empty()) {
        custom.text = Some(format!(":{name}:"));
    }
    put(&plain).await
}

fn refuses_emoji(err: &ChatError) -> bool {
    matches!(err, ChatError::Api { code: ChatErrorCode::ValidationFailed, details, .. }
        if details.get("field").and_then(Value::as_str) == Some("emoji"))
}

impl<S: ClientStorage> Registry<S> {
    /// A host that has not heard from this actor has no status, so a newly used host gets the
    /// home server's (best effort, like the read-receipt opt-out).
    pub(super) async fn carry_status(&self, new: &Arc<Inner<S>>) {
        let Some(home) = self.connected(&self.home_domain) else {
            return;
        };
        let Ok(status) = home
            .api
            .typed::<UserStatus>(Method::GET, "/me/status", &[], None)
            .await
        else {
            return;
        };
        if status != UserStatus::default() {
            let update = StatusUpdate {
                custom: status.custom.map(Some),
                activity: status.activity.map(Some),
            };
            let _ = put_status(new, &update).await;
        }
    }
}
