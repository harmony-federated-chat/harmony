// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Custom status and activities (chat spec §2.19, §5.18). Both are plaintext to the host and
//! stored per host, so a change goes to every host the client uses, like read-receipt settings.

use std::collections::HashMap;
use std::sync::Arc;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::client::ChatClient;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::events::Event;
use super::hosts::Registry;
use super::inner::{ClientStorage, Inner};
use super::model::Presence;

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
    /// This actor's custom status and activity on its home server, with the custom emoji that
    /// another host in use has for it (§2.19.2).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn status(&self) -> ChatResult<UserStatus> {
        let status = self
            .inner
            .api
            .typed(Method::GET, "/me/status", &[], None)
            .await?;
        let fid = &self.registry.me.fid;
        Ok(self.registry.board().see(&self.inner.host, fid, status).0)
    }

    /// Changes the custom status and/or activity. Every host stores its own copy, so the change
    /// goes to every host the client uses; a host that does not know the custom emoji gets it
    /// without (§2.19.2). Returns the home server's status, with the emoji if another host
    /// took it.
    ///
    /// # Errors
    ///
    /// On any API error of the home server (other hosts that fail are skipped).
    pub async fn set_status(&self, update: &StatusUpdate) -> ChatResult<UserStatus> {
        let fid = &self.registry.me.fid;
        // What a host that does not answer had before must not come back.
        self.registry.board().forget(fid);
        for host in self.registry.all() {
            if !Arc::ptr_eq(&host, &self.inner)
                && let Ok(status) = put_status(&host, update).await
            {
                self.registry.board().see(&host.host, fid, status);
            }
        }
        let status = put_status(&self.inner, update).await?;
        Ok(self.registry.board().see(&self.inner.host, fid, status).0)
    }
}

/// What each host last said of each actor's status. Hosts that do not know a custom emoji have
/// the status without it (§2.19.2): of two versions that differ only by that, the one with the
/// emoji is the status, and it says which host its picture is at.
#[derive(Debug, Default)]
pub(super) struct StatusBoard(HashMap<String, HashMap<String, UserStatus>>);

impl StatusBoard {
    /// `host` says `status` of `fid`. What to show for them, and the host that is from.
    fn see(&mut self, host: &str, fid: &str, status: UserStatus) -> (UserStatus, String) {
        let said = self.0.entry(fid.to_owned()).or_default();
        said.insert(host.to_owned(), status.clone());
        match said.iter().find(|(_, other)| adds_emoji(other, &status)) {
            Some((from, other)) => (other.clone(), from.clone()),
            None => (status, host.to_owned()),
        }
    }

    fn forget(&mut self, fid: &str) {
        self.0.remove(fid);
    }

    /// `host` tells everything anew, except of `me`: that is also asked for by name.
    fn forget_host(&mut self, host: &str, me: &str) {
        for (fid, said) in &mut self.0 {
            if fid != me {
                said.remove(host);
            }
        }
    }
}

/// Whether `with` is `without` plus a custom emoji, as [`put_status`] makes the one of the other.
fn adds_emoji(with: &UserStatus, without: &UserStatus) -> bool {
    let (Some(a), Some(b)) = (&with.custom, &without.custom) else {
        return false;
    };
    let (Some(StatusEmoji::Custom { name, .. }), None) = (&a.emoji, &b.emoji) else {
        return false;
    };
    let same_text = match a.text.as_deref() {
        None | Some("") => b.text.as_deref() == Some(format!(":{name}:").as_str()),
        text => b.text.as_deref() == text,
    };
    same_text && a.expires_at == b.expires_at && with.activity == without.activity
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
    fn board(&self) -> std::sync::MutexGuard<'_, StatusBoard> {
        self.statuses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Puts the statuses an event of `host` tells together with what other hosts said.
    pub(super) fn merge_statuses(&self, host: &str, event: &mut Event) {
        let me = self.me.fid.as_str();
        let mut board = self.board();
        let presence = |board: &mut StatusBoard, p: &mut Presence| {
            host.clone_into(&mut p.host);
            // Its own offline, while invisible, says nothing about its status.
            if p.fid == me && p.status == "offline" {
                return;
            }
            let said = UserStatus {
                custom: p.custom_status.take(),
                activity: p.activity.take(),
            };
            let (shown, from) = board.see(host, &p.fid, said);
            (p.custom_status, p.activity, p.host) = (shown.custom, shown.activity, from);
        };
        match event {
            Event::Ready(ready) => {
                board.forget_host(host, me);
                for p in &mut ready.presences {
                    presence(&mut board, p);
                }
            }
            Event::Presence(p) => presence(&mut board, p),
            Event::StatusUpdated(status) => {
                *status = board.see(host, me, std::mem::take(status)).0;
            }
            _ => {}
        }
    }

    /// A host that has not heard from this actor has no status, so a newly used host gets the
    /// home server's (best effort, like the read-receipt opt-out). One that has the same status
    /// with a custom emoji, which the home server may not know, keeps it.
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
        let theirs = new
            .api
            .typed::<UserStatus>(Method::GET, "/me/status", &[], None)
            .await;
        if let Ok(theirs) = theirs
            && adds_emoji(&theirs, &status)
        {
            new.emit(Event::StatusUpdated(theirs));
            return;
        }
        if status != UserStatus::default() {
            let update = StatusUpdate {
                custom: status.custom.map(Some),
                activity: status.activity.map(Some),
            };
            let _ = put_status(new, &update).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(emoji: Option<StatusEmoji>, text: Option<&str>) -> UserStatus {
        UserStatus {
            custom: Some(CustomStatus {
                emoji,
                text: text.map(Into::into),
                expires_at: Some(9),
            }),
            activity: None,
        }
    }

    fn dog() -> StatusEmoji {
        StatusEmoji::Custom {
            community_id: "c".into(),
            id: "e".into(),
            name: "dog".into(),
        }
    }

    #[test]
    fn of_two_hosts_versions_the_one_with_the_emoji_is_shown_with_its_host() {
        let mut board = StatusBoard::default();
        let with = status(Some(dog()), None);
        let without = status(None, Some(":dog:"));
        let merged = board.see("b.test", "f", with.clone());
        assert_eq!(merged, (with.clone(), "b.test".to_owned()));
        // In either order, whichever host spoke last.
        let merged = board.see("a.test", "f", without.clone());
        assert_eq!(merged, (with.clone(), "b.test".to_owned()));
        let merged = board.see("b.test", "f", with.clone());
        assert_eq!(merged, (with, "b.test".to_owned()));
        // A change of anything else is a new status.
        let new = status(None, Some("Out"));
        let merged = board.see("a.test", "f", new.clone());
        assert_eq!(merged, (new, "a.test".to_owned()));
        // The emoji taken off at its own host is off.
        let merged = board.see("b.test", "f", without.clone());
        assert_eq!(merged, (without.clone(), "b.test".to_owned()));
        let merged = board.see("a.test", "f", without.clone());
        assert_eq!(merged, (without, "a.test".to_owned()));
    }

    #[test]
    fn a_host_that_starts_over_forgets_what_it_said_of_others() {
        let mut board = StatusBoard::default();
        board.see("b.test", "f", status(Some(dog()), Some("x")));
        board.see("b.test", "me", status(Some(dog()), Some("x")));
        board.forget_host("b.test", "me");
        let plain = status(None, Some("x"));
        assert_eq!(board.see("a.test", "f", plain.clone()).0, plain);
        assert_eq!(
            board.see("a.test", "me", plain).0,
            status(Some(dog()), Some("x"))
        );
    }
}
