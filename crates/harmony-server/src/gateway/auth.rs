// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Extension points of the gateway: who a token belongs to, and which service
//! channels a session may use.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;

use harmony_core::fid::Fid;
use harmony_core::gateway::{ChannelAction, ContinuityProfile, Envelope};
use harmony_core::session_id::SessionId;

/// A boxed future, so the gateway traits stay usable as trait objects.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// An authenticated session: the actor and the session of its ID-Cert
/// (core §6.4, §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionKey {
    /// The actor.
    pub fid: Fid,
    /// The session of the actor.
    pub session: SessionId,
}

impl SessionKey {
    /// A key for `fid` and `session`.
    #[must_use]
    pub const fn new(fid: Fid, session: SessionId) -> Self {
        Self { fid, session }
    }
}

/// Why a token was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// The token is unknown, expired, revoked or of the wrong kind.
    Invalid,
    /// The token could not be checked, for example because the database is down.
    Unavailable(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => f.write_str("invalid token"),
            Self::Unavailable(why) => write!(f, "authentication unavailable: {why}"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Turns the token of an Identify or Resume payload into a session.
///
/// The real implementation validates home server and foreign server access
/// tokens (core §6.4). Tests use a fake.
pub trait SessionAuthenticator: Send + Sync + 'static {
    /// Looks up the session a token identifies.
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>>;

    /// Like [`SessionAuthenticator::authenticate`], and says whether the session is in
    /// continuity mode (core §11). Authenticators that know of continuity override it.
    fn authenticate_session<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, Result<AuthenticatedSession, AuthError>> {
        Box::pin(async move {
            Ok(AuthenticatedSession {
                key: self.authenticate(token).await?,
                continuity: None,
            })
        })
    }
}

/// A session a token identified, and the continuity profile it operates under (core §11), if
/// any. Only foreign servers' sessions are ever in continuity mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedSession {
    /// The device.
    pub key: SessionKey,
    /// `None` under normal verification rules.
    pub continuity: Option<ContinuityProfile>,
}

/// Rejects every token, until a real authenticator is plugged in.
#[derive(Debug, Clone, Copy, Default)]
pub struct RejectAll;

impl SessionAuthenticator for RejectAll {
    fn authenticate<'a>(&'a self, _token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        Box::pin(async { Err(AuthError::Invalid) })
    }
}

/// Decides whether a session may open a service channel (core §10.3).
pub trait ServicePolicy: Send + Sync + 'static {
    /// Checks `action` on `service` for `session`. The error text goes to the
    /// client in the Service Channel ACK.
    fn check<'a>(
        &'a self,
        session: &'a SessionKey,
        service: &'a str,
        action: ChannelAction,
    ) -> BoxFuture<'a, Result<(), String>>;
}

/// Lets every session subscribe to a fixed set of services.
#[derive(Debug, Clone, Default)]
pub struct StaticServices(pub HashSet<String>);

impl StaticServices {
    /// A policy that allows the named services.
    #[must_use]
    pub fn new<I, S>(services: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(services.into_iter().map(Into::into).collect())
    }
}

impl ServicePolicy for StaticServices {
    fn check<'a>(
        &'a self,
        _session: &'a SessionKey,
        service: &'a str,
        action: ChannelAction,
    ) -> BoxFuture<'a, Result<(), String>> {
        let known = action == ChannelAction::Unsubscribe || self.0.contains(service);
        Box::pin(async move {
            if known {
                Ok(())
            } else {
                Err("Service not found".to_owned())
            }
        })
    }
}

/// What a [`ServiceHooks::command`] call did with a client message.
#[derive(Debug)]
pub enum Handled {
    /// The namespace belongs to no extension that registered hooks.
    No,
    /// The extension handled it, optionally answering with an event for the session (such as
    /// a command error).
    Yes(Option<Envelope>),
}

/// Lets an extension take part in the lifetime of its service channel: it hears about
/// subscriptions and connection ends, and receives the messages its namespace sends (core
/// §10.7.1.1). Every method has a no-op default.
pub trait ServiceHooks: Send + Sync + 'static {
    /// `key` subscribed to `service`; the Service Channel ACK was queued before this call.
    fn subscribed<'a>(&'a self, _key: &'a SessionKey, _service: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// `key` left `service`.
    fn unsubscribed<'a>(&'a self, _key: &'a SessionKey, _service: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// A client message of an extension namespace.
    fn command<'a>(
        &'a self,
        _key: &'a SessionKey,
        _envelope: &'a Envelope,
    ) -> BoxFuture<'a, Handled> {
        Box::pin(async { Handled::No })
    }

    /// The connection of `key` ended (the session may still be resumed).
    fn disconnected<'a>(&'a self, _key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// The session `key` was disconnected for longer than the resume window and is gone: the
    /// extension drops what it kept for a resume.
    fn expired<'a>(&'a self, _key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// The device of `key` was retired because its session ended or its certificate stopped
    /// being valid: the extension should remove it from whatever it holds for it.
    fn device_retired<'a>(&'a self, _key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// The server of the device of `key` was blocked. Like [`Self::device_retired`], but the
    /// device may come back, and the groups are told of by [`Self::group_changed`].
    fn device_shut_out<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        self.device_retired(key)
    }

    /// Who belongs in the MLS group changed with a block.
    fn group_changed<'a>(&'a self, _group_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// A block left the DM of `channel_id` as nothing but a request from blocked people.
    fn request_dropped<'a>(&'a self, _channel_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// An administrator closed the community: its members are told it is gone.
    fn community_closed<'a>(&'a self, _community_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// A closed community was opened again.
    fn community_opened<'a>(&'a self, _community_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// An administrator deletes a closed community for good. `false`: that failed.
    fn delete_community<'a>(&'a self, _community_id: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }

    /// `key` resumed its session and is still subscribed to `services`.
    fn resumed<'a>(&'a self, _key: &'a SessionKey, _services: &'a [String]) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// The session `key` was moved to the continuity `profile` (`None`: back to normal
    /// rules), core §11.2.
    fn continuity_changed<'a>(
        &'a self,
        _key: &'a SessionKey,
        _profile: Option<ContinuityProfile>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// Several extensions' hooks, called in order.
pub(crate) struct HookChain(pub Vec<std::sync::Arc<dyn ServiceHooks>>);

impl ServiceHooks for HookChain {
    fn community_closed<'a>(&'a self, community_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.community_closed(community_id).await;
            }
        })
    }

    fn community_opened<'a>(&'a self, community_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.community_opened(community_id).await;
            }
        })
    }

    fn delete_community<'a>(&'a self, community_id: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let mut done = true;
            for hooks in &self.0 {
                done &= hooks.delete_community(community_id).await;
            }
            done
        })
    }

    fn subscribed<'a>(&'a self, key: &'a SessionKey, service: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.subscribed(key, service).await;
            }
        })
    }

    fn unsubscribed<'a>(&'a self, key: &'a SessionKey, service: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.unsubscribed(key, service).await;
            }
        })
    }

    fn command<'a>(
        &'a self,
        key: &'a SessionKey,
        envelope: &'a Envelope,
    ) -> BoxFuture<'a, Handled> {
        Box::pin(async move {
            for hooks in &self.0 {
                if let Handled::Yes(reply) = hooks.command(key, envelope).await {
                    return Handled::Yes(reply);
                }
            }
            Handled::No
        })
    }

    fn disconnected<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.disconnected(key).await;
            }
        })
    }

    fn device_shut_out<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.device_shut_out(key).await;
            }
        })
    }

    fn group_changed<'a>(&'a self, group_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.group_changed(group_id).await;
            }
        })
    }

    fn request_dropped<'a>(&'a self, channel_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.request_dropped(channel_id).await;
            }
        })
    }

    fn expired<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.expired(key).await;
            }
        })
    }

    fn device_retired<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.device_retired(key).await;
            }
        })
    }

    fn resumed<'a>(&'a self, key: &'a SessionKey, services: &'a [String]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.resumed(key, services).await;
            }
        })
    }

    fn continuity_changed<'a>(
        &'a self,
        key: &'a SessionKey,
        profile: Option<ContinuityProfile>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for hooks in &self.0 {
                hooks.continuity_changed(key, profile).await;
            }
        })
    }
}

/// Events a session is sent right after it identified (not when it resumes),
/// for things it may have missed while it was away, such as a server
/// certificate change (core §9.3).
pub trait Greeter: Send + Sync + 'static {
    /// The events for a session that just identified, oldest first.
    fn greet<'a>(
        &'a self,
        session: &'a SessionKey,
    ) -> BoxFuture<'a, Vec<harmony_core::gateway::Envelope>>;

    /// The events a session that resumed needs besides the replayed ones: its continuity state
    /// (core §11.3).
    fn resumed<'a>(
        &'a self,
        _session: &'a SessionKey,
    ) -> BoxFuture<'a, Vec<harmony_core::gateway::Envelope>> {
        Box::pin(async { Vec::new() })
    }
}

/// Says nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct Silent;

impl Greeter for Silent {
    fn greet<'a>(
        &'a self,
        _: &'a SessionKey,
    ) -> BoxFuture<'a, Vec<harmony_core::gateway::Envelope>> {
        Box::pin(async { Vec::new() })
    }
}
