// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the gateway glue calls: subscriptions to the `harmony-voice` service channel, the end
//! and resumption of gateway connections, and the `rtc.*` commands (§8).

use harmony_core::{
    gateway::{ContinuityProfile, Envelope, GatewayNamespace},
    namespace::Namespace,
};
use serde_json::{Value, json};

use super::state::Voice;
use crate::{
    chat::ChatError,
    gateway::{BoxFuture, GatewayState, Handled, ServiceHooks, SessionKey},
};

/// Opcode of commands (chat §6.2).
const OP_COMMAND: u16 = 1;
/// Opcode of command errors (chat §6.2).
const OP_COMMAND_ERROR: u16 = 2;

/// A handle on the voice extension for the rest of the server. Cheap to clone.
#[derive(Clone)]
pub struct VoiceHandle {
    voice: Voice,
}

impl std::fmt::Debug for VoiceHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceHandle").finish_non_exhaustive()
    }
}

impl VoiceHandle {
    pub(crate) const fn new(voice: Voice) -> Self {
        Self { voice }
    }

    /// Arms a gate at the named point of the voice state: code reaching it waits until the
    /// returned gate is released. Points: `join_flags_read`, `flags_committed`,
    /// `ready_built`.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn gate(&self, point: &'static str) -> std::sync::Arc<super::gates::Gate> {
        self.voice.gates.arm(point)
    }

    /// Wires the extension into the gateway, beside the chat extension's hooks.
    pub fn install(&self, gateway: &GatewayState) {
        gateway.add_hooks(std::sync::Arc::new(self.clone()));
    }

    /// The device subscribed to `harmony-voice`: it may join rooms now, and is sent
    /// `voice.ready` (§8.1).
    pub async fn subscribe(&self, fid: &str, session: &str) {
        self.voice.subscribed(fid, session).await;
    }

    /// The device left the service channel: its connection ends (reason `disconnected`).
    pub async fn unsubscribe(&self, fid: &str, session: &str) {
        self.voice.unsubscribed(fid, session).await;
    }

    /// The device's gateway connection closed. Unless it resumes within 30 s, its connection
    /// ends with reason `timeout` (§4.7).
    pub fn gateway_closed(&self, fid: &str, session: &str) {
        self.voice.detached(fid, session);
    }

    /// The device resumed its gateway session (§4.7): its connection stays.
    pub async fn gateway_resumed(&self, fid: &str, session: &str) {
        self.voice.resumed(fid, session).await;
    }

    /// The session's continuity profile changed (core §11.2; `None`: normal rules). A
    /// connection whose session enters the restricted profile ends with reason `permission`
    /// (voice §9.2).
    pub async fn continuity_changed(
        &self,
        fid: &str,
        session: &str,
        profile: Option<ContinuityProfile>,
    ) {
        self.voice.continuity_changed(fid, session, profile).await;
    }

    /// The device was retired: its connection ends (reason `permission`).
    pub async fn device_retired(&self, fid: &str, session: &str) {
        self.voice.retired(fid, session).await;
    }

    /// Handles a command of the service channel (`rtc.offer`, `rtc.answer`, `rtc.candidate`,
    /// `rtc.subscribe`, §8.3). An error becomes a Command Error.
    pub async fn command(
        &self,
        fid: &str,
        session: &str,
        name: &str,
        data: &Value,
    ) -> Result<(), ChatError> {
        self.voice.command(fid, session, name, data).await
    }

    fn namespace() -> Namespace {
        super::SERVICE
            .parse()
            .expect("the service name is a valid namespace")
    }
}

impl ServiceHooks for VoiceHandle {
    fn subscribed<'a>(&'a self, key: &'a SessionKey, service: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if service == super::SERVICE {
                self.subscribe(&key.fid.to_string(), key.session.as_ref())
                    .await;
            }
        })
    }

    fn unsubscribed<'a>(&'a self, key: &'a SessionKey, service: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if service == super::SERVICE {
                self.unsubscribe(&key.fid.to_string(), key.session.as_ref())
                    .await;
            }
        })
    }

    fn command<'a>(
        &'a self,
        key: &'a SessionKey,
        envelope: &'a Envelope,
    ) -> BoxFuture<'a, Handled> {
        Box::pin(async move {
            if envelope.n != GatewayNamespace::Extension(Self::namespace())
                || envelope.op != OP_COMMAND
            {
                return Handled::No;
            }
            let d = envelope.d.clone().unwrap_or(Value::Null);
            let name = d.get("t").and_then(Value::as_str).unwrap_or_default();
            let data = d.get("data").cloned().unwrap_or(Value::Null);
            let result = self
                .command(&key.fid.to_string(), key.session.as_ref(), name, &data)
                .await;
            Handled::Yes(result.err().map(|err| {
                let mut error =
                    json!({ "t": name, "code": err.code().as_str(), "message": err.to_string() });
                if !err.details().is_empty() {
                    error["details"] = Value::Object(err.details().clone());
                }
                Envelope::new(envelope.n.clone(), OP_COMMAND_ERROR, Some(error))
            }))
        })
    }

    fn disconnected<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.gateway_closed(&key.fid.to_string(), key.session.as_ref());
        })
    }

    fn device_retired<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.device_retired(&key.fid.to_string(), key.session.as_ref())
                .await;
        })
    }

    fn resumed<'a>(&'a self, key: &'a SessionKey, services: &'a [String]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if services.iter().any(|s| s == super::SERVICE) {
                self.gateway_resumed(&key.fid.to_string(), key.session.as_ref())
                    .await;
            }
        })
    }

    fn continuity_changed<'a>(
        &'a self,
        key: &'a SessionKey,
        profile: Option<ContinuityProfile>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.continuity_changed(&key.fid.to_string(), key.session.as_ref(), profile)
                .await;
        })
    }
}
