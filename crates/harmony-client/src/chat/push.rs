// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Push notifications and notification settings (chat spec §2.21, §5.20).
//!
//! A push subscription belongs to one host (the push service binds it to the host's VAPID key),
//! so a client subscribes once per host: [`ChatClient::vapid_key`] and
//! [`ChatClient::register_push_subscription`] address the home server, the `_on` variants the
//! host that serves a community or channel id. A push is content-free: [`decrypt_push`] turns
//! the body the push service delivers into a [`PushPayload`], after which the client connects
//! and fetches what happened itself.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use harmony_e2ee::webpush;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::client::ChatClient;
use super::error::{ChatError, ChatResult};
use super::inner::ClientStorage;

pub use harmony_e2ee::webpush::{SubscriptionKeys, WebPushError};

/// Makes the keys of a push subscription (P-256 key pair and `auth` secret), for clients that do
/// not get them from a browser or platform push API.
#[must_use]
pub fn generate_push_keys() -> SubscriptionKeys {
    webpush::generate_subscription_keys(&mut rand::rngs::OsRng)
}

/// A subscription as the host lists it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PushSubscription {
    pub id: String,
    pub session_id: String,
    pub endpoint: String,
    #[serde(default)]
    pub created_at: i64,
}

/// What a push says (§2.21.5); never any content.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PushPayload {
    pub v: u32,
    /// `message`, `mention` or `dm` (later `call`).
    pub kind: String,
    #[serde(default)]
    pub community_id: Option<String>,
    #[serde(default)]
    pub channel_id: Option<String>,
}

/// Decrypts the body of a push (RFC 8291) with the subscription's keys.
///
/// # Errors
///
/// [`WebPushError`] for wrong keys or a body that is damaged; [`WebPushError::Body`] also
/// when the plaintext is not a payload.
pub fn decrypt_push(body: &[u8], keys: &SubscriptionKeys) -> Result<PushPayload, WebPushError> {
    let plain = webpush::decrypt(body, &keys.secret, &keys.public, &keys.auth)?;
    serde_json::from_slice(&plain).map_err(|_| WebPushError::Body)
}

/// What wakes the member (§2.21.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NotificationLevel {
    All,
    Mentions,
    None,
}

/// The setting of one community or channel; `None` fields inherit.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct NotificationSetting {
    #[serde(default)]
    pub community_id: Option<String>,
    /// Only for channel settings.
    #[serde(default)]
    pub channel_id: Option<String>,
    #[serde(default)]
    pub level: Option<NotificationLevel>,
    /// Muted until then (ms since the epoch).
    #[serde(default)]
    pub muted_until: Option<i64>,
}

/// Every setting of the actor on one host.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct NotificationSettings {
    #[serde(default)]
    pub communities: Vec<NotificationSetting>,
    #[serde(default)]
    pub channels: Vec<NotificationSetting>,
}

/// A change of a setting, as `notification_settings.update` tells the actor's other devices.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NotificationSettingChange {
    /// `community` or `channel`.
    pub scope: String,
    pub id: String,
    #[serde(default)]
    pub community_id: Option<String>,
    #[serde(default)]
    pub level: Option<NotificationLevel>,
    #[serde(default)]
    pub muted_until: Option<i64>,
}

/// A change to a setting: absent fields stay, `Some(None)` clears.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[allow(clippy::option_option)]
pub struct NotificationUpdate {
    #[serde(skip_serializing_if = "Option::is_none")]
    level: Option<Option<NotificationLevel>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    muted_until: Option<Option<i64>>,
}

impl NotificationUpdate {
    /// Sets the level (`None` inherits).
    #[must_use]
    pub fn level(mut self, level: Option<NotificationLevel>) -> Self {
        self.level = Some(level);
        self
    }

    /// Mutes until `until` ms since the epoch (`None` unmutes).
    #[must_use]
    pub fn muted_until(mut self, until: Option<i64>) -> Self {
        self.muted_until = Some(until);
        self
    }
}

fn registration(endpoint: &str, keys: &SubscriptionKeys) -> Value {
    json!({ "endpoint": endpoint,
            "keys": { "p256dh": B64.encode(&keys.public), "auth": B64.encode(&keys.auth) } })
}

impl<S: ClientStorage> ChatClient<S> {
    /// The home server's VAPID public key (65 bytes), to subscribe at the push service with.
    ///
    /// # Errors
    ///
    /// Network or host errors.
    pub async fn vapid_key(&self) -> ChatResult<Vec<u8>> {
        self.vapid_key_of(&self.inner).await
    }

    /// The VAPID key of the host that serves community or channel `id`.
    ///
    /// # Errors
    ///
    /// Network or host errors.
    pub async fn vapid_key_on(&self, id: &str) -> ChatResult<Vec<u8>> {
        self.vapid_key_of(&self.on_id(id)).await
    }

    async fn vapid_key_of(&self, host: &super::inner::Inner<S>) -> ChatResult<Vec<u8>> {
        let v = host
            .api
            .call(Method::GET, "/push/vapid-key", &[], None)
            .await?;
        v["public_key"]
            .as_str()
            .and_then(|k| B64.decode(k).ok())
            .ok_or_else(|| ChatError::protocol("/push/vapid-key: no public_key"))
    }

    /// Registers (or replaces) this device's push subscription at the home server.
    ///
    /// # Errors
    ///
    /// `VALIDATION_FAILED` for an endpoint or keys the host refuses.
    pub async fn register_push_subscription(
        &self,
        endpoint: &str,
        keys: &SubscriptionKeys,
    ) -> ChatResult<PushSubscription> {
        self.inner
            .api
            .typed(
                Method::PUT,
                "/me/push-subscription",
                &[],
                Some(&registration(endpoint, keys)),
            )
            .await
    }

    /// Registers this device's push subscription at the host that serves `id`.
    ///
    /// # Errors
    ///
    /// As [`ChatClient::register_push_subscription`].
    pub async fn register_push_subscription_on(
        &self,
        id: &str,
        endpoint: &str,
        keys: &SubscriptionKeys,
    ) -> ChatResult<PushSubscription> {
        self.on_id(id)
            .api
            .typed(
                Method::PUT,
                "/me/push-subscription",
                &[],
                Some(&registration(endpoint, keys)),
            )
            .await
    }

    /// The push subscriptions of every device of the actor, on every connected host. A remote
    /// host that cannot be reached is skipped.
    ///
    /// # Errors
    ///
    /// If the home server's list cannot be read.
    pub async fn push_subscriptions(&self) -> ChatResult<Vec<PushSubscription>> {
        let mut all = Vec::new();
        for host in self.registry.all() {
            let listed = host
                .api
                .call(Method::GET, "/me/push-subscriptions", &[], None)
                .await
                .and_then(|v| {
                    serde_json::from_value::<Vec<PushSubscription>>(v["items"].clone()).map_err(
                        |e| ChatError::protocol(api_path!("/me/push-subscriptions: {}", e)),
                    )
                });
            match listed {
                Ok(items) => all.extend(items),
                Err(e) if host.home => return Err(e),
                Err(_) => {}
            }
        }
        Ok(all)
    }

    /// Deletes a push subscription of the actor, on whichever connected host holds it.
    ///
    /// # Errors
    ///
    /// `NOT_FOUND` if no host knows it as the actor's.
    pub async fn delete_push_subscription(&self, id: &str) -> ChatResult<()> {
        let mut result = Err(ChatError::protocol("no host"));
        // The home server first, then the others.
        let mut hosts = self.registry.all();
        hosts.sort_by_key(|h| !h.home);
        for host in hosts {
            result = host
                .api
                .call(
                    Method::DELETE,
                    &api_path!("/me/push-subscriptions/{}", id),
                    &[],
                    None,
                )
                .await
                .map(|_| ());
            if result.is_ok() {
                break;
            }
        }
        result
    }

    /// Every notification setting of the actor, merged from every connected host. A remote
    /// host that cannot be reached is skipped.
    ///
    /// # Errors
    ///
    /// If the home server's settings cannot be read.
    pub async fn notification_settings(&self) -> ChatResult<NotificationSettings> {
        let mut merged = NotificationSettings::default();
        for host in self.registry.all() {
            let got: ChatResult<NotificationSettings> = host
                .api
                .typed(Method::GET, "/me/notification-settings", &[], None)
                .await;
            match got {
                Ok(s) => {
                    merged.communities.extend(s.communities);
                    merged.channels.extend(s.channels);
                }
                Err(e) if host.home => return Err(e),
                Err(_) => {}
            }
        }
        Ok(merged)
    }

    /// Changes the setting of a community.
    ///
    /// # Errors
    ///
    /// `NOT_FOUND` if the actor is not a member; `VALIDATION_FAILED` for a bad value.
    pub async fn set_community_notifications(
        &self,
        community_id: &str,
        update: &NotificationUpdate,
    ) -> ChatResult<NotificationSetting> {
        self.on_id(community_id)
            .api
            .typed(
                Method::PUT,
                &api_path!("/communities/{}/notification-settings", community_id),
                &[],
                Some(&serde_json::to_value(update).unwrap_or_default()),
            )
            .await
    }

    /// Changes the setting of a channel or DM.
    ///
    /// # Errors
    ///
    /// `NOT_FOUND` if the actor cannot see it; `VALIDATION_FAILED` for a bad value.
    pub async fn set_channel_notifications(
        &self,
        channel_id: &str,
        update: &NotificationUpdate,
    ) -> ChatResult<NotificationSetting> {
        self.on_id(channel_id)
            .api
            .typed(
                Method::PUT,
                &api_path!("/channels/{}/notification-settings", channel_id),
                &[],
                Some(&serde_json::to_value(update).unwrap_or_default()),
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_push_decrypts_with_the_subscription_keys() {
        let keys = generate_push_keys();
        let body = webpush::encrypt(
            br#"{"v":1,"kind":"mention","channel_id":"c1"}"#,
            &keys.public,
            &keys.auth,
            &mut rand::rngs::OsRng,
        )
        .unwrap();
        assert_eq!(
            decrypt_push(&body, &keys).unwrap(),
            PushPayload {
                v: 1,
                kind: "mention".into(),
                community_id: None,
                channel_id: Some("c1".into())
            }
        );
        assert!(decrypt_push(&body, &generate_push_keys()).is_err());
        let junk =
            webpush::encrypt(b"nope", &keys.public, &keys.auth, &mut rand::rngs::OsRng).unwrap();
        assert_eq!(decrypt_push(&junk, &keys), Err(WebPushError::Body));
    }

    #[test]
    fn updates_serialise_absent_set_and_cleared() {
        let u = NotificationUpdate::default()
            .level(Some(NotificationLevel::Mentions))
            .muted_until(None);
        assert_eq!(
            serde_json::to_value(&u).unwrap(),
            json!({ "level": "mentions", "muted_until": null })
        );
        assert_eq!(
            serde_json::to_value(NotificationUpdate::default()).unwrap(),
            json!({})
        );
    }
}
