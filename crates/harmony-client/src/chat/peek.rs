// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What a push is about (spec §2.21), read without running a client: for a service worker that
//! has a few seconds to write a notification while the app is closed.
//!
//! [`Peek`] works on a copy of the device's encryption state in memory and only asks servers for
//! things: it changes no encryption state, no read marker and no session, and requests no keys (a
//! server does note that the device was seen, as with any request). What it says passed the same checks as in the app. Where anything is in doubt it says nothing
//! ([`NoPreview`]), and the notification only tells that something came.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use harmony_core::persona::PersonaCert;
use harmony_e2ee::{CertResolver, E2eeEngine, MemoryStore, Verification};
use reqwest::Method;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::mpsc;

use super::auth::TokenSource;
use super::error::{ChatError, ChatResult};
use super::http::Api;
use super::inner::Inner;
use super::message::{Mentions, Message, MessageBody, MessageContent, Pending};
use super::model::{Channel, CommunityView, Member, Paged, Profile, ReadState};
use super::push::{NotificationLevel, NotificationSetting, NotificationSettings, PushPayload};
use crate::gateway::GatewayClient;
use crate::rt::Instant;

/// How many of the newest messages are looked at.
const LOOK_AT: usize = 20;
/// The most messages in one notification.
const MAX_LINES: usize = 5;
/// Messages this long before the newest one are told with it: the host sends at most two pushes for
/// all messages of half a minute (§2.21.4).
const TOGETHER_MS: u64 = 120_000;
/// How long certificates and approvals are waited for.
const WAIT: Duration = Duration::from_secs(4);
/// How long the names of one push are waited for, all together.
const WAIT_NAMES: Duration = Duration::from_millis(1500);
/// How long the key trial at another server may take.
/// The caller holds the lock of the app, and a tab that waits for it for a second says so.
const TRIAL: Duration = Duration::from_millis(900);
/// How long a message before the newest one is waited for: it must not cost the newest.
const WAIT_OLDER: Duration = Duration::from_secs(1);
/// The most people of one message whose names are looked up.
const MAX_NAMES: usize = 8;
/// Somebody whose persona cannot be checked: nothing of the account is told.
const SOMEONE: &str = "someone";

/// Why nothing is said of a push.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NoPreview {
    /// The conversation is muted, or was set to notify of nothing.
    #[error("the conversation is muted")]
    Muted,
    /// The newest message is from somebody the user blocked.
    #[error("the author is blocked")]
    Blocked,
    /// The conversation is a message request that was not accepted (§3.3.1).
    #[error("a message request")]
    Request,
    /// There is no unread message of somebody else.
    #[error("nothing new")]
    NothingNew,
    /// Something could not be read, checked or fetched.
    #[error("{0}")]
    Doubt(String),
}

impl From<ChatError> for NoPreview {
    fn from(err: ChatError) -> Self {
        Self::Doubt(err.to_string())
    }
}

fn doubt(why: &str) -> NoPreview {
    NoPreview::Doubt(why.to_owned())
}

/// One message for a notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeekLine {
    /// The message.
    pub id: String,
    /// The author as shown where the message stands: nick, persona or account; a webhook's own name.
    pub by: String,
    /// It is from a webhook, which can call itself anything: to be marked.
    pub webhook: bool,
    /// The text (Markdown).
    pub text: String,
    /// The names of the people that the text mentions, by FID.
    pub names: BTreeMap<String, String>,
    /// It is a sticker.
    pub sticker: bool,
    /// The MIME types of the attachments.
    pub files: Vec<String>,
}

/// What a push is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeekNews {
    /// The name of the community, `None` for a DM.
    pub community: Option<String>,
    /// The name of the channel, or of a group that has one.
    pub channel: Option<String>,
    /// A conversation of more than two.
    pub group: bool,
    /// Oldest first, at least one.
    pub lines: Vec<PeekLine>,
}

/// Where the messages stand, and who is who there.
enum Place {
    Dm(Box<Channel>),
    Community(Box<CommunityView>),
}

impl Place {
    /// What the certificates of the personas shown here are made for (§2.11.4).
    fn scope(&self) -> String {
        match self {
            Self::Dm(dm) => format!("dm:{}", dm.id),
            Self::Community(view) => format!("chat:{}", view.community.id),
        }
    }
}

/// Reads what a push is about, see the [module](self).
pub struct Peek {
    home: Inner<MemoryStore>,
    /// The server that pushed, if it is not the home server.
    away: Option<Inner<MemoryStore>>,
    tokens: Arc<dyn TokenSource>,
}

impl Peek {
    /// `store` is a copy of the state of the session that `tokens` has. `home_domain` is the
    /// domain of its FID, whose server is at `server_url`.
    ///
    /// # Errors
    ///
    /// If the state is of another session, or the certificate is over: it is not renewed here.
    pub fn new(
        server_url: &str,
        home_domain: &str,
        tokens: Arc<dyn TokenSource>,
        store: MemoryStore,
        resolver: Arc<dyn CertResolver + Send + Sync>,
    ) -> ChatResult<Self> {
        let (_, cert) = tokens.identity()?;
        let mut engine = E2eeEngine::load(store, Box::new(super::now_ms))?;
        let device = engine.device();
        if cert.fid().map(ToString::to_string).as_deref() != Some(device.fid.as_str())
            || cert.session_id().map(ToString::to_string).as_deref()
                != Some(device.session_id.as_str())
        {
            return Err(ChatError::Storage(
                "the key storage belongs to another session".into(),
            ));
        }
        engine.update_cert(cert)?;
        tokens.adopt_cert(engine.cert());
        if engine.cert().validity().not_after <= super::now_ms() / 1000 {
            return Err(ChatError::SessionExpired);
        }
        let api = Api::new(server_url, Arc::clone(&tokens))?.read_only();
        let home = Inner::new(
            api,
            home_domain.to_owned(),
            true,
            Arc::new(tokio::sync::Mutex::new(engine)),
            device,
            resolver,
            // Nobody listens: there is nobody to tell.
            mpsc::unbounded_channel().0,
            GatewayClient::nowhere(),
            // Without the registry nothing is uploaded either.
            std::sync::Weak::new(),
            Arc::default(),
        );
        Ok(Self {
            home,
            away: None,
            tokens,
        })
    }

    /// Reads at the server of `domain`, which is not the home server, by a key trial (core §6.8).
    /// That server ends the session this device had there before: no client of the device may
    /// run meanwhile, and one that starts later ends this one in turn.
    ///
    /// # Errors
    ///
    /// If the server does not take the key trial in 0.9 seconds.
    pub async fn connect(&mut self, domain: &str) -> ChatResult<()> {
        let http = super::http_client().map_err(ChatError::Transport)?;
        let url = crate::discovery::Discovery::default()
            .server_url(&http, domain)
            .await
            .map_err(ChatError::Transport)?;
        self.connect_at(domain, &url).await
    }

    /// [`Self::connect`] with the address of the server, for tests.
    ///
    /// # Errors
    ///
    /// As [`Self::connect`].
    #[doc(hidden)]
    pub async fn connect_at(&mut self, domain: &str, server_url: &str) -> ChatResult<()> {
        let url = crate::address::server_address(server_url)?;
        crate::address::check_server_url(&url)?;
        let tokens = super::hosts::key_trial_tokens(domain, &url, Arc::clone(&self.tokens), TRIAL)?;
        tokens.token().await?;
        let home = &self.home;
        self.away = Some(Inner::new(
            Api::new(&url, tokens)?.read_only(),
            domain.to_owned(),
            false,
            Arc::clone(&home.engine),
            home.me.clone(),
            Arc::clone(&home.resolver),
            home.events.clone(),
            GatewayClient::nowhere(),
            std::sync::Weak::new(),
            Arc::clone(&home.life),
        ));
        Ok(())
    }

    /// What the push `payload` of the server connected to is about. `since` is the oldest message
    /// that the notification on screen tells of, if there is one: it stays in it while unread.
    ///
    /// # Errors
    ///
    /// Why nothing is to be said.
    pub async fn read(
        &self,
        payload: &PushPayload,
        since: Option<&str>,
    ) -> Result<PeekNews, NoPreview> {
        let host = self.away.as_ref().unwrap_or(&self.home);
        let channel_id = payload.channel_id.as_deref().ok_or(doubt("no channel"))?;
        let community_id = payload.community_id.as_deref();
        let query = [("limit", LOOK_AT.to_string())];
        let path = api_path!("/channels/{}/messages", channel_id);
        let (place, page, read, settings, blocks) = tokio::join!(
            place_of(host, channel_id, community_id),
            host.api.call(Method::GET, &path, &query, None),
            typed::<Paged<ReadState>>(host, "/me/read-states"),
            typed::<NotificationSettings>(host, "/me/notification-settings"),
            self.home.api.get("/me/blocks"),
        );
        let (place, channel) = place?;
        if channel.request {
            return Err(NoPreview::Request);
        }
        let level = level_of(&settings?, channel_id, community_id)?;
        // Not by the kind of the push: at "all", a plain message held back with a mention has
        // only this push.
        let only_mentions = level == NotificationLevel::Mentions;
        let blocked = super::client::blocked_fids(&blocks?);
        let last_read = (read?.items.into_iter())
            .find(|r| r.channel_id == channel_id)
            .and_then(|r| r.last_read_id);

        let mut raws: Vec<Value> = match page?["items"].take() {
            Value::Array(items) => items,
            _ => return Err(doubt("no messages")),
        };
        raws.sort_by(|a, b| b["id"].as_str().cmp(&a["id"].as_str()));
        // Not shown, and reading them asks the servers of everybody who reacted.
        for raw in &mut raws {
            if let Some(raw) = raw.as_object_mut() {
                raw.remove("reactions");
            }
        }
        let deadline = Instant::now() + WAIT;
        // What cannot be caught up with has no key, and says so below.
        let _ = self.catch_up(host, &raws, deadline).await;
        let me = &self.home.me.fid;
        let mut told: Vec<(Message, MessageBody)> = Vec::new();
        for raw in &raws {
            if raw["id"].as_str() <= last_read.as_deref() || told.len() == MAX_LINES {
                break;
            }
            if raw["author"] == me.as_str() && raw["kind"] != "webhook" {
                continue;
            }
            if let Some((newest, _)) = told.first()
                && !within(raw["created_at"].as_u64(), newest.created_at)
                && since.is_none_or(|id| raw["id"].as_str() < Some(id))
            {
                break;
            }
            let until = match told.len() {
                0 => deadline,
                _ => deadline.min(Instant::now() + WAIT_OLDER),
            };
            let found = match self.readable(host, &channel, raw, &blocked, until).await {
                Ok(found) => found,
                // What is told is only what is certain; of the newest one nothing is made up.
                Err(why) if told.is_empty() => return Err(why),
                Err(_) => continue,
            };
            if !only_mentions || mentions_me(&found.1, me, &place) {
                told.push(found);
            }
        }
        if told.is_empty() {
            return Err(NoPreview::NothingNew);
        }
        let mut lines = Vec::new();
        let mut known = HashMap::new();
        let until = Instant::now() + WAIT_NAMES;
        for (message, body) in told {
            match (self.line(host, &place, message, body, &mut known, until)).await {
                Ok(line) => lines.push(line),
                Err(why) if lines.is_empty() => return Err(why),
                Err(_) => {}
            }
        }
        lines.reverse();
        Ok(PeekNews {
            community: match &place {
                Place::Community(view) => Some(view.community.name.clone()),
                Place::Dm(_) => None,
            },
            group: channel.kind != "dm",
            channel: channel.name.filter(|n| !n.is_empty()),
            lines,
        })
    }

    /// Follows the commits that the app has not seen yet, on the copy only: the app follows them
    /// itself later. One page, in the time that is left, and no further than the first problem.
    async fn catch_up(
        &self,
        host: &Inner<MemoryStore>,
        raws: &[Value],
        deadline: Instant,
    ) -> ChatResult<()> {
        let newest = (raws.iter())
            .filter(|raw| raw["kind"] != "webhook")
            .find_map(|raw| Some((&raw["group_id"], raw["epoch"].as_u64()?)));
        let Some((gid, epoch)) = newest else {
            return Ok(());
        };
        host.follow_commits(&super::inner::b64_of(gid)?, epoch, deadline)
            .await
    }

    /// The message `raw`, if it passed every check.
    async fn readable(
        &self,
        host: &Inner<MemoryStore>,
        channel: &Channel,
        raw: &Value,
        blocked: &[String],
        deadline: Instant,
    ) -> Result<(Message, MessageBody), NoPreview> {
        if !Inner::<MemoryStore>::is_message_of(&channel.id, raw) {
            return Err(doubt("not a message of the channel"));
        }
        let webhook = raw["kind"] == "webhook";
        if webhook && channel.community_id.is_none() {
            return Err(doubt("a webhook in a DM"));
        }
        if !webhook && blocked.iter().any(|fid| raw["author"] == fid.as_str()) {
            return Err(NoPreview::Blocked);
        }
        loop {
            let message = host.message_from(raw).await?;
            match &message.content {
                MessageContent::Ready(body) => match body.verification {
                    Verification::CurrentVerified | Verification::HistoricallyVerified => {
                        // The newest text may be one that cannot be read here.
                        if host.has_unread_edit(&message, raw) {
                            return Err(doubt("an edit that cannot be read"));
                        }
                        let body = body.clone();
                        return Ok((message, body));
                    }
                    Verification::ApprovalPending => {}
                    _ => return Err(doubt("the author's device is in doubt")),
                },
                MessageContent::Pending(Pending::Verify) => {}
                MessageContent::Pending(_) => return Err(doubt("no key for the message")),
                MessageContent::Rejected(why) => return Err(doubt(why)),
            }
            if Instant::now() >= deadline {
                return Err(doubt("the author's certificate did not come"));
            }
            crate::rt::sleep_send(Duration::from_millis(50)).await;
        }
    }

    async fn line(
        &self,
        host: &Inner<MemoryStore>,
        place: &Place,
        message: Message,
        body: MessageBody,
        known: &mut HashMap<String, Option<String>>,
        until: Instant,
    ) -> Result<PeekLine, NoPreview> {
        let writer = body.webhook.is_none().then_some(message.author.as_str());
        let mentioned = mentioned(&body).users;
        let mut wanted: Vec<&str> = writer.into_iter().collect();
        for fid in &mentioned {
            if !wanted.contains(&fid.as_str()) && wanted.len() <= MAX_NAMES {
                wanted.push(fid);
            }
        }
        wanted.retain(|fid| !known.contains_key(*fid));
        let found = futures_util::future::join_all(
            (wanted.iter()).map(|fid| self.name_at(host, place, fid, until)),
        )
        .await;
        let found: Vec<_> = wanted.into_iter().map(str::to_owned).zip(found).collect();
        known.extend(found);
        let by = match (&body.webhook, writer) {
            (Some(hook), _) => hook.name.clone(),
            (None, Some(fid)) => (known.get(fid).cloned().flatten())
                .ok_or(doubt("the author's name cannot be checked"))?,
            (None, None) => return Err(doubt("no author")),
        };
        let names = (mentioned.iter())
            .map(|fid| {
                let name = known.get(fid).cloned().flatten();
                (fid.clone(), name.unwrap_or_else(|| SOMEONE.to_owned()))
            })
            .collect();
        Ok(PeekLine {
            id: message.id,
            by,
            webhook: body.webhook.is_some(),
            text: body.text,
            names,
            sticker: body.sticker.is_some(),
            files: body.attachments.into_iter().map(|a| a.mime).collect(),
        })
    }

    /// How `fid` shows in the place, as in the app: the nick, else the persona, else the account.
    /// `None`: that is not known, or the persona cannot be checked, and the account is not told.
    async fn name_at(
        &self,
        host: &Inner<MemoryStore>,
        place: &Place,
        fid: &str,
        until: Instant,
    ) -> Option<String> {
        let (nick, persona) = match place {
            Place::Dm(dm) => {
                let there = (dm.recipients.iter().flatten()).any(|r| r == fid);
                if !there && fid != self.home.me.fid {
                    return None;
                }
                (None, dm.personas.get(fid).cloned())
            }
            Place::Community(view) => {
                let path = api_path!("/communities/{}/members/{}", view.community.id, fid);
                let member: Member = by(until, typed(host, &path)).await?.ok()?;
                if member.fid != fid || member.community_id != view.community.id {
                    return None;
                }
                (member.nick.filter(|n| !n.is_empty()), member.persona)
            }
        };
        if nick.is_some() {
            return nick;
        }
        match persona {
            Some(cert) => {
                match by(until, self.persona_name(host, &cert, &place.scope(), fid)).await? {
                    Shown::Persona(name) => Some(name),
                    Shown::Account => Some(Box::pin(self.account_name(fid, until)).await),
                    Shown::Nothing => None,
                }
            }
            None => Some(Box::pin(self.account_name(fid, until)).await),
        }
    }

    async fn persona_name(
        &self,
        host: &Inner<MemoryStore>,
        cert: &PersonaCert,
        scope: &str,
        fid: &str,
    ) -> Shown {
        if cert.statement().fid().to_string() != fid {
            return Shown::Nothing;
        }
        match host.verify_persona(cert, scope).await {
            Ok(profile) => Shown::Persona(
                (profile.display_name().filter(|n| !n.is_empty()))
                    .unwrap_or(cert.statement().pid().as_str())
                    .to_owned(),
            ),
            Err(why) if why.shows_account() => Shown::Account,
            Err(_) => Shown::Nothing,
        }
    }

    /// The name of the account: what its server says, checked, or what this device verified
    /// before; else, or when that takes too long, the name in the address.
    async fn account_name(&self, fid: &str, until: Instant) -> String {
        let (name, domain) = fid.rsplit_once('@').unwrap_or((fid, ""));
        let server = [Some(&self.home), self.away.as_ref()]
            .into_iter()
            .flatten()
            .find(|s| s.host == domain);
        let asked = async {
            match server {
                Some(server) => {
                    let path = api_path!("/actors/{}/profile", fid);
                    match typed::<Profile>(server, &path).await {
                        Ok(profile) => server.check_profile(fid, profile).await.display_name,
                        Err(_) => None,
                    }
                }
                None => self.home.remembered_name(fid).await,
            }
        };
        Box::pin(by(until, asked))
            .await
            .flatten()
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| name.to_owned())
    }
}

enum Shown {
    Persona(String),
    /// The persona is over.
    Account,
    /// It cannot be checked.
    Nothing,
}

async fn typed<T: serde::de::DeserializeOwned>(
    host: &Inner<MemoryStore>,
    path: &str,
) -> ChatResult<T> {
    host.api.typed(Method::GET, path, &[], None).await
}

/// `None` if `future` is not done at `until`.
async fn by<F: std::future::Future>(until: Instant, future: F) -> Option<F::Output> {
    let left = until.saturating_duration_since(Instant::now());
    crate::rt::timeout(left, future).await.ok()
}

/// Whether something of `then` belongs with something of `later`.
fn within(then: Option<u64>, later: u64) -> bool {
    then.unwrap_or(0).saturating_add(TOGETHER_MS) >= later
}

/// The conversation `channel_id`, which must be where the push said.
async fn place_of(
    host: &Inner<MemoryStore>,
    channel_id: &str,
    community_id: Option<&str>,
) -> Result<(Place, Channel), NoPreview> {
    let unknown = || doubt("an unknown conversation");
    let Some(community_id) = community_id else {
        let dms: Paged<Channel> = typed(host, "/dms").await?;
        let dm = (dms.items.into_iter())
            .find(|c| c.id == channel_id && c.community_id.is_none())
            .ok_or_else(unknown)?;
        return Ok((Place::Dm(Box::new(dm.clone())), dm));
    };
    let path = api_path!("/communities/{}", community_id);
    let view: CommunityView = typed(host, &path).await?;
    if view.community.id != community_id {
        return Err(unknown());
    }
    let mut channel = (view.channels.iter())
        .find(|c| c.id == channel_id)
        .cloned()
        .ok_or_else(unknown)?;
    channel.community_id = Some(community_id.to_owned());
    Ok((Place::Community(Box::new(view)), channel))
}

/// The level that counts for the channel (§2.21.3); an error if nothing notifies.
fn level_of(
    settings: &NotificationSettings,
    channel_id: &str,
    community_id: Option<&str>,
) -> Result<NotificationLevel, NoPreview> {
    let channel = (settings.channels.iter()).find(|s| s.channel_id.as_deref() == Some(channel_id));
    let community = (settings.communities.iter())
        .find(|s| community_id.is_some() && s.community_id.as_deref() == community_id);
    let now = i64::try_from(super::now_ms()).unwrap_or(i64::MAX);
    let muted =
        |s: Option<&NotificationSetting>| s.and_then(|s| s.muted_until).is_some_and(|t| t > now);
    let default = match community_id {
        Some(_) => NotificationLevel::Mentions,
        None => NotificationLevel::All,
    };
    let level = (channel.and_then(|s| s.level))
        .or_else(|| community.and_then(|s| s.level))
        .unwrap_or(default);
    if muted(channel) || muted(community) || level == NotificationLevel::None {
        return Err(NoPreview::Muted);
    }
    Ok(level)
}

/// Whom the text mentions: an edit does not list them.
fn mentioned(body: &MessageBody) -> Mentions {
    let mut all = body.mentions.clone();
    for part in body.text.split("<@").skip(1) {
        let Some((id, _)) = part.split_once('>') else {
            continue;
        };
        let (list, id) = match id.strip_prefix('&') {
            Some(role) => (&mut all.roles, role),
            None => (&mut all.users, id),
        };
        if !list.iter().any(|known| known == id) {
            list.push(id.to_owned());
        }
    }
    all.everyone |= body.text.contains("@everyone");
    all
}

fn mentions_me(body: &MessageBody, me: &str, place: &Place) -> bool {
    let mentions = mentioned(body);
    let my_roles = match place {
        Place::Community(view) => view.me.as_ref().map_or(&[][..], |m| &m.roles),
        Place::Dm(_) => &[],
    };
    mentions.everyone
        || mentions.users.iter().any(|fid| fid == me)
        || mentions.roles.iter().any(|role| my_roles.contains(role))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(channel: &Value, community: &Value) -> NotificationSettings {
        serde_json::from_value(serde_json::json!({
            "channels": [channel], "communities": [community],
        }))
        .unwrap()
    }

    #[test]
    fn the_level_of_a_channel_is_its_own_or_that_of_its_community() {
        use NotificationLevel::{All, Mentions};
        let none = NotificationSettings::default();
        assert_eq!(level_of(&none, "c", None), Ok(All));
        assert_eq!(level_of(&none, "c", Some("g")), Ok(Mentions));
        let all = serde_json::json!({ "community_id": "g", "level": "all" });
        let quiet = serde_json::json!({ "channel_id": "c", "level": "none" });
        let other = serde_json::json!({ "channel_id": "d", "level": "none" });
        let both = settings(&quiet, &all);
        assert_eq!(level_of(&both, "c", Some("g")), Err(NoPreview::Muted));
        assert_eq!(level_of(&settings(&other, &all), "c", Some("g")), Ok(All));
    }

    #[test]
    fn what_is_two_minutes_older_does_not_belong_with_it() {
        assert!(within(Some(1_000), 1_000 + TOGETHER_MS));
        assert!(!within(Some(1_000), 1_001 + TOGETHER_MS));
        assert!(!within(None, 1_001 + TOGETHER_MS));
        assert!(within(Some(u64::MAX), 5), "a server may say any number");
    }

    #[test]
    fn a_mute_counts_while_it_lasts_for_the_channel_and_its_community() {
        let later = super::super::now_ms() + 60_000;
        let mute = |until: u64| serde_json::json!({ "community_id": "g", "muted_until": until });
        let open = serde_json::json!({ "channel_id": "c", "level": "all" });
        let muted = settings(&open, &mute(later));
        assert_eq!(level_of(&muted, "c", Some("g")), Err(NoPreview::Muted));
        let over = settings(&open, &mute(1));
        assert_eq!(level_of(&over, "c", Some("g")), Ok(NotificationLevel::All));
    }
}
