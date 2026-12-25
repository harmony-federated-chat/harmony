// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Presence, focus and typing (spec §2.10, §6.5). Presence is tracked per gateway connection
//! of the actor to this host; the gateway glue calls [`ChatState`] through the public handle.

use std::{collections::HashMap, sync::Mutex};

use serde_json::json;

use super::{access, error::ChatResult, state::ChatState};

/// A connection's own setting (`invisible` is shown to others as `offline`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Online,
    Idle,
    Dnd,
    Invisible,
}

impl Status {
    /// Parses a `presence.set` status.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "online" => Self::Online,
            "idle" => Self::Idle,
            "dnd" => Self::Dnd,
            "invisible" => Self::Invisible,
            _ => return None,
        })
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Online => 3,
            Self::Dnd => 2,
            Self::Idle => 1,
            Self::Invisible => 0,
        }
    }
}

#[derive(Clone, Debug)]
struct Conn {
    /// `None` until the connection's first `presence.set`: it does not count for others.
    status: Option<Status>,
    focus: Option<String>,
    /// The connection was lost and the session may resume. Only the focus is kept (with no
    /// status), so that what the community is told meanwhile is replayed.
    gone: bool,
}

/// The live connections of actors to this server.
#[derive(Debug, Default)]
pub struct PresenceHub {
    conns: Mutex<Conns>,
}

type Conns = HashMap<(String, String), Conn>;

/// The most active status of the connections of `fid`, as others see it.
fn effective_of(conns: &Conns, fid: &str) -> &'static str {
    let best = conns
        .iter()
        .filter(|((f, _), _)| f == fid)
        .filter_map(|(_, c)| c.status)
        .max_by_key(|s| s.rank());
    match best {
        Some(Status::Online) => "online",
        Some(Status::Dnd) => "dnd",
        Some(Status::Idle) => "idle",
        Some(Status::Invisible) | None => "offline",
    }
}

impl PresenceHub {
    fn lock(&self) -> std::sync::MutexGuard<'_, Conns> {
        self.conns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Applies `change` to the connections. Whether that changed what others see of `fid`.
    fn change(&self, fid: &str, change: impl FnOnce(&mut Conns)) -> bool {
        let mut conns = self.lock();
        let before = effective_of(&conns, fid);
        change(&mut conns);
        effective_of(&conns, fid) != before
    }

    /// Drops the focus kept for a session that can no longer be resumed.
    pub(crate) fn expire(&self, fid: &str, session: &str) {
        let key = (fid.to_owned(), session.to_owned());
        let mut conns = self.lock();
        if conns.get(&key).is_some_and(|c| c.gone) {
            conns.remove(&key);
        }
    }

    /// What others see for `fid`: the most active status of its connections.
    pub fn effective(&self, fid: &str) -> &'static str {
        effective_of(&self.lock(), fid)
    }

    /// Whether the device has a live connection to this host.
    pub fn is_connected(&self, fid: &str, session: &str) -> bool {
        self.lock()
            .get(&(fid.to_owned(), session.to_owned()))
            .is_some_and(|c| !c.gone)
    }

    /// Ends the focus of `fid`'s devices on a community it left.
    pub(crate) fn unfocus(&self, fid: &str, community_id: &str) {
        for ((f, _), conn) in self.lock().iter_mut() {
            if f == fid && conn.focus.as_deref() == Some(community_id) {
                conn.focus = None;
            }
        }
    }

    /// Sessions that focus `community_id`, also those that may resume.
    pub fn focused_on(&self, community_id: &str) -> Vec<(String, String)> {
        self.lock()
            .iter()
            .filter(|(_, c)| c.focus.as_deref() == Some(community_id))
            .map(|(k, _)| k.clone())
            .collect()
    }
}

impl ChatState {
    /// Registers a new connection (called when a device subscribes to the service channel).
    /// It has no status until `presence.set`, except a bot's, which counts as online at once.
    /// Subscribing again on a registered connection keeps its status.
    pub async fn connect(&self, fid: &str, session: &str) -> ChatResult<()> {
        self.register((fid.to_owned(), session.to_owned()), false)
            .await
    }

    /// Registers a resumed connection. It has no status until `presence.set` either: the wish
    /// may have changed while the line was down. It keeps its focus.
    pub async fn resume(&self, fid: &str, session: &str) -> ChatResult<()> {
        self.register((fid.to_owned(), session.to_owned()), true)
            .await
    }

    async fn register(&self, key: (String, String), resumed: bool) -> ChatResult<()> {
        let fid = key.0.clone();
        let before = self.presence().effective(&fid);
        // First the connection: nothing that fails afterwards may leave the device without one.
        {
            let mut conns = self.presence().lock();
            let old = conns.get(&key);
            let conn = Conn {
                status: old.filter(|_| !resumed).and_then(|c| c.status),
                focus: old.filter(|_| resumed).and_then(|c| c.focus.clone()),
                gone: false,
            };
            conns.insert(key.clone(), conn);
        }
        match super::profile::is_bot(self, &fid).await {
            Ok(true) => {
                if let Some(conn) = self.presence().lock().get_mut(&key) {
                    conn.status.get_or_insert(Status::Online);
                }
            }
            Ok(false) => {}
            Err(err) => tracing::warn!(
                code = err.code().as_str(),
                "cannot tell whether a connection is a bot's"
            ),
        }
        if self.presence().effective(&fid) == before {
            return Ok(());
        }
        self.broadcast_presence(&fid, true).await
    }

    /// Removes a connection: the device unsubscribed or was retired, or (`resumable`) its
    /// connection was lost.
    pub async fn disconnect(&self, fid: &str, session: &str, resumable: bool) -> ChatResult<()> {
        let key = (fid.to_owned(), session.to_owned());
        let mut was_live = false;
        let changed = self.presence().change(fid, |conns| {
            if let Some(mut conn) = conns.remove(&key) {
                was_live = !conn.gone;
                if resumable && conn.focus.is_some() {
                    conn.status = None;
                    conn.gone = true;
                    conns.insert(key, conn);
                }
            }
        });
        if !was_live {
            return Ok(());
        }
        self.broadcast_presence(fid, changed).await
    }

    /// Handles the gateway commands of spec §6.5.
    ///
    /// # Errors
    ///
    /// `VALIDATION_FAILED` for malformed payloads and `UNSUPPORTED` for unknown commands.
    pub async fn command(
        &self,
        fid: &str,
        session: &str,
        name: &str,
        data: &serde_json::Value,
    ) -> ChatResult<()> {
        let key = (fid.to_owned(), session.to_owned());
        match name {
            "focus" => {
                let focus = match data.get("community_id") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(id)) => {
                        // Only members can focus a community.
                        if access::member(self.pool(), id, fid).await?.is_none()
                            || !access::admission(self, Some(id)).await?(fid)
                        {
                            return Err(super::error::ChatError::not_found());
                        }
                        Some(id.clone())
                    }
                    Some(_) => {
                        return Err(super::error::ChatError::validation(
                            "community_id",
                            "must be a ULID or null",
                        ));
                    }
                };
                let connected = match self.presence().lock().get_mut(&key) {
                    Some(conn) => {
                        conn.focus.clone_from(&focus);
                        true
                    }
                    None => false,
                };
                if let (true, Some(community)) = (connected, focus) {
                    self.tell_presence_on_focus(fid, session, &community)
                        .await?;
                }
                Ok(())
            }
            "presence.set" => {
                let status = data
                    .get("status")
                    .and_then(|s| s.as_str())
                    .and_then(Status::parse)
                    .ok_or_else(|| {
                        super::error::ChatError::validation("status", "unknown status")
                    })?;
                let changed = self.presence().change(fid, |conns| {
                    if let Some(conn) = conns.get_mut(&key) {
                        conn.status = Some(status);
                    }
                });
                self.broadcast_presence(fid, changed).await
            }
            other => Err(super::error::ChatError::unsupported(format!(
                "unknown command {other}"
            ))),
        }
    }

    /// Presence is pushed when it changes, and the `ready` snapshot only knows the communities
    /// the device was in when it connected. So a device that focuses a community gets every
    /// other member's status there, `offline` included, as it may have missed someone leaving
    /// (communities of up to 1000, like `ready`), and the members who already focus it hear that
    /// this device's actor is online.
    async fn tell_presence_on_focus(
        &self,
        fid: &str,
        session: &str,
        community_id: &str,
    ) -> ChatResult<()> {
        if access::member_count(self.pool(), community_id).await? > 1000 {
            return Ok(());
        }
        let mut entries = Vec::new();
        for member in access::member_fids(self, community_id).await? {
            if member != fid {
                let status = self.presence().effective(&member);
                entries.push(json!({ "fid": member, "status": status }));
            }
        }
        let status = self.presence().effective(fid);
        if status != "offline" {
            entries.push(json!({ "fid": fid, "status": status }));
        }
        self.decorate_presences(&mut entries).await?;
        let own = entries
            .iter()
            .position(|e| e["fid"] == fid)
            .map(|i| entries.remove(i));
        for data in entries {
            self.publish_session(fid, session, "presence.update", data)
                .await;
        }
        if let Some(data) = own {
            self.publish_session(fid, session, "presence.update", data.clone())
                .await;
            for (f, s) in self.presence().focused_on(community_id) {
                if f != fid {
                    self.publish_session(&f, &s, "presence.update", data.clone())
                        .await;
                }
            }
        }
        Ok(())
    }

    /// Shows the members a changed federation policy shut out as gone, and those it lets back
    /// in as they are, to the devices focusing the community. A DM partner keeps seeing them.
    pub(crate) async fn presence_after_policy(
        &self,
        community_id: &str,
        before: &[String],
        after: &[String],
    ) -> ChatResult<()> {
        let focused = self.presence().focused_on(community_id);
        for (list, other, gone) in [(before, after, true), (after, before, false)] {
            for fid in list.iter().filter(|f| !other.contains(f)) {
                let status = self.presence().effective(fid);
                if status == "offline" {
                    continue;
                }
                let status = if gone { "offline" } else { status };
                let mut entry = [json!({ "fid": fid, "status": status })];
                if !gone {
                    self.decorate_presences(&mut entry).await?;
                }
                let [data] = entry;
                let partners = self.dm_partners(fid).await?;
                for (f, s) in &focused {
                    if after.contains(f) && !(gone && partners.contains(f)) {
                        self.publish_session(f, s, "presence.update", data.clone())
                            .await;
                    }
                }
            }
        }
        Ok(())
    }

    /// The actors that share a DM with `fid`.
    async fn dm_partners(&self, fid: &str) -> ChatResult<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT DISTINCT r2.fid FROM chat_dm_recipients r1 \
             JOIN chat_dm_recipients r2 ON r1.channel_id = r2.channel_id AND r2.fid <> r1.fid \
             WHERE r1.fid = $1 AND r1.accepted AND r2.accepted",
        )
        .bind(fid)
        .fetch_all(self.pool())
        .await?)
    }

    /// Spec §6.3.4: `presence.update` goes to devices that share a focused community or a DM
    /// (`others`: only when what they see changed), and always to the actor's own.
    pub(crate) async fn broadcast_presence(&self, fid: &str, others: bool) -> ChatResult<()> {
        let mut entry = [json!({ "fid": fid, "status": self.presence().effective(fid) })];
        self.decorate_presences(&mut entry).await?;
        let [data] = entry;
        let communities: Vec<String> = if others {
            sqlx::query_scalar("SELECT community_id FROM chat_members WHERE fid = $1")
                .bind(fid)
                .fetch_all(self.pool())
                .await?
        } else {
            Vec::new()
        };
        for community in communities {
            let focused = self.presence().focused_on(&community);
            if focused.is_empty() {
                continue;
            }
            let admitted = access::admission(self, Some(&community)).await?;
            if !admitted(fid) {
                continue;
            }
            for (f, s) in focused {
                if f != fid && admitted(&f) {
                    self.publish_session(&f, &s, "presence.update", data.clone())
                        .await;
                }
            }
        }
        // The actor's own devices hear it too, or a client would never see its own status.
        let mut to = vec![fid.to_owned()];
        if others {
            to.extend(self.dm_partners(fid).await?);
        }
        self.publish(&to, "presence.update", data).await;
        Ok(())
    }

    /// Sends `typing.start` to devices that focus the channel's community, or to the DM
    /// participants (spec §6.3.3).
    pub(crate) async fn publish_typing(
        &self,
        channel: &super::model::ChannelRow,
        fid: &str,
        until: i64,
    ) -> ChatResult<()> {
        let data = json!({ "channel_id": channel.id, "fid": fid, "until": until });
        let viewers = access::channel_viewers(self, channel).await?;
        match &channel.community_id {
            None => {
                let others: Vec<String> = viewers.into_iter().filter(|f| f != fid).collect();
                self.publish(&others, "typing.start", data).await;
            }
            Some(community) => {
                for (f, s) in self.presence().focused_on(community) {
                    if f != fid && viewers.contains(&f) {
                        self.publish_session(&f, &s, "typing.start", data.clone())
                            .await;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_status_is_the_most_active_connection() {
        let hub = PresenceHub::default();
        assert_eq!(hub.effective("a@x.org"), "offline");
        let put = |s: &str, status| {
            hub.lock().insert(
                ("a@x.org".into(), s.into()),
                Conn {
                    status,
                    focus: None,
                    gone: false,
                },
            );
        };
        put("0", None);
        assert_eq!(hub.effective("a@x.org"), "offline");
        put("1", Some(Status::Invisible));
        assert_eq!(hub.effective("a@x.org"), "offline");
        put("2", Some(Status::Idle));
        assert_eq!(hub.effective("a@x.org"), "idle");
        put("3", Some(Status::Dnd));
        assert_eq!(hub.effective("a@x.org"), "dnd");
        put("4", Some(Status::Online));
        assert_eq!(hub.effective("a@x.org"), "online");
    }
}
