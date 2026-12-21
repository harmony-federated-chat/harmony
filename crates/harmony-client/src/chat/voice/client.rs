// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Voice on [`ChatClient`] (harmony-spec `harmony-voice.md`): the application's calls.
//!
//! A room lives on one host, and its media is carried by that host's server, so every call
//! here goes to the connection of the host that holds the channel (like chat's per-host
//! registry). One device is in one room per host at a time (§2.3).
//!
//! Joining: [`ChatClient::voice_join`] posts the join, calls the [`MediaFactory`] with the
//! answer (ICE servers) to make the media engine, and sends the first offer. After that the
//! application reports what only it sees: [`ChatClient::voice_negotiation_needed`] when its
//! send tracks change, [`ChatClient::voice_media_state`] and
//! [`ChatClient::voice_local_candidate`]. Everything the host reports arrives as
//! [`crate::chat::Event::Voice`].

use std::sync::Arc;

use super::host::{MediaFactory, Target};
use super::media::MediaState;
use super::model::{
    Call, CallPage, IceServers, JoinInfo, JoinOptions, LayerChoice, ModerationPatch, Speaking,
    TrackInfo, VoiceCallState, VoiceState,
};
use crate::chat::client::ChatClient;
use crate::chat::error::{ChatError, ChatResult};
use crate::chat::inner::ClientStorage;

impl<S: ClientStorage> ChatClient<S> {
    /// Whether the host that holds `channel_id` offers voice (§1.2: it lists `harmony-voice`).
    /// A client MUST NOT show voice features on a host that does not.
    pub async fn voice_available(&self, channel_id: &str) -> bool {
        self.on_id(channel_id).voice_available().await
    }

    /// Whether the home server offers voice.
    pub async fn voice_available_at_home(&self) -> bool {
        self.inner.voice_available().await
    }

    /// Joins a voice channel or the call of a DM: the host's answer has the ICE servers; the
    /// `factory` makes the `PeerConnection` from it, and the first offer is sent. The client
    /// keeps `factory` to join again when the host moves this device or the connection is lost.
    ///
    /// # Errors
    ///
    /// The host's error (`CONNECT` missing, room full, `GATEWAY_REQUIRED`, ...), or the
    /// factory's; the connection is given back in that case.
    pub async fn voice_join(
        &self,
        channel_id: &str,
        options: JoinOptions,
        factory: MediaFactory,
    ) -> ChatResult<JoinInfo> {
        self.on_id(channel_id)
            .voice_join(channel_id, options, factory)
            .await
    }

    /// Fetches the commits of the room's media group this device has missed, then hands the
    /// media its current keys (§6.4). Call it when the receiver gets a frame of an epoch it
    /// does not have yet ([`harmony_sframe::Error::FutureEpoch`]).
    ///
    /// # Errors
    ///
    /// If the commits cannot be fetched.
    pub async fn voice_media_catch_up(&self, channel_id: &str) -> ChatResult<()> {
        self.on_id(channel_id)
            .voice_media_catch_up(channel_id)
            .await
    }

    /// Leaves the room and closes the media.
    ///
    /// # Errors
    ///
    /// If the host refuses (the media is closed anyway).
    pub async fn voice_leave(&self, channel_id: &str) -> ChatResult<()> {
        self.on_id(channel_id).voice_leave(channel_id).await
    }

    /// Changes self mute and self deafen (§2.4). `None` leaves a flag as it is.
    ///
    /// # Errors
    ///
    /// If this device is not in the room.
    pub async fn voice_set_self(
        &self,
        channel_id: &str,
        self_mute: Option<bool>,
        self_deaf: Option<bool>,
    ) -> ChatResult<VoiceState> {
        self.on_id(channel_id)
            .voice_set_self(channel_id, self_mute, self_deaf)
            .await
    }

    /// Server-mutes or server-deafens a participant (`MUTE_MEMBERS`, `DEAFEN_MEMBERS`, §2.5).
    ///
    /// # Errors
    ///
    /// If the permission is missing or the member is not in the room.
    pub async fn voice_moderate(
        &self,
        channel_id: &str,
        fid: &str,
        patch: &ModerationPatch,
    ) -> ChatResult<VoiceState> {
        self.on_id(channel_id)
            .voice_moderate(channel_id, fid, patch, None)
            .await?
            .ok_or_else(|| ChatError::protocol("no voice state in the answer"))
    }

    /// Moves a participant to another voice channel of the community (`MOVE_MEMBERS`, §2.5).
    ///
    /// # Errors
    ///
    /// If the permission is missing, or the target is full or not allowed.
    pub async fn voice_move(
        &self,
        channel_id: &str,
        fid: &str,
        to_channel_id: &str,
    ) -> ChatResult<()> {
        self.on_id(channel_id)
            .voice_moderate(
                channel_id,
                fid,
                &ModerationPatch::default(),
                Some(Target::Room(to_channel_id)),
            )
            .await?;
        Ok(())
    }

    /// Disconnects a participant from the room (`MOVE_MEMBERS`, §2.5).
    ///
    /// # Errors
    ///
    /// If the permission is missing.
    pub async fn voice_disconnect(&self, channel_id: &str, fid: &str) -> ChatResult<()> {
        self.on_id(channel_id)
            .voice_moderate(
                channel_id,
                fid,
                &ModerationPatch::default(),
                Some(Target::Nowhere),
            )
            .await?;
        Ok(())
    }

    /// Stores server mute or deafen for a member who is not connected (§2.5). Returns
    /// `(server_mute, server_deaf)` as stored.
    ///
    /// # Errors
    ///
    /// If the permission is missing.
    pub async fn voice_member_state(
        &self,
        community_id: &str,
        fid: &str,
        patch: &ModerationPatch,
    ) -> ChatResult<(bool, bool)> {
        self.on_id(community_id)
            .voice_member(community_id, fid, patch)
            .await
    }

    /// STUN and TURN servers and when they expire (§5.3), from the host of `channel_id`.
    ///
    /// # Errors
    ///
    /// If the host cannot be reached.
    pub async fn voice_ice_servers(&self, channel_id: &str) -> ChatResult<IceServers> {
        self.on_id(channel_id).voice_ice_servers().await
    }

    /// The participants of a room as the host lists them now (`GET .../voice`); the cache
    /// ([`ChatClient::voice_room`]) is the usual way to read them.
    ///
    /// # Errors
    ///
    /// If the channel cannot be viewed.
    pub async fn voice_participants(&self, channel_id: &str) -> ChatResult<Vec<VoiceState>> {
        self.on_id(channel_id).voice_participants(channel_id).await
    }

    // ---- state cache ------------------------------------------------------------------

    /// The participants of a room in join order, from the cache that `voice.ready` and the
    /// `voice_state.*` events feed.
    #[must_use]
    pub fn voice_room(&self, channel_id: &str) -> Vec<VoiceState> {
        self.on_id(channel_id).voice_room(channel_id)
    }

    /// Every room with participants on every connected host, as `(host, channel_id)`.
    #[must_use]
    pub fn voice_busy_rooms(&self) -> Vec<(String, String)> {
        self.registry
            .all()
            .iter()
            .flat_map(|h| {
                h.voice_busy_rooms()
                    .into_iter()
                    .map(|c| (h.host.clone(), c))
            })
            .collect()
    }

    /// Who speaks in a room and who is the active speaker.
    #[must_use]
    pub fn voice_speaking(&self, channel_id: &str) -> Option<Speaking> {
        self.on_id(channel_id).voice_speaking(channel_id)
    }

    /// This device's own connection, on whichever host it is.
    #[must_use]
    pub fn voice_own(&self) -> Option<VoiceState> {
        self.registry.all().iter().find_map(|h| h.voice_own())
    }

    /// The call this device is in, also while it joins again after a lost connection, a failed
    /// media or a move (`reconnecting`). It exists from a successful join until the user leaves
    /// or the client gives up ([`VoiceEvent::Disconnected`]). `voice_own` is `None` meanwhile.
    #[must_use]
    pub fn voice_call(&self) -> Option<VoiceCallState> {
        self.registry.all().iter().find_map(|h| h.voice_call())
    }

    /// The receive tracks of this device's connection in `channel_id` (`rtc.tracks`).
    #[must_use]
    pub fn voice_tracks(&self, channel_id: &str) -> Vec<TrackInfo> {
        self.session_in(channel_id)
            .map_or_else(Vec::new, |s| s.tracks())
    }

    /// The live DM calls on every connected host, as the hosts sent them.
    #[must_use]
    pub fn voice_calls(&self) -> Vec<Call> {
        self.registry
            .all()
            .iter()
            .flat_map(|h| h.voice_calls())
            .collect()
    }

    // ---- what the media engine reports -------------------------------------------------

    fn session_in(&self, channel_id: &str) -> Option<Arc<super::VoiceSession>> {
        self.on_id(channel_id)
            .voice_session()
            .filter(|s| s.channel_id == channel_id)
    }

    /// The engine's set of send tracks changed (camera or screen share started or stopped):
    /// makes a new offer.
    pub async fn voice_negotiation_needed(&self, channel_id: &str) {
        if let Some(s) = self.session_in(channel_id) {
            s.negotiation_needed().await;
        }
    }

    /// The `PeerConnection`'s state changed. A `disconnected` or `failed` one restarts ICE with
    /// a new offer (§4.7); call it after the engine's own grace period.
    pub async fn voice_media_state(&self, channel_id: &str, state: MediaState) {
        if let Some(s) = self.session_in(channel_id) {
            s.ice_state_changed(state).await;
        }
    }

    /// Restarts ICE with a new offer now (§4.7).
    pub async fn voice_restart_ice(&self, channel_id: &str) {
        if let Some(s) = self.session_in(channel_id) {
            s.restart_ice().await;
        }
    }

    /// A local ICE candidate (`None`: end of candidates) to trickle to the host (§4.2).
    pub fn voice_local_candidate(
        &self,
        channel_id: &str,
        candidate: Option<&str>,
        sdp_mid: Option<&str>,
    ) {
        if let Some(s) = self.session_in(channel_id) {
            s.send_candidate(candidate, sdp_mid);
        }
    }

    /// Chooses the simulcast layer (`q`, `h`, `f`, `off`) of received video mids (§4.5).
    pub fn voice_subscribe(&self, channel_id: &str, choices: &[LayerChoice]) {
        if let Some(s) = self.session_in(channel_id) {
            s.subscribe(choices);
        }
    }

    // ---- DM calls (V1h) -----------------------------------------------------------------

    /// The live call of a DM (`GET .../call`; 404 when there is none).
    ///
    /// # Errors
    ///
    /// `NOT_FOUND` without a live call. The V1b server has no call routes yet (V1h).
    pub async fn call_get(&self, channel_id: &str) -> ChatResult<Call> {
        self.on_id(channel_id).call_get(channel_id).await
    }

    /// Rings the other participants of a DM call, or only `fids` (§3.2).
    ///
    /// # Errors
    ///
    /// If this device is not in the call. The V1b server has no call routes yet (V1h).
    pub async fn call_ring(&self, channel_id: &str, fids: &[String]) -> ChatResult<Call> {
        self.on_id(channel_id).call_ring(channel_id, fids).await
    }

    /// Declines a ring (§3.3).
    ///
    /// # Errors
    ///
    /// If this actor is not rung. The V1b server has no call routes yet (V1h).
    pub async fn call_decline(&self, channel_id: &str) -> ChatResult<()> {
        self.on_id(channel_id).call_decline(channel_id).await
    }

    /// The ended calls of a DM, newest first (§3.4).
    ///
    /// # Errors
    ///
    /// If this actor is not a participant. The V1b server has no call routes yet (V1h).
    pub async fn calls_list(
        &self,
        channel_id: &str,
        after: Option<&str>,
        limit: Option<u32>,
    ) -> ChatResult<CallPage> {
        self.on_id(channel_id)
            .calls_list(channel_id, after, limit)
            .await
    }
}
