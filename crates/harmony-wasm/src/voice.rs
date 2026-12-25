// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The JavaScript API of voice (harmony-spec `harmony-voice.md`) on [`ChatClient`]. The browser
//! owns the `RTCPeerConnection`; core owns the protocol: the state cache, the signalling
//! (perfect negotiation with the client polite, rollback, resume, ICE restart), the msid
//! rewrite of the offers. The page gives core a small object around its PeerConnection (a
//! `PeerMedia`) and tells it what only it sees.
//!
//! ```js
//! const join = await chat.joinVoice(channelId, { self_mute: false }, async (join) => {
//!   const pc = new RTCPeerConnection({ iceServers: join.ice_servers, bundlePolicy: "max-bundle" });
//!   return new BrowserMedia(pc, chat, channelId); // a PeerMedia, see below
//! });
//! chat.voiceNegotiationNeeded(channelId);   // from pc.onnegotiationneeded
//! chat.voiceMediaState(channelId, pc.connectionState);
//! chat.voiceLocalCandidate(channelId, candidate, sdpMid);   // from pc.onicecandidate
//! ```
//!
//! Events arrive on the chat client's `onEvent` callback: `voiceReady`, `voiceStateUpdated`,
//! `voiceStateRemoved`, `voiceSpeaking`, `voiceDisconnected`, `voiceLost`, `voiceJoined`,
//! `voiceTracks`, `voiceLayers`, `voiceSignalError`, `callChanged`, `callRing`, `callRingStop`,
//! `callMissed` (see [`crate::voice_json`]).

use std::sync::Arc;

use harmony_client::chat::{
    ChatError, IceServer, JoinOptions, LayerChoice, LocalOffer, LocalTrack, MediaFactory,
    MediaState, ModerationPatch, PeerMedia,
};
use harmony_client::gateway::transport::BoxFuture;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, future_to_promise};

use crate::chat::{ChatClient, arg, chat_error, json};
use crate::web::{js_error, to_js};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** One participant's stay in a voice room (harmony-voice §2.2). */
export interface VoiceState {
  channel_id: string;
  community_id: string | null;
  connection_id: string;
  fid: string;
  session_id: string;
  self_mute: boolean;
  self_deaf: boolean;
  server_mute: boolean;
  server_deaf: boolean;
  suppress: boolean;
  camera: boolean;
  screen: boolean;
  screen_audio: boolean;
  joined_at: number;
  verification: string;
}
/** The call of this device (`voiceCall`): from a join until it leaves or core gives up, also
 * while it joins again (`reconnecting`) after a loss, a failed media or a move. `self_mute` and
 * `self_deaf` are the user's own choice, which every join of the call uses. */
export interface VoiceCall {
  channel_id: string;
  reconnecting: boolean;
  self_mute: boolean;
  self_deaf: boolean;
}
export interface VoiceIceServer { urls: string[]; username?: string; credential?: string }
/** The host's answer to `joinVoice`; `ice_servers` are for the new RTCPeerConnection. */
export interface VoiceJoin {
  state: VoiceState;
  participants: VoiceState[];
  ice_servers: VoiceIceServer[];
  expires_at: number;
  call: Record<string, unknown> | null;
}
/** A received track and whose it is (`rtc.tracks`); attribute media only to `source`. */
export interface VoiceTrack { mid: string; source: string; fid: string; session_id: string; track: string }
export interface VoiceSpeaking { channel_id: string; speaking: string[]; active: string | null }
export type VoiceTrackKind = "audio" | "camera" | "screen" | "screen_audio";
/** What the page implements around its RTCPeerConnection. Core calls these one SDP operation at a
 * time. Codecs: Opus and VP8 (set codec preferences); camera simulcast rids `q`,`h`,`f` (or
 * `q`,`h`); core rewrites the `a=msid` lines of the offer itself, so report which mid sends which
 * track in `createOffer`. */
export interface PeerMedia {
  /** `setLocalDescription()` with an offer (`iceRestart` for new credentials); resolves the SDP
   * and `{mid, track}` of each send transceiver. */
  createOffer(iceRestart: boolean): Promise<{ sdp: string; tracks: { mid: string; track: VoiceTrackKind }[] }>;
  /** Applies the host's offer and resolves the answer it set as the local description. */
  acceptOffer(sdp: string): Promise<string>;
  acceptAnswer(sdp: string): Promise<void>;
  /** `setLocalDescription({type: "rollback"})`. */
  rollback(): Promise<void>;
  addCandidate(candidate: string | null, sdpMid: string | null): Promise<void>;
  /** `pc.connectionState`. */
  connectionState(): "new" | "connecting" | "connected" | "disconnected" | "failed" | "closed";
  /** New ICE servers (TURN credentials refreshed) for the next restart. */
  setIceServers(servers: VoiceIceServer[]): void;
  /** The room's SFrame keys of the media group's current epoch (harmony-voice §6): on joining
   * once the device is in the group, then after every epoch change. Post them to the transform
   * worker's `SframeContext.setKeys` (harmony-sframe-wasm). Until the first call, send no media
   * and show the room as connecting. */
  setMediaKeys(keys: VoiceKeyUpdate): void;
  close(): void;
}
/** One epoch's media keys; `epoch_secret` is 64 hex digits. Secret: never log or persist it. */
export interface VoiceKeyUpdate {
  channel_id: string;
  connection_id: string;
  group_id: string;
  epoch: number;
  epoch_secret: string;
  own_leaf: number | null;
  members: { leaf: number; fid: string; session_id: string }[];
}
/** Voice events of the chat client's `onEvent` callback; every one has `host`. */
export type VoiceEvent =
  | { type: "voiceReady"; host: string }
  | { type: "voiceStateUpdated"; host: string; state: VoiceState }
  | { type: "voiceStateRemoved"; host: string; channel_id: string; connection_id: string; fid: string; reason: string }
  | ({ type: "voiceSpeaking"; host: string } & VoiceSpeaking)
  | { type: "voiceDisconnected"; host: string; channel_id: string; connection_id: string; reason: string; to_channel_id: string | null; by: string | null }
  | { type: "voiceLost"; host: string; channel_id: string }
  | { type: "voiceJoined"; host: string; channel_id: string; connection_id: string }
  | { type: "voiceTracks"; host: string; connection_id: string; tracks: VoiceTrack[] }
  | { type: "voiceLayers"; host: string; mid: string; active: string[] }
  | { type: "voiceSignalError"; host: string; command: string; code: string; reason: string }
  | { type: "callChanged"; host: string; name: string; call: Record<string, unknown> }
  | { type: "callRing"; host: string; call: Record<string, unknown>; muted: boolean }
  | { type: "callRingStop"; host: string; channel_id: string; call_id: string; reason: string }
  | { type: "callMissed"; host: string; channel_id: string; call_id: string; from: string };
"#;

/// The page's object around its RTCPeerConnection (`PeerMedia` of the TypeScript types) as
/// core's media trait.
struct JsMedia(JsValue);

impl JsMedia {
    /// Calls the method `name` with `args`; a returned promise is awaited.
    fn call(&self, name: &str, args: &[JsValue]) -> BoxFuture<'static, Result<JsValue, ChatError>> {
        let target = self.0.clone();
        let name = name.to_owned();
        let args: Vec<JsValue> = args.to_vec();
        Box::pin(async move {
            let fail = |e: JsValue| protocol(format!("media {name}: {}", js_text(&e)));
            let method = js_sys::Reflect::get(&target, &JsValue::from_str(&name)).map_err(fail)?;
            let method: js_sys::Function = method
                .dyn_into()
                .map_err(|_| protocol(format!("media {name} is not a function")))?;
            let arguments = js_sys::Array::new();
            for a in &args {
                arguments.push(a);
            }
            let result = method.apply(&target, &arguments).map_err(fail)?;
            match result.dyn_into::<js_sys::Promise>() {
                Ok(promise) => JsFuture::from(promise).await.map_err(fail),
                Err(plain) => Ok(plain),
            }
        })
    }
}

fn protocol(what: impl Into<String>) -> ChatError {
    ChatError::Protocol(what.into())
}

fn js_text(e: &JsValue) -> String {
    e.as_string()
        .or_else(|| js_sys::Reflect::get(e, &"message".into()).ok()?.as_string())
        .unwrap_or_else(|| "failed".to_owned())
}

fn nullable(s: Option<String>) -> JsValue {
    s.map_or(JsValue::NULL, |s| JsValue::from_str(&s))
}

impl PeerMedia for JsMedia {
    fn create_offer(&self, ice_restart: bool) -> BoxFuture<'_, Result<LocalOffer, ChatError>> {
        let call = self.call("createOffer", &[JsValue::from_bool(ice_restart)]);
        Box::pin(async move {
            let offer = call.await?;
            let get =
                |key: &str| js_sys::Reflect::get(&offer, &key.into()).unwrap_or(JsValue::NULL);
            let sdp = get("sdp")
                .as_string()
                .ok_or_else(|| protocol("createOffer: no sdp"))?;
            let tracks = js_sys::Array::from(&get("tracks"))
                .iter()
                .map(|t| {
                    let field = |k: &str| {
                        js_sys::Reflect::get(&t, &k.into())
                            .ok()
                            .and_then(|v| v.as_string())
                    };
                    Some(LocalTrack {
                        mid: field("mid")?,
                        track: field("track")?,
                    })
                })
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| protocol("createOffer: tracks need mid and track"))?;
            Ok(LocalOffer { sdp, tracks })
        })
    }

    fn accept_offer(&self, sdp: String) -> BoxFuture<'_, Result<String, ChatError>> {
        let call = self.call("acceptOffer", &[JsValue::from_str(&sdp)]);
        Box::pin(async move {
            call.await?
                .as_string()
                .ok_or_else(|| protocol("acceptOffer: no answer sdp"))
        })
    }

    fn accept_answer(&self, sdp: String) -> BoxFuture<'_, Result<(), ChatError>> {
        let call = self.call("acceptAnswer", &[JsValue::from_str(&sdp)]);
        Box::pin(async move { call.await.map(|_| ()) })
    }

    fn rollback(&self) -> BoxFuture<'_, Result<(), ChatError>> {
        let call = self.call("rollback", &[]);
        Box::pin(async move { call.await.map(|_| ()) })
    }

    fn add_candidate(
        &self,
        candidate: Option<String>,
        sdp_mid: Option<String>,
    ) -> BoxFuture<'_, Result<(), ChatError>> {
        let call = self.call("addCandidate", &[nullable(candidate), nullable(sdp_mid)]);
        Box::pin(async move { call.await.map(|_| ()) })
    }

    fn state(&self) -> MediaState {
        js_sys::Reflect::get(&self.0, &"connectionState".into())
            .ok()
            .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
            .and_then(|f| f.call0(&self.0).ok())
            .and_then(|s| s.as_string())
            .map_or(MediaState::New, |s| MediaState::parse(&s))
    }

    fn set_ice_servers(&self, servers: Vec<IceServer>) {
        if let Ok(value) = serde_json::to_value(&servers)
            && let Ok(method) = js_sys::Reflect::get(&self.0, &"setIceServers".into())
            && let Ok(method) = method.dyn_into::<js_sys::Function>()
        {
            let _ = method.call1(&self.0, &to_js(&value));
        }
    }

    fn set_media_keys(&self, keys: harmony_client::chat::KeyUpdate) {
        if let Ok(value) = serde_json::to_value(&keys)
            && let Ok(method) = js_sys::Reflect::get(&self.0, &"setMediaKeys".into())
            && let Ok(method) = method.dyn_into::<js_sys::Function>()
        {
            let _ = method.call1(&self.0, &to_js(&value));
        }
    }

    fn stop_sending(&self) {
        // The page stops its own tracks before it leaves; `stopSending` is for one that does not.
        if let Ok(method) = js_sys::Reflect::get(&self.0, &"stopSending".into())
            && let Ok(method) = method.dyn_into::<js_sys::Function>()
        {
            let _ = method.call0(&self.0);
        }
    }

    fn close(&self) {
        if let Ok(method) = js_sys::Reflect::get(&self.0, &"close".into())
            && let Ok(method) = method.dyn_into::<js_sys::Function>()
        {
            let _ = method.call0(&self.0);
        }
    }
}

/// A [`MediaFactory`] from the page's `makeMedia(join)` function, which resolves a `PeerMedia`.
fn factory_of(maker: js_sys::Function) -> MediaFactory {
    Arc::new(move |join: harmony_client::chat::JoinInfo| {
        let maker = maker.clone();
        Box::pin(async move {
            let value = serde_json::to_value(&join).map_err(|e| protocol(e.to_string()))?;
            let page_media = maker
                .call1(&JsValue::NULL, &to_js(&value))
                .map_err(|e| protocol(format!("makeMedia: {}", js_text(&e))))?;
            let page_media = JsFuture::from(js_sys::Promise::resolve(&page_media))
                .await
                .map_err(|e| protocol(format!("makeMedia: {}", js_text(&e))))?;
            let media: Arc<dyn PeerMedia> = Arc::new(JsMedia(page_media));
            Ok(media)
        }) as BoxFuture<'static, _>
    })
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct PatchArg {
    server_mute: Option<bool>,
    server_deaf: Option<bool>,
}

fn patch_of(patch: &JsValue) -> Result<ModerationPatch, JsValue> {
    let p: PatchArg = arg(patch)?;
    Ok(ModerationPatch {
        server_mute: p.server_mute,
        server_deaf: p.server_deaf,
    })
}

#[wasm_bindgen]
impl ChatClient {
    /// Whether the host that holds `channel` lists voice (a client must not offer voice
    /// features on one that does not).
    #[wasm_bindgen(js_name = "voiceAvailable", unchecked_return_type = "Promise<boolean>")]
    pub fn voice_available(&self, channel: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move { Ok(JsValue::from_bool(c.voice_available(&channel).await)) })
    }

    /// Joins a voice channel or DM call. `options`: `{self_mute, self_deaf, ring}`. The host's
    /// answer is passed to `makeMedia(join)`, which makes the page's `PeerMedia`; the first
    /// offer is sent. Core joins again by itself after a move or a lost connection (events
    /// `voiceDisconnected`, `voiceLost`, `voiceJoined`), calling `makeMedia` again.
    #[wasm_bindgen(js_name = "joinVoice", unchecked_return_type = "Promise<VoiceJoin>")]
    pub fn join_voice(
        &self,
        channel: String,
        options: JsValue,
        #[wasm_bindgen(js_name = makeMedia, unchecked_param_type = "(join: VoiceJoin) => PeerMedia | Promise<PeerMedia>")]
        make_media: js_sys::Function,
    ) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            let options: JoinOptions = arg(&options)?;
            json(
                &c.voice_join(&channel, options, factory_of(make_media))
                    .await
                    .map_err(chat_error)?,
            )
        })
    }

    /// Leaves the room and closes the media.
    #[wasm_bindgen(js_name = "leaveVoice", unchecked_return_type = "Promise<void>")]
    pub fn leave_voice(&self, channel: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            c.voice_leave(&channel).await.map_err(chat_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Changes self mute and self deafen (`undefined` leaves a flag as it is).
    #[wasm_bindgen(
        js_name = "setVoiceSelf",
        unchecked_return_type = "Promise<VoiceState>"
    )]
    pub fn set_voice_self(
        &self,
        channel: String,
        self_mute: Option<bool>,
        self_deaf: Option<bool>,
    ) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            json(
                &c.voice_set_self(&channel, self_mute, self_deaf)
                    .await
                    .map_err(chat_error)?,
            )
        })
    }

    /// Server-mutes or deafens a participant: `patch` is `{server_mute?, server_deaf?}`.
    #[wasm_bindgen(
        js_name = "moderateVoice",
        unchecked_return_type = "Promise<VoiceState>"
    )]
    pub fn moderate_voice(&self, channel: String, fid: String, patch: JsValue) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            json(
                &c.voice_moderate(&channel, &fid, &patch_of(&patch)?)
                    .await
                    .map_err(chat_error)?,
            )
        })
    }

    /// Moves a participant to another voice channel of the community.
    #[wasm_bindgen(js_name = "moveVoiceMember", unchecked_return_type = "Promise<void>")]
    pub fn move_voice_member(&self, channel: String, fid: String, to: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            c.voice_move(&channel, &fid, &to)
                .await
                .map_err(chat_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Disconnects a participant from the room.
    #[wasm_bindgen(
        js_name = "disconnectVoiceMember",
        unchecked_return_type = "Promise<void>"
    )]
    pub fn disconnect_voice_member(&self, channel: String, fid: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            c.voice_disconnect(&channel, &fid)
                .await
                .map_err(chat_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Stores server mute or deafen for a member who is not connected (`patch` as
    /// `moderateVoice`); resolves `{server_mute, server_deaf}`.
    #[wasm_bindgen(
        js_name = "setVoiceMemberState",
        unchecked_return_type = "Promise<{ server_mute: boolean; server_deaf: boolean }>"
    )]
    pub fn set_voice_member_state(
        &self,
        community: String,
        fid: String,
        patch: JsValue,
    ) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            let (server_mute, server_deaf) = c
                .voice_member_state(&community, &fid, &patch_of(&patch)?)
                .await
                .map_err(chat_error)?;
            Ok(to_js(
                &serde_json::json!({ "server_mute": server_mute, "server_deaf": server_deaf }),
            ))
        })
    }

    /// STUN/TURN servers and their expiry (`GET /ice-servers`).
    #[wasm_bindgen(
        js_name = "voiceIceServers",
        unchecked_return_type = "Promise<{ ice_servers: VoiceIceServer[]; expires_at: number }>"
    )]
    pub fn voice_ice_servers(&self, channel: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(
            async move { json(&c.voice_ice_servers(&channel).await.map_err(chat_error)?) },
        )
    }

    /// The room's participants as the host lists them now (the cache is `voiceRoom`).
    #[wasm_bindgen(
        js_name = "voiceParticipants",
        unchecked_return_type = "Promise<VoiceState[]>"
    )]
    pub fn voice_participants(&self, channel: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            json(&c.voice_participants(&channel).await.map_err(chat_error)?)
        })
    }

    /// The participants of a room from the cache that `voice.ready` and the `voiceState*`
    /// events keep, in join order.
    #[wasm_bindgen(js_name = "voiceRoom", unchecked_return_type = "VoiceState[]")]
    pub fn voice_room(&self, channel: &str) -> Result<JsValue, JsValue> {
        json(&self.client.voice_room(channel))
    }

    /// Every room with participants, as `{host, channel_id}`.
    #[wasm_bindgen(
        js_name = "voiceBusyRooms",
        unchecked_return_type = "{ host: string; channel_id: string }[]"
    )]
    pub fn voice_busy_rooms(&self) -> Result<JsValue, JsValue> {
        let rooms: Vec<_> = self
            .client
            .voice_busy_rooms()
            .into_iter()
            .map(|(host, channel_id)| serde_json::json!({ "host": host, "channel_id": channel_id }))
            .collect();
        json(&rooms)
    }

    /// Who speaks in a room and who is the active speaker.
    #[wasm_bindgen(
        js_name = "voiceSpeaking",
        unchecked_return_type = "VoiceSpeaking | null"
    )]
    pub fn voice_speaking(&self, channel: &str) -> Result<JsValue, JsValue> {
        json(&self.client.voice_speaking(channel))
    }

    /// This device's own connection, if it is in a room.
    #[wasm_bindgen(js_name = "voiceOwn", unchecked_return_type = "VoiceState | null")]
    pub fn voice_own(&self) -> Result<JsValue, JsValue> {
        json(&self.client.voice_own())
    }

    /// The call of this device, also while it joins again after a loss, a failed media or a
    /// move; `null` once it left or core gave up (a `voiceDisconnected` event).
    #[wasm_bindgen(js_name = "voiceCall", unchecked_return_type = "VoiceCall | null")]
    pub fn voice_call(&self) -> Result<JsValue, JsValue> {
        json(&self.client.voice_call())
    }

    /// The receive tracks of this device's connection in `channel` (`rtc.tracks`).
    #[wasm_bindgen(js_name = "voiceTracks", unchecked_return_type = "VoiceTrack[]")]
    pub fn voice_tracks(&self, channel: &str) -> Result<JsValue, JsValue> {
        json(&self.client.voice_tracks(channel))
    }

    /// The live DM calls on every connected host.
    #[wasm_bindgen(
        js_name = "voiceCalls",
        unchecked_return_type = "Record<string, unknown>[]"
    )]
    pub fn voice_calls(&self) -> Result<JsValue, JsValue> {
        json(&self.client.voice_calls())
    }

    /// The page's send tracks changed (camera or screen share started or stopped), or the
    /// PeerConnection fired `negotiationneeded`: core makes a new offer.
    #[wasm_bindgen(
        js_name = "voiceNegotiationNeeded",
        unchecked_return_type = "Promise<void>"
    )]
    pub fn voice_negotiation_needed(&self, channel: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            c.voice_negotiation_needed(&channel).await;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// `pc.connectionState` changed (`new`, `connecting`, `connected`, `disconnected`,
    /// `failed`, `closed`). `disconnected` and `failed` restart ICE.
    #[wasm_bindgen(js_name = "voiceMediaState", unchecked_return_type = "Promise<void>")]
    pub fn voice_media_state(&self, channel: String, state: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            c.voice_media_state(&channel, MediaState::parse(&state))
                .await;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// The transform worker got a frame of a media epoch it has no keys for yet
    /// (`future_epoch`): fetches the missing commits of the room's group, then calls
    /// `setMediaKeys` again if the epoch moved (harmony-voice §6.4).
    #[wasm_bindgen(js_name = "voiceMediaCatchUp", unchecked_return_type = "Promise<void>")]
    pub fn voice_media_catch_up(&self, channel: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            c.voice_media_catch_up(&channel).await.map_err(chat_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Restarts ICE now (a new offer with new credentials).
    #[wasm_bindgen(js_name = "voiceRestartIce", unchecked_return_type = "Promise<void>")]
    pub fn voice_restart_ice(&self, channel: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            c.voice_restart_ice(&channel).await;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// A local ICE candidate (`null`: end of candidates), trickled to the host.
    #[wasm_bindgen(js_name = "voiceLocalCandidate")]
    pub fn voice_local_candidate(
        &self,
        channel: &str,
        candidate: Option<String>,
        #[wasm_bindgen(js_name = sdpMid)] sdp_mid: Option<String>,
    ) {
        self.client
            .voice_local_candidate(channel, candidate.as_deref(), sdp_mid.as_deref());
    }

    /// Chooses the simulcast layer of received video: `[{mid, layer: "q" | "h" | "f" | "off"}]`.
    #[wasm_bindgen(js_name = "voiceSubscribe")]
    pub fn voice_subscribe(
        &self,
        channel: &str,
        #[wasm_bindgen(unchecked_param_type = "{ mid: string; layer: string }[]")] choices: JsValue,
    ) -> Result<(), JsValue> {
        let choices: Vec<LayerChoice> = serde_json::from_str(&String::from(
            js_sys::JSON::stringify(&choices).map_err(|_| js_error("choices are not JSON"))?,
        ))
        .map_err(js_error)?;
        self.client.voice_subscribe(channel, &choices);
        Ok(())
    }

    /// The live call of a DM (rejects `NOT_FOUND` without one). The V1b server has no call
    /// routes yet (V1h).
    #[wasm_bindgen(
        js_name = "getCall",
        unchecked_return_type = "Promise<Record<string, unknown>>"
    )]
    pub fn get_call(&self, channel: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move { json(&c.call_get(&channel).await.map_err(chat_error)?) })
    }

    /// Rings the other participants of a DM call, or only `fids`.
    #[wasm_bindgen(
        js_name = "ringCall",
        unchecked_return_type = "Promise<Record<string, unknown>>"
    )]
    pub fn ring_call(&self, channel: String, fids: Option<Vec<String>>) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            json(
                &c.call_ring(&channel, &fids.unwrap_or_default())
                    .await
                    .map_err(chat_error)?,
            )
        })
    }

    /// Declines a ring.
    #[wasm_bindgen(js_name = "declineCall", unchecked_return_type = "Promise<void>")]
    pub fn decline_call(&self, channel: String) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            c.call_decline(&channel).await.map_err(chat_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// The ended calls of a DM, newest first: `{items, next}`.
    #[wasm_bindgen(
        js_name = "listCalls",
        unchecked_return_type = "Promise<{ items: Record<string, unknown>[]; next: string | null }>"
    )]
    pub fn list_calls(
        &self,
        channel: String,
        after: Option<String>,
        limit: Option<u32>,
    ) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            json(
                &c.calls_list(&channel, after.as_deref(), limit)
                    .await
                    .map_err(chat_error)?,
            )
        })
    }
}
