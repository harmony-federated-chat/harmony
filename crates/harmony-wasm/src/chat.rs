// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The JavaScript API of the chat client: end-to-end encrypted messages in communities and
//! DMs, decrypted events, device approval, and the key backup (passkey or recovery code, see
//! [`crate::prf`]).
//!
//! ```js
//! const store = await WebKeyStore.open();
//! const session = await store.load("default");
//! const chat = await ChatClient.start(store, session, (event) => console.log(event));
//! const community = await chat.createCommunity("Friends");
//! await chat.sendText(community.channels[0].id, "hello");
//! const page = await chat.listMessages(community.channels[0].id);
//! ```
//!
//! A sensitive action (core §6.6, e.g. `approveDevice` after comparing codes) the server wants
//! confirmed rejects with an `Error` named `StepUpRequired` that carries the challenge's
//! `nonce`. The app confirms with a [`crate::web::StepUp`] and calls again with its proof:
//!
//! ```js
//! try {
//!   await chat.approveDevice(sessionId);
//! } catch (e) {
//!   if (e.name !== "StepUpRequired") throw e;
//!   const stepUp = await StepUp.start(session, e.nonce, `${origin}/auth/callback`);
//!   // open stepUp.authorizeUrl in a popup; its callback page hands back its URL
//!   await chat.approveDevice(sessionId, stepUp.finish(callbackUrl));
//! }
//! ```

use std::rc::Rc;
use std::sync::Arc;

use harmony_client::certs::HttpCertResolver;
use harmony_client::chat::{
    ChatClient as Client, ChatClientConfig, ChatError, MessageDraft, MessageQuery, NewInvite,
    NotificationLevel, NotificationUpdate, ProfileEdit, RenewingTokenSource, SessionEvent,
    ShownProfile, Space,
};
use harmony_client::login::{Hsat, SessionsClient, StepUpPrompt};
use harmony_e2ee::attachment::AttachmentRef;
use harmony_e2ee::expression::Picture;
use harmony_e2ee::vault::{Wrapper, WrapperKind};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

use crate::chat_json::{approval_name, host_event_json, message_json, push_keys};
use crate::localstore::{EngineStore, Flusher, engine_record};
use crate::prf::{self, named_error};
use crate::web::{Session, WebKeyStore, js_error, to_js};
use harmony_client::chat::api_error_text;

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** How the signature of a message was judged. `unapproved`: its author never approved the device
 * that sent it. `approvalPending`: that is not known yet, say nothing. `approvalUnanswered`: it could
 * not be checked for a minute. None of the three is verified; a `senderChecked` event tells when one
 * changes. */
export type Verification =
  | "currentVerified" | "historicallyVerified" | "revokedAfter"
  | "approvalPending" | "approvalUnanswered" | "unapproved";
/** A message. `state` says whether it could be decrypted: `ready` has `body`; `pending`
 * (`epoch`, `key` or `verify`) can still become readable, after a `keysUpdated` event;
 * `rejected` must not be shown. */
export interface ChatMessage {
  /** The name its sender gave it (`sendMessage`'s `client_ref`); not on a webhook's. */
  client_ref?: string;
  id: string;
  channel_id: string;
  author: string;
  session_id: string;
  created_at: number;
  edited: boolean;
  thread_id: string | null;
  state: "ready" | "pending" | "rejected";
  body?: {
    text: string;
    format: string;
    reply_to: string | null;
    silent: boolean;
    verification: Verification;
    attachments: AttachmentRef[];
    /** The id of the community sticker this message is, if any. */
    sticker: string | null;
    /** The pictures of custom emoji (`<:name:id>` in `text`) from outside the community, by
     * `id`, for `emojiImage`. An emoji without one is of the channel's community, or shows as
     * `:name:`. */
    expressions: { kind: "emoji"; id: string; name: string; picture: EmojiPicture }[];
    /** Set when a webhook posted the message. It is not encrypted. */
    webhook?: { id: string; name: string };
  };
  /** Only on what `sendMessage` returns: the ids of the emoji from outside the community whose
   * picture was not sent along. Readers see `:name:`. */
  dropped_pictures?: string[];
  /** One entry per emoji: how many reacted and whether this account did. `tag` is for
   * `listReactors`, `joinReaction` and `leaveReaction`; `emoji` is null if it could not be
   * read. Two entries may have the same `emoji` and different pictures: go by `tag`.
   * `pictures` are uploads of one picture, for `emojiImage`. */
  reactions: { tag: string; emoji: string | null; pictures?: EmojiPicture[]; count: number; me: boolean }[];
  pending?: "epoch" | "key" | "verify";
  reason?: string;
}

/** An attachment of a message body, with the key material `downloadAttachment` needs; pass it
 * back unchanged. */
export interface AttachmentRef {
  id: string;
  name: string;
  mime: string;
  size: number;
  width: number | null;
  height: number | null;
  [key: string]: unknown;
}

/** The picture of an emoji that came with a message or reaction: pass it to `emojiImage`
 * unchanged. The same picture always has the same `digest`. */
export interface EmojiPicture {
  id: string;
  size: number;
  /** As the sender says. */
  animated: boolean;
  digest: string;
  [key: string]: unknown;
}

/** The emoji of one community for `usableEmoji`. `own`: the channel is in this community. Those of
 * others are sent as pictures. `sendable`: they can be used here now (always for the own). */
export interface EmojiGroup {
  community_id: string;
  community_name: string;
  host: string;
  community_icon: string | null;
  own: boolean;
  sendable: boolean;
  emoji: CustomEmoji[];
}

/** A custom emoji of a community; its image is `downloadImage(community, id)`. */
export interface CustomEmoji {
  id: string;
  community_id: string;
  name: string;
  animated: boolean;
  mime: string;
  size: number;
  created_by: string;
  created_at: number;
}

/** A sticker of a community; its image is `downloadImage(community, id)`. */
export interface Sticker {
  id: string;
  community_id: string;
  name: string;
  description: string | null;
  animated: boolean;
  mime: string;
  size: number;
  created_by: string;
  created_at: number;
}

/** A thread or forum post (harmony-chat §2.18.1). */
export interface ChatThread {
  id: string;
  channel_id: string;
  community_id?: string | null;
  name: string;
  owner: string;
  origin_message_id?: string | null;
  first_message_id?: string | null;
  archived: boolean;
  locked: boolean;
  auto_archive_minutes: number;
  last_activity_at: number;
  last_message_id?: string | null;
  message_count: number;
  created_at: number;
  last_read_id?: string | null;
  mention_count: number;
}

/** Where another member stopped reading a thread. */
export interface ThreadReadPosition {
  fid: string;
  last_read_id: string;
}

/** What to change of a thread. */
export interface ThreadPatch {
  name?: string;
  archived?: boolean;
  locked?: boolean;
  auto_archive_minutes?: number;
}

/** A pinned message. */
export interface Pin {
  pinned_by: string;
  pinned_at: number;
  message: ChatMessage;
}

/** The last message read in a channel, and the unread mentions. */
export interface ReadState {
  channel_id: string;
  last_read_id: string | null;
  mention_count: number;
}

/** Whether a profile is the account's own word (harmony-chat §2.11.7). `verified`: signed by the
 * account. `unsigned`: the server's word, as before signed profiles; nothing is wrong. `invalid`:
 * the signature is not right; the fields are `null`, show only the FID (but see `to_confirm` for
 * the own one). `unchecked`: could not be
 * checked now; read it again later. */
export type ProfileState = "unchecked" | "verified" | "unsigned" | "invalid";

/** Why a profile is not verified. `signed_before` (unsigned): this device has seen a signed one.
 * `no_answer`, `in_future`: unchecked, or verified: then the fields are those that were verified
 * last, because what the server sends now could not be checked. Show this with `verified` too, for
 * example "could not be checked now, this may be an older version": a server can keep a reader on
 * an old profile like that for as long as it wants. The others: invalid. */
export type ProfileProblem =
  | "signed_before" | "no_answer" | "in_future" | "malformed" | "other_actor" | "bad_signature"
  | "untrusted" | "unapproved";

export type ProfileField = "display_name" | "bio" | "avatar" | "banner";

/** An account's profile; `avatar` and `banner` are for `downloadActorImage`, which checks the
 * hash that a signed picture has in there. Compare pictures by the part before the first `.`. */
export interface Profile {
  fid: string;
  display_name: string | null;
  avatar: string | null;
  bot: boolean;
  bio: string | null;
  banner: string | null;
  created_at: number | null;
  /** `display_name` is the name from the login service or an administrator, not a chosen one. */
  name_from_account: boolean;
  state: ProfileState;
  problem: ProfileProblem | null;
  /** Verified, but the server serves an older copy than the one that is shown here. */
  outdated: boolean;
  /** Whether `display_name` is signed. */
  name_signed: boolean;
  /** Only of the own profile, else `null`: the values whose last signature is from a device that
   * is revoked now, or that cannot be checked any more. `""`: that device left the field empty, or
   * cleared it. Ask for all of them in one step: once some are answered and the profile is unsigned,
   * other devices of the user may not ask about the rest. The fields have them too, also if the
   * state is `invalid`: show them, and ask the user whether they are right. They are not signed
   * for being on the screen: pass them to `confirmProfile`, or let the user edit them. */
  to_confirm: ShownProfile | null;
}

/** A change of the account's own profile: a field left out stays, `null` clears it. The pictures
 * are IDs of `uploadPicture`. */
export type ProfileEdit = Partial<Record<ProfileField, string | null>>;

/** The values of the own profile that are on the screen, as `Profile` has them. A field left out:
 * not on the screen. `""`: on the screen, visibly without a value (also for the display name if
 * `name_from_account`). */
export type ShownProfile = Partial<Record<ProfileField, string>>;

/** The own profile. It is not signed until the fields in `not_shown` were on the screen. */
export interface OwnProfile {
  profile: Profile;
  not_shown: ProfileField[];
}

/** An uploaded picture. `data` is what everybody gets (WebP): show it before it is used. */
export interface UploadedPicture {
  id: string;
  data: Uint8Array;
}

/** A page of messages, oldest first. */
export interface MessagePage {
  items: ChatMessage[];
  has_more_before: boolean;
  has_more_after: boolean;
}

/** Which messages to list: at most one of `before`, `after`, `around` (message IDs). */
export interface MessageQuery {
  before?: string;
  after?: string;
  around?: string;
  /** 1 to 100, default 50. */
  limit?: number;
  thread_id?: string;
}

/** A space-list entry (harmony-chat §5.2): a community, a DM or a folder of the rail. */
export interface Space {
  key: string;
  host: string;
  kind: "community" | "dm" | "folder";
  id: string;
  position: number;
  name?: string;
  color?: string;
  folder?: string;
  pinned?: string[];
}

/** One notification setting: `level` null inherits; `muted_until` is a time in ms. */
export interface NotificationSetting {
  community_id: string | null;
  channel_id: string | null;
  level: "all" | "mentions" | "none" | null;
  muted_until: number | null;
}

/** A push subscription of this account at a host. */
export interface PushSubscription {
  id: string;
  session_id: string;
  endpoint: string;
  created_at: number;
}

export interface NotificationSettings {
  communities: NotificationSetting[];
  channels: NotificationSetting[];
}

/** A change to a notification setting: a missing field stays, `null` clears it. */
export interface NotificationUpdate {
  level?: "all" | "mentions" | "none" | null;
  muted_until?: number | null;
}

/** Where someone stopped reading a channel (a read receipt, §2.10.1). */
export interface ReadPosition {
  fid: string;
  last_read_id: string;
  read_at: number | null;
}

export interface ReadReceiptPrefs {
  send: boolean;
  overrides: Record<string, boolean>;
}

/** Who may start a DM with the account (`dm_from`: `everyone`, `shared_community`,
 * `nobody` or as the server says) and the per-community switches. */
export interface DmSettings {
  dm_from: string;
  communities: Record<string, boolean>;
}

/** A sign-in of the own account (harmony-chat §4.2.7). Its labels come from the server and
 * approve nothing. */
export interface SignIn {
  session_id: string;
  client_hint: string | null;
  sign_in_method: string;
  approver_session: string | null;
  signed_in_at: number;
  approved: boolean;
}

/** The text of an accepted message request, kept until the message itself is readable.
 * Unverified: show it as plain text. */
export interface RequestText {
  request_id: string;
  from: string;
  text: string;
  sent_at: number;
  requested_at: number;
}

/** A message request (harmony-chat §3.3.1): a DM from someone new, joined only once accepted.
 * `message` is the sealed first message, unverified text. */
export interface DmRequest {
  id: string;
  from: string;
  host: string;
  channel_id: string;
  channel_type: "dm" | "group_dm";
  created_at: number;
  ignored: boolean;
  display_name: string | null;
  avatar: string | null;
  message: { text: string; sent_at: number; signature_checked: boolean } | null;
}

/** The slash commands of one bot (harmony-chat §2.20.3). */
export interface BotCommands {
  bot: string;
  commands: {
    name: string;
    description: string;
    options: { name: string; description: string; type: string; required: boolean }[];
  }[];
}

/** Communities, channels, invites and members are the objects of the harmony-chat API
 * (docs/spec/harmony-chat.md), passed through as the server sends them. */
export type Community = Record<string, unknown> & { id: string; name: string };
export type Channel = Record<string, unknown> & { id: string; type: string };
export type CommunityView = Record<string, unknown> & {
  community: Community;
  channels: Channel[];
};
export type Invite = Record<string, unknown> & { code: string };
/** A member of a community (harmony-chat §2.6). */
export type Member = Record<string, unknown> & {
  community_id: string;
  fid: string;
  nick: string | null;
  roles: string[];
  joined_at: number;
};
/** A role of a community (harmony-chat §2.3); `permissions` is a decimal bitset. */
export type Role = Record<string, unknown> & {
  id: string;
  name: string;
  position: number;
  permissions: string;
};
/** A report with what the reporter's client sent: `evidence_view` is the reported message's id,
 * author and text, when the evidence can be read. */
export type Report = Record<string, unknown> & {
  id: string;
  channel_id: string;
  reporter: string;
  reason: string;
  status: string;
  evidence_view: { message_id: string | null; author: string; text: string } | null;
};
/** A report of another server; `created_at` is in UNIX milliseconds. */
export interface ServerReport { id: string; domain: string; reason: string; comment: string | null; created_at: number }
/** An entry of the audit log (`changes` as the server sends them). */
export interface AuditEntry {
  id: string;
  actor: string;
  action: string;
  target_id: string | null;
  changes: unknown;
  reason: string | null;
  created_at: number;
}
/** A webhook; `url` of a just created one is the only place its token can be read. */
export type Webhook = Record<string, unknown> & {
  id: string;
  community_id: string;
  channel_id: string;
  name: string;
  avatar_url: string | null;
};
export type CreatedWebhook = Webhook & { url: string };
/** The community's content rules (chat spec §2.15b). */
export type ContentRules = Record<string, unknown> & { version: number; rules: Record<string, unknown>[] };
/** The part of `GET /server` the app reads: who may create communities. */
export interface ServerInfo {
  community_creation: { local: string; foreign: string; foreign_allow: string[] };
}
/** A page of a list; `next` is the cursor of the next page, absent on the last. */
export interface Paged<T> {
  items: T[];
  next?: unknown;
}

/** The `name` of an `Error` a `ChatClient` promise rejects with, where the app reacts to it:
 * `StepUpRequired` (a sensitive action to confirm, with `nonce`), `NoVault` (the account has no
 * key backup), `VaultKeyWrong` (that recovery code or passkey does not open it; nothing was
 * kept), `VaultLocked` (this device does not hold the backup's key: restore first),
 * `NoPasskey` (the backup has no passkey wrapper for the provider's RP), `PrfUnavailable`
 * (the PRF provider failed or was cancelled, `message` says how), `RootAlready` (this device
 * cannot start fresh again: sign in again first), `BackupReplaced` (that code or passkey is from
 * before a loss: it opens the old history and approves nothing), `BackupKeyMissing` (the new
 * backup key has not arrived here) and `BackupForeign` (the backup on the server is not the one
 * of this account's key: delete it first). `SessionExpired` (by this computer's clock) and
 * `SessionRefused` (a 401, from whoever) come from `start`: ask with `WebKeyStore.checkEnded`.
 * Other errors are plain. */
export type ChatErrorName =
  | "StepUpRequired"
  | "NoVault"
  | "SessionExpired"
  | "SessionRefused"
  | "VaultKeyWrong"
  | "VaultLocked"
  | "NoPasskey"
  | "PrfUnavailable"
  | "ChannelOpened"
  | "RootAlready"
  | "BackupReplaced"
  | "BackupKeyMissing"
  | "BackupForeign"
  | "WrongPicture";
/** What `WebKeyStore.checkEnded` found out: the server accepts the session, did not say, said for
 * the first time that it is over (ask again after 30 seconds or more), or the session and its keys
 * are deleted. */
export type EndCheck = "goesOn" | "unknown" | "ended" | "deleted";
/** What became of the key of a device that was signed out: `revoked` (nobody believes it any
 * more), `no_key` (it had none), `pending` (it still counts; the client tries again at every
 * connection), `unsupported` (it still counts; the server is too old) or `not_approved` (it still
 * counts; the client takes it away once this device is approved). The session has ended in every case. */
export type Held = { fid: string; session_id: string; reason: "unapproved" | "not_in_dm" | "not_member" | "unchecked" };
export type KeyRemoval = "revoked" | "no_key" | "pending" | "unsupported" | "not_approved";
/** The backup key after a loss: `none` (there is no backup), `replaced` (nothing left to do),
 * `needs_new_way` (it has a new key, and the user needs a new recovery code or passkey; it can
 * wait), `known` (the lost device knows the key and it still counts) or `unchecked` (it could not
 * be told whether this device has the current key, so nothing was done about it). */
export type LostBackup = "none" | "known" | "replaced" | "needs_new_way" | "unchecked";
/** What came of `reportLost`; `sessions` are all that were signed out. */
export interface LostReport {
  key: KeyRemoval;
  sessions: string[];
  backup: LostBackup;
}
/** What came of `signOutOthers`: how many sessions ended, and what became of their keys. */
export interface OthersSignedOut {
  count: number;
  key: KeyRemoval;
}
/** A device that was approved through a lost one ("Are these yours?"). `by_backup`: with the
 * recovery code or a passkey; `current`: this device, which always stays. */
export interface ApprovedDevice {
  session_id: string;
  approved_at: number;
  by_backup: boolean;
  current: boolean;
}
/** Who signed out this device. `name` is null if this device never saw it in the list. */
export interface SignedOutBy {
  session_id: string | null;
  name: string | null;
  at: number;
  reason: "signed_out" | "lost";
}
/** A key backup whose key was replaced after a loss: still readable with what opened it before.
 * `finished`: all of it is in the new backup, and it goes after 30 days. `read`: how much of it
 * this device has; null without its key. */
export interface OldBackup {
  vault_id: string;
  frozen_at: number;
  record_count: number;
  has_recovery_code: boolean;
  has_passkey: boolean;
  finished: boolean;
  /** When it is removed for good (ms), once it is `finished`. */
  goes_at: number | null;
  read: "unread" | "read" | "partly" | null;
}
/** The account's key backup (vault, harmony-chat §4.9). */
export interface VaultStatus {
  exists: boolean;
  this_device_holds_key: boolean;
  has_recovery_code: boolean;
  has_passkey: boolean;
  record_count: number;
  /** The key was replaced after a loss and nothing opens the new backup yet: the user needs a new
   * recovery code or passkey. Until then new keys are on the devices only. */
  needs_new_way: boolean;
  /** The new key has not arrived here from the other devices: one of them makes the new way, or
   * `replaceBackupKey`. */
  waits_for_key: boolean;
  /** Something is wrong: the backup on the server is not the one of the key that counts, which this
   * device holds. Nothing goes into it: `deleteVault`, then make a new one. */
  foreign: boolean;
  /** The backups whose key was replaced. `exists` is only about the one in use. */
  old: OldBackup[];
}
/** One way to open the key backup: a passkey (`prf`) or a recovery code. */
export interface VaultWrapper {
  id: string;
  kind: "prf" | "recovery";
  /** The passkey's credential ID, base64url (`prf`). */
  credential_id?: string;
  rp_id?: string;
  created_at: number;
}
/** What the callback of `ChatClient.start` receives. */
/** Who came to a group DM and who left it, when this device noticed it. */
export type ParticipantChange = { at: number; added: string[]; removed: string[] };
export type ChatEvent =
  | { type: "connected"; host: string; home: boolean; resumed: boolean }
  | { type: "disconnected"; host: string; home: boolean; reason: string }
  | { type: "hostUnavailable"; host: string; communityIds: string[] }
  | { type: "hostAvailable"; host: string }
  | { type: "closed"; reason: string }
  | { type: "certRenewed"; cert_pem: string }
  | { type: "sessionEnded"; reason: string }
  /** The own profile, checked: after each start, whenever a device of the account changed it, and
   * when there is something new in `to_confirm`. */
  | { type: "profileUpdated"; profile: Profile }
  | { type: "messageCreated" | "messageDecrypted"; message: ChatMessage }
  | { type: "messageUpdated"; channel_id: string; message_id: string; author: string; body: ChatMessage["body"] | null }
  | { type: "senderChecked"; channel_id: string; message_id: string; verification: Verification }
  | { type: "messageDeleted"; channel_id: string; id: string }
  | { type: "communityCreated"; community: CommunityView }
  | { type: "communityUpdated"; community: Community }
  | { type: "communityRemoved"; community_id: string; reason: string }
  | { type: "channelCreated" | "channelUpdated" | "dmCreated" | "dmUpdated"; channel: Channel }
  | { type: "channelDeleted"; id: string; community_id: string }
  | { type: "dmRemoved"; id: string; reason: string }
  | { type: "memberJoined"; member: Record<string, unknown> }
  | { type: "memberRemoved"; community_id: string; fid: string }
  | { type: "communityChanged"; community_id: string }
  | { type: "keysUpdated" }
  | { type: "approvalNeeded" }
  | { type: "deviceApproved"; session_id: string }
  /** A device its user did not approve is in an encrypted group: nothing is sent there. */
  | { type: "deviceRefused"; channel_ids: string[]; host: string; group_id: string; fid: string; session_id: string; reason: "unapproved" | "not_in_dm" | "not_member" | "unchecked"; call: string | null }
  | { type: "participantsChanged"; channel_id: string }
  /** After `closed`: another device signed this one out. */
  | { type: "signedOut"; by: SignedOutBy }
  /** The devices signed out whose keys still count changed; empty when all is done. */
  | { type: "signOutsPending"; sessions: string[] }
  | { type: "backupChanged"; status: VaultStatus }
  | { type: "newSignIn"; sign_in: SignIn }
  | { type: "dmRequest"; request: DmRequest }
  | { type: "reactionAdded"; channel_id: string; message_id: string; tag: string; emoji: string | null; pictures?: EmojiPicture[]; fid: string; count: number }
  | { type: "reactionRemoved"; channel_id: string; message_id: string; tag: string; fid: string; count: number }
  | { type: "typing"; channel_id: string; fid: string; until: number }
  | { type: "presence"; fid: string; status: string; host: string }
  | { type: "pinsChanged"; channel_id: string }
  | { type: "threadChanged"; thread: ChatThread }
  | { type: "threadRemoved"; channel_id: string; thread_id: string }
  | { type: "threadReadState"; thread_id: string; channel_id: string; last_read_id: string | null; mention_count: number }
  | { type: "threadReadReceipt"; thread_id: string; channel_id: string; fid: string; last_read_id: string | null }
  | { type: "expressionsChanged"; community_id: string }
  | { type: "webhooksChanged"; community_id: string }
  | { type: "commandsUpdated"; community_id: string; bot: string; commands: BotCommands["commands"] }
  | { type: "ready"; host: string; home: boolean; resumed: boolean; presences: { fid: string; status: string; host: string }[] }
  | { type: "readStateUpdated"; state: ReadState }
  | { type: "verificationCode"; session_id: string; code: string }
  /** Another tab wrote the encryption state: this client stores and sends nothing more. Close it. */
  | { type: "storeTaken" }
  | { type: "other"; name: string };
"#;

pub(crate) fn json<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    serde_json::to_value(value)
        .map(|v| to_js(&v))
        .map_err(js_error)
}

/// The chat client of one device. It keeps its encryption state in the store it was started
/// with, encrypted with the device's local storage key.
#[wasm_bindgen]
pub struct ChatClient {
    pub(crate) client: Client<EngineStore>,
    pub(crate) flusher: Flusher,
    pub(crate) server_url: String,
    pub(crate) hsat: String,
    /// The session's key and ID-Cert: they sign persona certificates and the key trial of an
    /// account move.
    pub(crate) key: harmony_core::keys::SigningKey,
    /// Renews the session's certificate on schedule; [`Self::cert`] is its current one.
    pub(crate) tokens: Arc<RenewingTokenSource>,
}

impl ChatClient {
    /// The session's current ID-Cert (it changes when the session renews it).
    pub(crate) fn cert(&self) -> harmony_core::certs::IdCert {
        self.tokens.cert()
    }
}

/// What `on_event` hears of the session: `{ type: "certRenewed", cert_pem }` (save that
/// certificate in the session record, or the next page load starts with the old one), or
/// `{ type: "sessionEnded", reason }` when the user has to sign in again.
fn session_event_json(event: &SessionEvent) -> serde_json::Value {
    let ended = |reason: &str| serde_json::json!({ "type": "sessionEnded", "reason": reason });
    match event {
        SessionEvent::CertRenewed(cert) => {
            serde_json::json!({ "type": "certRenewed", "cert_pem": cert.to_pem() })
        }
        SessionEvent::Expired => {
            ended("Your certificate expired and could not be renewed. Sign in again to continue.")
        }
        SessionEvent::Refused => {
            ended("Your session is no longer valid on the server. Sign in again to continue.")
        }
    }
}

#[wasm_bindgen]
impl ChatClient {
    /// Starts the chat client of `session`: loads its encryption state from `store` (or creates
    /// it), connects the gateway and calls `onEvent` with every event. A device that is not
    /// approved yet asks for approval by itself. `status` is the presence status to start with,
    /// as for `setPresence` (`online` when left out).
    #[wasm_bindgen(unchecked_return_type = "Promise<ChatClient>")]
    pub fn start(
        store: &WebKeyStore,
        session: &Session,
        #[wasm_bindgen(js_name = onEvent, unchecked_param_type = "(event: ChatEvent) => void")]
        on_event: js_sys::Function,
        status: Option<String>,
    ) -> js_sys::Promise {
        let (store, stored) = (store.inner(), session.stored().clone());
        future_to_promise(async move {
            let key = stored.signing_key().map_err(js_error)?;
            let cert = stored.cert().map_err(js_error)?;
            let fid = cert
                .fid()
                .ok_or_else(|| js_error("the certificate names no FID"))?;
            let records = Rc::clone(&store);
            let (engine, writer) =
                EngineStore::open(store, engine_record(&stored.fid, &stored.session_id))
                    .await
                    .map_err(js_error)?;
            wasm_bindgen_futures::spawn_local(writer);
            let flusher = engine.flusher();
            let (taken, report) = (engine.flusher(), on_event.clone());
            wasm_bindgen_futures::spawn_local(async move {
                if taken.refused().await {
                    let event = serde_json::json!({ "type": "storeTaken" });
                    let _ = report.call1(&JsValue::NULL, &to_js(&event));
                }
            });
            let resolver = HttpCertResolver::new(reqwest::Client::new())
                .with_server(&fid.host(), &stored.server_url);
            let tokens = Arc::new(RenewingTokenSource::new(
                reqwest::Client::new(),
                &stored.server_url,
                Hsat::new(stored.hsat.clone()),
                key.clone(),
                cert.clone(),
            ));
            let mut config = ChatClientConfig::new(&stored.server_url).map_err(js_error)?;
            if let Some(status) = status {
                config.status = status;
            }
            let updated = resolver.updated();
            // Before the start, which may renew the certificate by itself.
            let renewals = tokens.subscribe();
            let (client, mut events) =
                Client::start(config, tokens.clone(), engine, Arc::new(resolver))
                    .await
                    .map_err(start_error)?;
            // The server accepts the session.
            if let Err(err) = crate::ended::goes_on(&records, &stored.session_id).await {
                tracing::warn!(%err, "an earlier refusal of the session is still noted");
            }
            let report = on_event.clone();
            client.keep_session(tokens.clone(), renewals, move |event| {
                let _ = report.call1(&JsValue::NULL, &to_js(&session_event_json(&event)));
            });
            // A certificate that arrived may make readable the messages that waited for it.
            client.retry_pending_when(updated);
            wasm_bindgen_futures::spawn_local(async move {
                while let Some(event) = events.next_from_host().await {
                    // An exception in the callback is the application's; the next event still
                    // comes.
                    let _ = on_event.call1(&JsValue::NULL, &to_js(&host_event_json(&event)));
                }
            });
            Ok(Self {
                client,
                flusher,
                server_url: stored.server_url,
                hsat: stored.hsat,
                key,
                tokens,
            }
            .into())
        })
    }

    /// The account's FID.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn fid(&self) -> String {
        self.client.device().fid
    }

    /// This device's session ID.
    #[wasm_bindgen(getter, js_name = sessionId)]
    #[must_use]
    pub fn session_id(&self) -> String {
        self.client.device().session_id
    }

    /// Waits until the encryption state is written to the store.
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn flush(&self) -> js_sys::Promise {
        let flusher = self.flusher.clone();
        future_to_promise(async move {
            flusher.flush().await.map_err(js_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Disconnects. The client cannot be used afterwards; a last `closed` event follows.
    /// Nothing more is stored from here on; resolves once what was to be stored is, and rejects
    /// if that failed.
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn close(&self) -> js_sys::Promise {
        self.client.close();
        let flusher = self.flusher.clone();
        future_to_promise(async move {
            flusher.close().await.map_err(js_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// On an approved device: the secret of a new-device link, for the link's fragment
    /// (`#harmony-pair=…`). The device given the link proves it with `requestApproval` and is
    /// approved without a prompt, within 20 minutes, once.
    #[wasm_bindgen(js_name = newDeviceLinkSecret)]
    #[must_use]
    pub fn new_device_link_secret(&self) -> String {
        self.client.new_device_link_secret()
    }

    /// Ends this session on the server and leaves the device's key approved: `signOut` is what
    /// the user's sign-out calls. Call `close` and forget the saved session afterwards.
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn logout(&self) -> js_sys::Promise {
        let (server_url, hsat) = (self.server_url.clone(), self.hsat.clone());
        future_to_promise(async move {
            SessionsClient::new(reqwest::Client::new(), &server_url, Hsat::new(hsat))
                .map_err(js_error)?
                .logout()
                .await
                .map_err(js_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Refuses the waiting device `sessionId`: signs that session out.
    #[wasm_bindgen(js_name = refuseDevice, unchecked_return_type = "Promise<void>")]
    pub fn refuse_device(
        &self,
        #[wasm_bindgen(js_name = sessionId)] session_id: String,
    ) -> js_sys::Promise {
        let (server_url, hsat) = (self.server_url.clone(), self.hsat.clone());
        future_to_promise(async move {
            let sessions =
                SessionsClient::new(reqwest::Client::new(), &server_url, Hsat::new(hsat))
                    .map_err(js_error)?;
            let record = sessions
                .list()
                .await
                .map_err(js_error)?
                .into_iter()
                .find(|s| s.session_id.as_deref() == Some(session_id.as_str()) && !s.current)
                .ok_or_else(|| js_error("there is no such session"))?;
            sessions.revoke(&record.id).await.map_err(js_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }
}

/// The JavaScript method `$js` of [`ChatClient`] for the chat client's method of the same
/// meaning: its arguments are strings or JSON objects ([`arg`]), and `$body` turns the
/// client's answer into a value with [`json`] (anything `Serialize`) or the converters of
/// [`crate::chat_json`]. Every method returns a promise. One line per method keeps the whole
/// chat client (the desktop `Backend`) in reach without a hand-written wrapper each.
macro_rules! chat_methods {
    ($(
        $(#[$doc:meta])*
        $js:literal fn $name:ident($($(#[$am:meta])* $arg:ident: $ty:ty),*) -> $ts:literal = |$c:ident| $body:expr;
    )*) => {
        #[wasm_bindgen]
        impl ChatClient {
            $(
                $(#[$doc])*
                #[wasm_bindgen(js_name = $js, unchecked_return_type = $ts)]
                pub fn $name(&self, $($(#[$am])* $arg: $ty),*) -> js_sys::Promise {
                    let $c = self.client.clone();
                    future_to_promise(async move { $body })
                }
            )*
        }
    };
}

#[wasm_bindgen]
impl ChatClient {
    /// The largest file a message of `channel` can carry, by the server that hosts it: `bytes`
    /// before encryption, `megabytes` to name the limit. Ask again for every file, as a changed
    /// setting arrives with the next `ready`.
    ///
    /// # Errors
    ///
    /// If the answer cannot be made into a JavaScript object (not expected).
    #[wasm_bindgen(js_name = fileLimit, unchecked_return_type = "{ bytes: number; megabytes: number }")]
    pub fn file_limit(&self, channel: &str) -> Result<JsValue, JsValue> {
        let limits = self.client.limits(channel);
        json(&serde_json::json!({
            "bytes": limits.max_file_bytes(), "megabytes": limits.megabytes(),
        }))
    }
}

/// Why the client did not start. `SessionRefused`: with a 401, which is not certain to come from
/// the server itself; like `SessionExpired` a reason for `WebKeyStore.checkEnded`.
fn start_error(err: ChatError) -> JsValue {
    match &err {
        ChatError::Api { status: 401, .. } => named_error("SessionRefused", &err.to_string()),
        _ => chat_error(err),
    }
}

/// A chat error as a JavaScript `Error`. A sensitive action the user must confirm is named
/// `StepUpRequired` and has the challenge's `nonce`, for `StepUp.start`; the key backup's
/// errors and `ChannelOpened` are named too (`ChatErrorName`).
#[allow(clippy::needless_pass_by_value)] // for `map_err`
pub(crate) fn chat_error(err: ChatError) -> JsValue {
    match &err {
        ChatError::StepUpRequired { nonce } => {
            let js = named_error("StepUpRequired", &err.to_string());
            let _ = js_sys::Reflect::set(&js, &"nonce".into(), &nonce.into());
            js
        }
        ChatError::SessionExpired => named_error("SessionExpired", &err.to_string()),
        ChatError::PeerUnavailable {
            fid, unreachable, ..
        } => {
            let js = named_error("PeerUnavailable", &err.to_string());
            let _ = js_sys::Reflect::set(&js, &"fid".into(), &fid.into());
            let _ = js_sys::Reflect::set(&js, &"unreachable".into(), &(*unreachable).into());
            js
        }
        ChatError::WrongPicture => named_error("WrongPicture", &err.to_string()),
        ChatError::NoVault => named_error("NoVault", &err.to_string()),
        ChatError::ChannelOpened => named_error("ChannelOpened", &err.to_string()),
        ChatError::VaultKeyWrong => named_error("VaultKeyWrong", &err.to_string()),
        ChatError::RootAlready => named_error("RootAlready", &err.to_string()),
        ChatError::BackupReplaced => named_error("BackupReplaced", &err.to_string()),
        ChatError::BackupKeyMissing => named_error("BackupKeyMissing", &err.to_string()),
        ChatError::BackupForeign => named_error("BackupForeign", &err.to_string()),
        ChatError::Api {
            status,
            code,
            message,
            retry_after,
            ..
        } => {
            let js: JsValue =
                js_sys::Error::new(&api_error_text(code, message, *retry_after)).into();
            // For the app to tell what asking again does not change.
            let _ = js_sys::Reflect::set(&js, &"status".into(), &(*status).into());
            js
        }
        _ => js_error(&err),
    }
}

/// A JSON object argument (`MessageQuery`, `NewInvite`, ...) as its Rust type; `undefined` and
/// `null` are the type's default.
pub(crate) fn arg<T: serde::de::DeserializeOwned + Default>(value: &JsValue) -> Result<T, JsValue> {
    if value.is_undefined() || value.is_null() {
        return Ok(T::default());
    }
    let text = js_sys::JSON::stringify(value).map_err(|_| js_error("an argument is not JSON"))?;
    serde_json::from_str(&String::from(text)).map_err(js_error)
}

/// What `editProfile` changes: a field that is `null` is there, one left out is not.
#[derive(Default, serde::Deserialize)]
#[serde(default)]
#[allow(clippy::option_option)]
struct EditArg {
    #[serde(deserialize_with = "given")]
    display_name: Option<Option<String>>,
    #[serde(deserialize_with = "given")]
    bio: Option<Option<String>>,
    #[serde(deserialize_with = "given")]
    avatar: Option<Option<String>>,
    #[serde(deserialize_with = "given")]
    banner: Option<Option<String>>,
}

#[allow(clippy::option_option)]
fn given<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    serde::Deserialize::deserialize(d).map(Some)
}

/// The message `sendMessage` sends: its text, the message it replies to and the attachments
/// (`uploadAttachment`'s results) it carries.
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct DraftArg {
    text: String,
    reply_to: Option<String>,
    attachments: Vec<AttachmentRef>,
    mentions: harmony_client::chat::Mentions,
    sticker: Option<String>,
    client_ref: Option<String>,
}

/// The `ThreadPatch` of JavaScript.
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct PatchArg {
    name: Option<String>,
    archived: Option<bool>,
    locked: Option<bool>,
    auto_archive_minutes: Option<u32>,
}

/// A `MessageDraft` from the JSON of `sendMessage`'s `draft` argument.
fn draft_of(draft: &JsValue) -> Result<MessageDraft, JsValue> {
    let draft: DraftArg = arg(draft)?;
    Ok(MessageDraft {
        text: draft.text,
        reply_to: draft.reply_to,
        attachments: draft.attachments,
        mentions: draft.mentions,
        sticker: draft.sticker,
        client_ref: draft.client_ref,
        ..MessageDraft::default()
    })
}

/// The bytes as a JavaScript `Uint8Array`.
pub(crate) fn bytes_js(bytes: &[u8]) -> JsValue {
    js_sys::Uint8Array::from(bytes).into()
}

/// The pins of a channel as `Pin[]`.
fn pins_json(pins: &[harmony_client::chat::Pin]) -> JsValue {
    let items: Vec<_> = pins
        .iter()
        .map(|p| {
            serde_json::json!({
                "pinned_by": p.pinned_by,
                "pinned_at": p.pinned_at,
                "message": message_json(&p.message),
            })
        })
        .collect();
    to_js(&serde_json::Value::Array(items))
}

/// A page of messages as `MessagePage`.
fn page_json(page: &harmony_client::chat::MessagePage) -> JsValue {
    let items: Vec<_> = page.items.iter().map(message_json).collect();
    to_js(&serde_json::json!({
        "items": items,
        "has_more_before": page.has_more_before,
        "has_more_after": page.has_more_after,
    }))
}

/// A vault wrapper as `VaultWrapper`: without its nonce and wrapped key.
fn wrapper_json(wrapper: &Wrapper) -> Result<JsValue, JsValue> {
    let mut value = serde_json::to_value(wrapper).map_err(js_error)?;
    if let Some(object) = value.as_object_mut() {
        object.remove("nonce");
        object.remove("wrapped_key");
    }
    Ok(to_js(&value))
}

/// Vault wrappers as `VaultWrapper[]`.
fn wrappers_json(wrappers: &[Wrapper]) -> Result<JsValue, JsValue> {
    let items = js_sys::Array::new();
    for w in wrappers {
        items.push(&wrapper_json(w)?);
    }
    Ok(items.into())
}

/// Asks `provider` for the PRF output of a passkey that has a wrapper in the vault, or in one
/// whose key was replaced: the newest first, the next if the provider cannot evaluate it (it is not on this device).
async fn passkey_output(
    c: &Client<EngineStore>,
    provider: &JsValue,
) -> Result<(Vec<u8>, [u8; 32]), JsValue> {
    let rp = prf::rp_id(provider);
    let of = |wrappers: Vec<Wrapper>| {
        let mut found: Vec<(u64, Vec<u8>)> = (wrappers.into_iter())
            .filter(|w| w.kind == WrapperKind::Prf && (rp.is_none() || w.rp_id == rp))
            .filter_map(|w| Some((w.created_at, w.credential_id?.as_slice().to_vec())))
            .collect();
        found.sort_by_key(|c| std::cmp::Reverse(c.0));
        found
    };
    let mut candidates = of(c.vault_wrappers().await.map_err(chat_error)?);
    // Those of a backup whose key was replaced open the old history.
    for old in of(c.old_vault_wrappers().await.map_err(chat_error)?) {
        if !candidates.iter().any(|(_, id)| *id == old.1) {
            candidates.push(old);
        }
    }
    if candidates.is_empty() {
        let status = c.vault_status().await.map_err(chat_error)?;
        if !status.exists && status.old.is_empty() {
            return Err(chat_error(ChatError::NoVault));
        }
        return Err(named_error(
            "NoPasskey",
            "the key backup has no passkey for this site",
        ));
    }
    let mut last = JsValue::UNDEFINED;
    for (_, id) in candidates {
        match prf::evaluate(provider, &id).await {
            Ok(output) => return Ok((id, output)),
            Err(err) => last = err,
        }
    }
    Err(last)
}

chat_methods! {
    /// The communities the account is a member of.
    "listCommunities" fn list_communities() -> "Promise<Community[]>" =
        |c| json(&c.list_communities().await.map_err(chat_error)?);

    /// A community with its channels.
    "getCommunity" fn get_community(id: String) -> "Promise<CommunityView>" =
        |c| json(&c.get_community(&id).await.map_err(chat_error)?);

    /// Creates a community on the home server, with its default channels.
    "createCommunity" fn create_community(name: String) -> "Promise<CommunityView>" =
        |c| json(&c.create_community(&name).await.map_err(chat_error)?);

    /// Creates an invite to the community `community` (`NewInvite` fields, all optional).
    "createInvite" fn create_invite(community: String, invite: JsValue) -> "Promise<Invite>" =
        |c| json(&c.create_invite(&community, &arg::<NewInvite>(&invite)?).await.map_err(chat_error)?);

    /// Joins a community of the home server with an invite code.
    "acceptInvite" fn accept_invite(code: String) -> "Promise<Record<string, unknown>>" =
        |c| json(&c.accept_invite(&code).await.map_err(chat_error)?);

    /// What an invite of another server `domain` shows before joining.
    "previewInviteOn" fn preview_invite_on(domain: String, code: String) -> "Promise<Record<string, unknown>>" =
        |c| json(&c.preview_invite_on(&domain, &code).await.map_err(chat_error)?);

    /// Joins a community of another server `domain` with an invite code.
    "acceptInviteOn" fn accept_invite_on(domain: String, code: String) -> "Promise<Record<string, unknown>>" =
        |c| json(&c.accept_invite_on(&domain, &code).await.map_err(chat_error)?);

    /// A page of the members of `community`, sorted by FID; `after` is the previous page's
    /// `next`.
    "listMembers" fn list_members(community: String, after: Option<String>) -> "Promise<Paged<Member>>" =
        |c| json(&c.list_members(&community, after.as_deref(), None).await.map_err(chat_error)?);

    /// The members of `community` to show: the server's list, and everybody else who can read its
    /// encrypted chats, whether the server names them or not. A member event comes when that
    /// changes.
    "allMembers" fn all_members(community: String) -> "Promise<Member[]>" =
        |c| json(&c.all_members(&community).await.map_err(chat_error)?);

    /// Who can read the channel: the people with a device in its encryption group now, this
    /// account included, sorted. `undefined` if that is not known. It may have changed after a
    /// keysUpdated, groupLeft or channelUpdated event.
    "channelReaders" fn channel_readers(channel: String) -> "Promise<string[] | undefined>" =
        |c| match c.channel_readers(&channel).await {
            Some(readers) => json(&readers),
            None => Ok(JsValue::UNDEFINED),
        };

    /// The account's DMs: those on the home server and those hosted on other servers (like the
    /// desktop, via `all_dms`), one per pair of actors, without requests.
    "listDms" fn list_dms() -> "Promise<Channel[]>" =
        |c| json(&c.all_dms().await.map_err(chat_error)?);

    /// The message requests in the inbox (DMs from someone new).
    "listDmRequests" fn list_dm_requests() -> "Promise<DmRequest[]>" =
        |c| json(&c.list_dm_requests().await.map_err(chat_error)?);

    /// The texts of accepted requests of the DM `channel` whose messages are not readable yet.
    "requestTexts" fn request_texts(channel: String) -> "Promise<RequestText[]>" =
        |c| json(&c.request_texts(&channel).await.map_err(chat_error)?);

    /// Accepts the message request `request`: this account's devices join the DM.
    "acceptDmRequest" fn accept_dm_request(request: String) -> "Promise<Channel>" =
        |c| json(&c.accept_dm_request(&request).await.map_err(chat_error)?);

    /// Sends a text message (Markdown), encrypted, to the channel or DM `channel`.
    "sendText" fn send_text(channel: String, text: String) -> "Promise<ChatMessage>" =
        |c| Ok(to_js(&message_json(&c.send_text(&channel, &text).await.map_err(chat_error)?)));

    /// Sends a message (`draft`: `text`, `reply_to`, `attachments` as `uploadAttachment`
    /// returned them), encrypted, to the channel or DM `channel`.
    "sendMessage" fn send_message(channel: String, draft: JsValue) -> "Promise<ChatMessage>" = |c| {
        let draft = draft_of(&draft)?;
        Ok(to_js(&message_json(&c.send_message(&channel, &draft).await.map_err(chat_error)?)))
    };

    /// Sends a bot command as a command invocation (harmony-chat §2.20.4), not as plain text:
    /// `command` is `{bot, name, options}`, `options` mapping an option's name to a string or a
    /// number. The message carries the `/name key:value` text as its fallback.
    "sendCommand" fn send_command(channel: String, command: JsValue) -> "Promise<ChatMessage>" = |c| {
        let command: harmony_client::chat::CommandUse = arg(&command)?;
        Ok(to_js(&message_json(&c.send_command(&channel, command).await.map_err(chat_error)?)))
    };

    /// The threads (or forum posts) of a channel, newest activity first; `before` is the
    /// `last_activity_at` of the oldest one known (50 per page). Archived ones are included.
    "listThreads" fn list_threads(channel: String, before: Option<f64>) -> "Promise<ChatThread[]>" =
        |c| json(&c.list_threads_before(&channel, None, before.map(|b| b as i64))
            .await.map_err(chat_error)?);

    /// Starts a thread named `name` from a message of the channel.
    "startThread" fn start_thread(channel: String, message: String, name: String)
        -> "Promise<ChatThread>" =
        |c| json(&c.start_thread(&channel, &message, &name, None).await.map_err(chat_error)?);

    /// Posts to a forum channel: the title and the first message (`draft` as `sendMessage`).
    /// Answers the new post.
    "createForumPost" fn create_forum_post(channel: String, title: String, draft: JsValue)
        -> "Promise<ChatThread>" = |c| {
        let draft = draft_of(&draft)?;
        let (thread, _) = c.create_forum_post(&channel, &title, &draft, None)
            .await.map_err(chat_error)?;
        json(&thread)
    };

    /// Sends a message to a thread (`draft` as `sendMessage`).
    "sendThreadMessage" fn send_thread_message(channel: String, thread: String, draft: JsValue)
        -> "Promise<ChatMessage>" = |c| {
        let draft = draft_of(&draft)?;
        Ok(to_js(&message_json(
            &c.send_thread_message(&channel, &thread, &draft).await.map_err(chat_error)?,
        )))
    };

    /// Renames, archives or locks a thread (`patch`: a `ThreadPatch`).
    "updateThread" fn update_thread(channel: String, thread: String, patch: JsValue)
        -> "Promise<ChatThread>" = |c| {
        let patch: PatchArg = arg(&patch)?;
        let patch = harmony_client::chat::ThreadPatch {
            name: patch.name,
            archived: patch.archived,
            locked: patch.locked,
            auto_archive_minutes: patch.auto_archive_minutes,
        };
        json(&c.update_thread(&channel, &thread, &patch).await.map_err(chat_error)?)
    };

    /// Deletes a thread with its messages.
    "deleteThread" fn delete_thread(channel: String, thread: String) -> "Promise<void>" = |c| {
        c.delete_thread(&channel, &thread).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Marks a thread read up to `message`.
    "markThreadRead" fn mark_thread_read(channel: String, thread: String, message: String)
        -> "Promise<void>" = |c| {
        c.mark_thread_read(&channel, &thread, &message).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Where the others stopped reading a thread.
    "threadReadPositions" fn thread_read_positions(channel: String, thread: String)
        -> "Promise<ThreadReadPosition[]>" =
        |c| json(&c.thread_read_positions(&channel, &thread).await.map_err(chat_error)?);

    /// Edits one of this account's messages. Returns the ids of the emoji sent without their
    /// picture (`[]` if all is well).
    "editMessage" fn edit_message(channel: String, message: String, text: String) -> "Promise<string[]>" =
        |c| json(&c.edit_message(&channel, &message, &text).await.map_err(chat_error)?);

    /// Deletes a message (an own one, or any with the permission).
    "deleteMessage" fn delete_message(channel: String, message: String) -> "Promise<void>" = |c| {
        c.delete_message(&channel, &message).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Reacts to a message with `emoji`: Unicode, or `<:name:id>` of any emoji of `usableEmoji`.
    /// Returns the ids of those sent without their picture (`[]` if all is well). For a
    /// reaction that is there already, use `joinReaction`.
    "addReaction" fn add_reaction(channel: String, message: String, emoji: String) -> "Promise<string[]>" =
        |c| json(&c.add_reaction(&channel, &message, &emoji).await.map_err(chat_error)?);

    /// Reacts as others did, with the reaction `tag`; this account need not have the emoji.
    "joinReaction" fn join_reaction(channel: String, message: String, tag: String) -> "Promise<void>" = |c| {
        c.join_reaction(&channel, &message, &tag).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Takes this account's reaction `tag` back.
    "leaveReaction" fn leave_reaction(channel: String, message: String, tag: String) -> "Promise<void>" = |c| {
        c.leave_reaction(&channel, &message, &tag).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Takes this account's reaction `emoji` back.
    "removeReaction" fn remove_reaction(channel: String, message: String, emoji: String) -> "Promise<void>" = |c| {
        c.remove_reaction(&channel, &message, &emoji).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Who reacted to a message with the reaction `tag` (a `ChatMessage.reactions` entry's).
    "listReactors" fn list_reactors(channel: String, message: String, tag: String) -> "Promise<string[]>" =
        |c| json(&c.list_reactors(&channel, &message, &tag).await.map_err(chat_error)?);

    /// Encrypts and uploads `data` for a message of `channel`; send the result as an entry of
    /// `sendMessage`'s `attachments`.
    "uploadAttachment" fn upload_attachment(
        channel: String, name: String, mime: String, data: Vec<u8>
    ) -> "Promise<AttachmentRef>" =
        |c| json(&c.upload_attachment(&channel, &name, &mime, &data).await.map_err(chat_error)?);

    /// Downloads and decrypts an attachment of a message body, from the server that hosts
    /// `channel`.
    "downloadAttachment" fn download_attachment(
        channel: String,
        #[wasm_bindgen(unchecked_param_type = "AttachmentRef")] attachment: JsValue
    ) -> "Promise<Uint8Array>" = |c| {
        let attachment: AttachmentRef = serde_json::from_str(&String::from(
            js_sys::JSON::stringify(&attachment).map_err(|_| js_error("not JSON"))?,
        ))
        .map_err(js_error)?;
        Ok(bytes_js(&c.download_attachment(&channel, &attachment).await.map_err(chat_error)?))
    };

    /// How the people of a group DM changed, as this device saw it, the oldest first.
    "participantChanges" fn participant_changes(channel: String) -> "Promise<ParticipantChange[]>" =
        |c| json(&c.participant_changes(&channel).await.map_err(chat_error)?);

    /// The device that keeps this one from sending in the channel or DM, and why; else null.
    /// Ask while the chat is open and after `deviceRefused`.
    "held" fn held(channel: String) -> "Promise<Held | null>" =
        |c| json(&c.held(&channel).await.map_err(chat_error)?.map(|h| serde_json::json!({
            "fid": h.device.fid, "session_id": h.device.session_id, "reason": h.reason,
        })));

    /// The pinned messages of a channel or DM, newest pin first.
    "listPins" fn list_pins(channel: String) -> "Promise<Pin[]>" =
        |c| Ok(pins_json(&c.list_pins(&channel).await.map_err(chat_error)?));

    /// Pins a message.
    "pinMessage" fn pin_message(channel: String, message: String) -> "Promise<void>" = |c| {
        c.pin_message(&channel, &message).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Unpins a message.
    "unpinMessage" fn unpin_message(channel: String, message: String) -> "Promise<void>" = |c| {
        c.unpin_message(&channel, &message).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Resolves once the keys are free to use. If it does not, the client is stuck.
    "keysFree" fn keys_free() -> "Promise<void>" = |c| {
        c.keys_free().await;
        Ok(JsValue::UNDEFINED)
    };

    /// What the client is waiting for, for a report of a hang: neither content nor ids.
    "waiting" fn waiting() -> "Promise<{ keysInUse: boolean; sends: { ms: number; at: string; here: number }[] }>" = |c| {
        let ms = |d: std::time::Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let sends: Vec<_> = c
            .waiting_sends()
            .iter()
            .map(|s| serde_json::json!({"ms": ms(s.since), "at": s.at, "here": ms(s.here)}))
            .collect();
        json(&serde_json::json!({"keysInUse": c.keys_in_use(), "sends": sends}))
    };

    /// Tells the channel's members this account is typing (they see it for a few seconds).
    "sendTyping" fn send_typing(channel: String) -> "Promise<void>" = |c| {
        c.typing(&channel).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Looks at a community (or at none): the server then sends who of its members is online,
    /// and their typing. Each connection starts with no focus.
    "focus" fn focus(community: Option<String>) -> "Promise<void>" = |c| {
        c.focus(community.as_deref());
        Ok(JsValue::UNDEFINED)
    };

    /// The slash commands of the bots in a community.
    "listCommands" fn list_commands(community: String) -> "Promise<BotCommands[]>" =
        |c| json(&c.list_commands(&community).await.map_err(chat_error)?);

    /// Sets the presence on every host: `online`, `idle`, `dnd` or `invisible`. The client
    /// sends it again after every `ready` and resume.
    "setPresence" fn set_presence(status: String) -> "Promise<void>" = |c| {
        c.set_presence(&status);
        Ok(JsValue::UNDEFINED)
    };

    /// The read state of every channel and DM: the last read message and the unread mentions.
    "listReadStates" fn list_read_states() -> "Promise<ReadState[]>" =
        |c| json(&c.list_read_states().await.map_err(chat_error)?);

    /// Marks the channel or DM read up to `message`.
    "markRead" fn mark_read(channel: String, message: String) -> "Promise<ReadState>" =
        |c| json(&c.mark_read(&channel, &message).await.map_err(chat_error)?);

    /// This account's custom status and activity.
    "status" fn status() -> "Promise<UserStatusValue>" =
        |c| json(&c.status().await.map_err(chat_error)?);

    /// Uploads an image (avatar, banner) to the account's provider; returns its image ID.
    "uploadImage" fn upload_image(data: Vec<u8>, mime: String) -> "Promise<string>" =
        |c| Ok(JsValue::from_str(&c.upload_image(&data, &mime).await.map_err(chat_error)?));

    /// Uploads a picture (PNG, JPEG or WebP, at most 2 MiB) and returns it as the server serves
    /// it. Show the user `data` before it is used: that is what gets signed.
    "uploadPicture" fn upload_picture(data: Vec<u8>, mime: String) -> "Promise<UploadedPicture>" =
        |c| {
            let picture = c.upload_picture(&data, &mime).await.map_err(chat_error)?;
            let out = js_sys::Object::new();
            let _ = js_sys::Reflect::set(&out, &"id".into(), &picture.id.into());
            let _ = js_sys::Reflect::set(&out, &"data".into(), &bytes_js(&picture.data));
            Ok(out.into())
        };

    /// Changes the account's own profile and signs it, if the user has seen all of it
    /// (`ownProfileShown`); else it is `unsigned` until they have. `edit` is a `ProfileEdit`. Of
    /// the values in `to_confirm` it confirms those of the fields it names, also unchanged ones.
    "editProfile" fn edit_profile(edit: JsValue) -> "Promise<Profile>" = |c| {
        let edit: EditArg = arg(&edit)?;
        let edit = ProfileEdit {
            display_name: edit.display_name,
            bio: edit.bio,
            avatar: edit.avatar,
            banner: edit.banner,
        };
        json(&c.edit_profile(edit).await.map_err(chat_error)?)
    };

    /// The user says that the values of `Profile.to_confirm` are right: pass them as they were
    /// shown. Signs the profile. If the answer still has `to_confirm`, the profile changed
    /// meanwhile: ask again.
    "confirmProfile" fn confirm_profile(values: JsValue) -> "Promise<Profile>" = |c| {
        let values: ShownProfile = arg(&values)?;
        json(&c.confirm_profile(&values).await.map_err(chat_error)?)
    };

    /// Tells which values of the own profile the user has on the screen as their own (a
    /// `ShownProfile`): a profile from before signed profiles is signed once all were. Call it
    /// when the values on the screen change, not for each frame: while the profile cannot be checked
    /// each call asks the server. A picture counts once its
    /// bytes came from `downloadActorImage` or `uploadPicture`.
    "ownProfileShown" fn own_profile_shown(shown: JsValue) -> "Promise<OwnProfile>" = |c| {
        let shown: ShownProfile = arg(&shown)?;
        json(&c.own_profile_shown(&shown).await.map_err(chat_error)?)
    };

    /// Uses the uploaded image as the account's avatar (`null`: removes it).
    "setAvatar" fn set_avatar(image: Option<String>) -> "Promise<void>" = |c| {
        c.set_avatar(image.as_deref()).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Uses the uploaded image as the account's banner (`null`: removes it).
    "setBanner" fn set_banner(image: Option<String>) -> "Promise<void>" = |c| {
        c.set_banner(image.as_deref()).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Sets the account's bio (`null`: clears it).
    "setBio" fn set_bio(bio: Option<String>) -> "Promise<void>" = |c| {
        c.set_bio(bio.as_deref()).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// One member of a community, with their roles and when they joined.
    "getMember" fn get_member(community: String, fid: String) -> "Promise<Member>" =
        |c| json(&c.get_member(&community, &fid).await.map_err(chat_error)?);

    /// The profile of an account (display name, avatar and banner image IDs), checked. That may
    /// take several seconds if the account's server is slow.
    "getProfile" fn get_profile(fid: String) -> "Promise<Profile>" =
        |c| json(&c.get_profile(&fid).await.map_err(chat_error)?);

    /// The bytes of an image of an account (avatar, banner), from its provider's server. Fails
    /// with `WrongPicture` if they are not what the account signed.
    "downloadActorImage" fn download_actor_image(fid: String, id: String) -> "Promise<Uint8Array>" =
        |c| Ok(bytes_js(&c.download_actor_image(&fid, &id).await.map_err(chat_error)?));

    /// The bytes of a community's image (icon, banner) kept by the server of `scope` (the
    /// community's ID).
    "downloadImage" fn download_image(scope: String, id: String) -> "Promise<Uint8Array>" =
        |c| Ok(bytes_js(&c.download_image_for(&scope, &id).await.map_err(chat_error)?));

    /// The custom emoji of a community, by name.
    "listEmoji" fn list_emoji(community: String) -> "Promise<CustomEmoji[]>" =
        |c| json(&c.list_emoji(&community).await.map_err(chat_error)?);

    /// All custom emoji this account can use in a channel or DM, by community, the channel's own
    /// first. Ask again after `expressionsChanged` and when the list of communities changes.
    "usableEmoji" fn usable_emoji(channel: String) -> "Promise<EmojiGroup[]>" =
        |c| json(&c.usable_emoji(&channel).await.map_err(chat_error)?);

    /// The image of the custom emoji `id` in a message or reaction of `channel`; `pictures` are
    /// what came with it, if anything: a reaction's `pictures`, or the one of the message's
    /// entry in `expressions`. `null`, or an error: show `:name:`. May be kept by a picture's
    /// `digest`, or by `id` if there was none.
    "emojiImage" fn emoji_image(
        channel: String, id: String,
        #[wasm_bindgen(unchecked_param_type = "EmojiPicture[] | null | undefined")] pictures: JsValue
    ) -> "Promise<{ bytes: Uint8Array; mime: string } | null>" = |c| {
        let pictures: Vec<Picture> = if pictures.is_null() || pictures.is_undefined() {
            Vec::new()
        } else {
            let text = js_sys::JSON::stringify(&pictures).map_err(|_| js_error("not JSON"))?;
            serde_json::from_str(&String::from(text)).map_err(js_error)?
        };
        let image = c.emoji_image(&channel, &id, &pictures).await.map_err(chat_error)?;
        Ok(image.map_or(JsValue::NULL, |image| {
            let out = js_sys::Object::new();
            let _ = js_sys::Reflect::set(&out, &"bytes".into(), &bytes_js(&image.bytes));
            let _ = js_sys::Reflect::set(&out, &"mime".into(), &image.mime.into());
            out.into()
        }))
    };

    /// Adds an emoji from a PNG, GIF or WebP of at most 512 KiB (needs `MANAGE_EXPRESSIONS`).
    "createEmoji" fn create_emoji(
        community: String, name: String, mime: String, data: Vec<u8>
    ) -> "Promise<CustomEmoji>" =
        |c| json(&c.create_emoji(&community, &name, &data, &mime).await.map_err(chat_error)?);

    /// Renames an emoji.
    "renameEmoji" fn rename_emoji(community: String, id: String, name: String) -> "Promise<CustomEmoji>" =
        |c| json(&c.rename_emoji(&community, &id, &name).await.map_err(chat_error)?);

    /// Deletes an emoji.
    "deleteEmoji" fn delete_emoji(community: String, id: String) -> "Promise<void>" = |c| {
        c.delete_emoji(&community, &id).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// The stickers of a community, by name.
    "listStickers" fn list_stickers(community: String) -> "Promise<Sticker[]>" =
        |c| json(&c.list_stickers(&community).await.map_err(chat_error)?);

    /// Adds a sticker from a PNG, GIF or WebP (needs `MANAGE_EXPRESSIONS`).
    "createSticker" fn create_sticker(
        community: String, name: String, description: Option<String>, mime: String, data: Vec<u8>
    ) -> "Promise<Sticker>" = |c| {
        let description = description.filter(|d| !d.is_empty());
        json(&c.create_sticker(&community, &name, description.as_deref(), &data, &mime)
            .await.map_err(chat_error)?)
    };

    /// Renames a sticker and sets its description (empty removes it).
    "updateSticker" fn update_sticker(
        community: String, id: String, name: String, description: String
    ) -> "Promise<Sticker>" = |c| {
        let description = Some(Some(description.as_str()).filter(|d| !d.is_empty()));
        json(&c.update_sticker(&community, &id, Some(&name), description).await.map_err(chat_error)?)
    };

    /// Deletes a sticker.
    "deleteSticker" fn delete_sticker(community: String, id: String) -> "Promise<void>" = |c| {
        c.delete_sticker(&community, &id).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Lists messages of the channel or DM `channel` (`query`: a `MessageQuery`), decrypted
    /// where possible.
    "listMessages" fn list_messages(channel: String, query: JsValue) -> "Promise<MessagePage>" = |c| {
        let query: MessageQuery = arg(&query)?;
        Ok(page_json(&c.list_messages(&channel, &query).await.map_err(chat_error)?))
    };

    /// Where this device stands with device approval: `approved`, `waiting` (for another
    /// device) or `noRoot` (no approved device is left).
    "approvalStatus" fn approval_status() -> "Promise<\"approved\" | \"waiting\" | \"noRoot\">" =
        |c| Ok(approval_name(c.approval_status().await.map_err(chat_error)?).into());

    /// How many other devices are signed in and approved.
    "approvedElsewhere" fn approved_elsewhere() -> "Promise<number>" =
        |c| json(&c.approved_elsewhere().await.map_err(chat_error)?);

    /// The other devices of the account that wait for approval, newest first.
    "devicesWaiting" fn devices_waiting() -> "Promise<SignIn[]>" =
        |c| json(&c.devices_waiting().await.map_err(chat_error)?);

    /// On an approved device: starts comparing codes with the waiting device `session` and
    /// returns the six digits once it answered. The waiting device shows the same code (a
    /// `verificationCode` event); the user approves only if they match.
    "startVerification" fn start_verification(session: String) -> "Promise<string>" =
        |c| Ok(c.start_verification(&session).await.map_err(chat_error)?.into());

    /// On a waiting device: offers itself for approval again, with the secret of the
    /// new-device link it was given, if any.
    "requestApproval" fn request_approval(secret: Option<String>) -> "Promise<void>" = |c| {
        c.request_approval(secret.as_deref()).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// On an approved device: approves the waiting device `session` after the user saw the
    /// codes of `startVerification` match. A sensitive action: without `proof` (from
    /// `StepUp.finish`) it may reject with `StepUpRequired`.
    "approveDevice" fn approve_device(session: String, proof: Option<String>) -> "Promise<void>" = |c| {
        c.approve_device(&session, &StepUpPrompt::with_proof(proof)).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// With no approved device and no recovery code left: makes this device the account's new
    /// root; other devices are no longer approved. A sensitive action, as `approveDevice`. Rejects
    /// with `RootAlready` if this device's key was the root before: the user signs in again first.
    "startFresh" fn start_fresh(proof: Option<String>) -> "Promise<void>" = |c| {
        c.start_fresh(&StepUpPrompt::with_proof(proof)).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Signs out this device: takes its key away and ends its session, within about 3 seconds.
    /// What it approved stays. Then the app calls `close` and forgets the saved session and keys.
    "signOut" fn sign_out() -> "Promise<KeyRemoval>" =
        |c| json(&c.sign_out().await.map_err(chat_error)?);
    /// Signs out the user's other device `session` (its `session_id`) and takes its key away.
    /// What it approved stays. No confirmation. Not for a lost device: `reportLost`.
    "signOutDevice" fn sign_out_device(session: String) -> "Promise<KeyRemoval>" =
        |c| json(&c.sign_out_device(&session).await.map_err(chat_error)?);
    /// Signs out every other device and takes their keys away. The server may ask for a
    /// confirmation, as for `approveDevice`; Harmony's own does not.
    "signOutOthers" fn sign_out_others(proof: Option<String>) -> "Promise<OthersSignedOut>" =
        |c| json(&c.sign_out_others(&StepUpPrompt::with_proof(proof)).await.map_err(chat_error)?);
    /// The devices that were approved through `sessions` (`session_id`s), directly or not: ask
    /// "Are these yours?" about them before `reportLost`.
    "approvedThrough" fn approved_through(sessions: Vec<String>) -> "Promise<ApprovedDevice[]>" =
        |c| json(&c.approved_through(&sessions).await.map_err(chat_error)?);
    /// The devices `sessions` are lost, stolen or not the user's: signs them out, and every
    /// device approved through them that is not in `keep`, takes their keys away and replaces the
    /// backup key. A sensitive action, as `approveDevice`; nothing has changed until it succeeds.
    "reportLost" fn report_lost(
        sessions: Vec<String>, keep: Vec<String>, proof: Option<String>
    ) -> "Promise<LostReport>" = |c| {
        let prompt = StepUpPrompt::with_proof(proof);
        json(&c.report_lost(&sessions, &keep, &prompt).await.map_err(chat_error)?)
    };
    /// The `session_id`s of devices signed out here whose keys still count (`pending` or
    /// `unsupported`). `signOutsPending` events say when it changes.
    "pendingSignOuts" fn pending_sign_outs() -> "Promise<string[]>" =
        |c| json(&c.pending_sign_outs().await.map_err(chat_error)?);
    /// Whether the server takes keys away. If not, `replaceBackupKey` does not help: do not offer
    /// it.
    "takesRevocations" fn takes_revocations() -> "Promise<boolean>" =
        |c| json(&c.takes_revocations().await.map_err(chat_error)?);
    /// Who signed out this device; null if no statement says so. The `signedOut` event brings
    /// it by itself; after `WebKeyStore.end`, its `ended` asks without a client.
    "signedOutBy" fn signed_out_by() -> "Promise<SignedOutBy | null>" =
        |c| json(&c.signed_out_by().await.map_err(chat_error)?);
    /// Replaces the backup key once more, when the new one never arrives here
    /// (`VaultStatus.waits_for_key`, `BackupKeyMissing`). The backup so far stays readable. A
    /// sensitive action, as `approveDevice`.
    "replaceBackupKey" fn replace_backup_key(proof: Option<String>) -> "Promise<LostBackup>" =
        |c| json(&c.replace_backup_key(&StepUpPrompt::with_proof(proof)).await.map_err(chat_error)?);

    /// The account's key backup (vault, harmony-chat §4.9). On a fresh device it says whether
    /// there is one to restore and how (`has_passkey`, `has_recovery_code`).
    "vaultStatus" fn vault_status() -> "Promise<VaultStatus>" =
        |c| json(&c.vault_status().await.map_err(chat_error)?);
    /// The ways to open the key backup; empty without one.
    "vaultWrappers" fn vault_wrappers() -> "Promise<VaultWrapper[]>" =
        |c| wrappers_json(&c.vault_wrappers().await.map_err(chat_error)?);
    /// The ways to open the backups whose key was replaced (`VaultStatus.old`): they restore the
    /// old history and approve nothing.
    "oldVaultWrappers" fn old_vault_wrappers() -> "Promise<VaultWrapper[]>" =
        |c| wrappers_json(&c.old_vault_wrappers().await.map_err(chat_error)?);
    /// Registers a passkey with `provider` (one prompt, two if the platform gives no PRF output
    /// at creation) and adds it as a way to open the key backup, making the backup first on the
    /// account's first device. Call `backUpKeys` afterwards.
    "addPasskey" fn add_passkey(
        #[wasm_bindgen(unchecked_param_type = "PrfProvider")] provider: JsValue
    ) -> "Promise<VaultWrapper>" = |c| {
        let status = c.vault_status().await.map_err(chat_error)?;
        if status.exists && !status.this_device_holds_key {
            return Err(named_error(
                "VaultLocked",
                "this device does not hold the key backup's key; restore it first",
            ));
        }
        // Before the user is asked for the passkey in vain.
        if status.waits_for_key {
            return Err(chat_error(ChatError::BackupKeyMissing));
        }
        let (id, rp, output) = prf::register(&provider).await?;
        wrapper_json(&c.vault_add_passkey(&id, &rp, &output).await.map_err(chat_error)?)
    };
    /// Creates a recovery code (opt-in, spec Q2) for the key backup, making the backup first if
    /// there is none. Show it once; it is not kept.
    "createRecoveryCode" fn create_recovery_code() -> "Promise<string>" =
        |c| Ok(c.vault_create_recovery_code().await.map_err(chat_error)?.into());
    /// Removes the wrapper `id`: that passkey or recovery code no longer opens the backup. The
    /// server keeps the last wrapper while the backup holds keys.
    "removeVaultWrapper" fn remove_vault_wrapper(id: String) -> "Promise<void>" = |c| {
        c.vault_remove_wrapper(&id).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };
    /// Deletes the account's key backup and the old ones whose key was replaced: history that is
    /// only in them is gone. A sensitive action, as `approveDevice`: without
    /// `proof` it may reject with `StepUpRequired`.
    "deleteVault" fn delete_vault(proof: Option<String>) -> "Promise<void>" = |c| {
        c.delete_vault(&StepUpPrompt::with_proof(proof)).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };
    /// Makes a new backup with a new key; returns its new recovery code, to show once. For while
    /// the backup may be open to a lost device: afterwards no other backup key counts. What this
    /// device can open is kept. `BackupKeyMissing` if it cannot open the backup in use. A
    /// sensitive action, as `approveDevice`. Without `takesRevocations` it rejects, before
    /// anything is read, deleted or confirmed.
    "remakeBackup" fn remake_backup(proof: Option<String>) -> "Promise<string>" = |c| {
        let code = c.remake_backup(&StepUpPrompt::with_proof(proof)).await;
        Ok(JsValue::from_str(&code.map_err(chat_error)?))
    };
    /// Uploads the keys this device has that the backup does not; returns how many records.
    /// Nothing without the backup's key. The spec asks for at most every 5 minutes.
    "backUpKeys" fn back_up_keys() -> "Promise<number>" =
        |c| Ok(JsValue::from(c.vault_upload().await.map_err(chat_error)?));
    /// On a waiting device (`approvalStatus()` is `waiting` or `noRoot`): opens the backup with
    /// a passkey of `provider` (one prompt), approves this device with it and restores the old
    /// messages' keys. The spec's new device first waits 10 seconds for another device.
    "approveWithPasskey" fn approve_with_passkey(
        #[wasm_bindgen(unchecked_param_type = "PrfProvider")] provider: JsValue
    ) -> "Promise<void>" = |c| {
        let (id, output) = passkey_output(&c, &provider).await?;
        c.approve_with_passkey(&id, &output).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };
    /// On a waiting device: the same with a recovery code.
    "approveWithRecoveryCode" fn approve_with_recovery_code(code: String) -> "Promise<void>" = |c| {
        c.approve_with_recovery_code(&code).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };
    /// On an approved device without the backup's key: opens the backup with a passkey of
    /// `provider` and restores its keys; returns how many keys, and how many records of the
    /// backup did not open (sealed by a device for an earlier backup) and were left out.
    "restoreWithPasskey" fn restore_with_passkey(
        #[wasm_bindgen(unchecked_param_type = "PrfProvider")] provider: JsValue
    ) -> "Promise<{ keys: number; skipped: number }>" = |c| {
        let (id, output) = passkey_output(&c, &provider).await?;
        let done = c.vault_restore_with_passkey(&id, &output).await.map_err(chat_error)?;
        Ok(to_js(&serde_json::json!({ "keys": done.keys, "skipped": done.skipped })))
    };
    /// On an approved device: the same with a recovery code.
    "restoreWithRecoveryCode" fn restore_with_recovery_code(code: String) -> "Promise<{ keys: number; skipped: number }>" = |c| {
        let done = c.vault_restore_with_recovery_code(&code).await.map_err(chat_error)?;
        Ok(to_js(&serde_json::json!({ "keys": done.keys, "skipped": done.skipped })))
    };
}

/// A report as JSON, with `evidence_view` (the message the evidence shows).
fn report_json(report: &harmony_client::chat::Report) -> Result<JsValue, JsValue> {
    let mut value = serde_json::to_value(report).map_err(js_error)?;
    let view = report.evidence_view().map(
        |v| serde_json::json!({ "message_id": v.message_id, "author": v.author, "text": v.text }),
    );
    value["evidence_view"] = view.unwrap_or(serde_json::Value::Null);
    Ok(to_js(&value))
}

/// A JSON argument that must be present, as a `serde_json::Value`.
fn value_arg(value: &JsValue) -> Result<serde_json::Value, JsValue> {
    let text = js_sys::JSON::stringify(value).map_err(|_| js_error("an argument is not JSON"))?;
    serde_json::from_str(&String::from(text)).map_err(js_error)
}

// Community and channel management, roles, moderation and webhooks (the desktop's community
// dialogs, roles, channel order, permissions and moderation screens).
chat_methods! {
    /// Changes the community's name and description (needs `MANAGE_COMMUNITY`).
    "updateCommunity" fn update_community(id: String, name: Option<String>, description: Option<String>)
        -> "Promise<Community>" =
        |c| json(&c.update_community(&id, name.as_deref(), description.as_deref()).await.map_err(chat_error)?);

    /// Sets which servers may take part: `mode` is `open`, `blocklist` or `allowlist`
    /// (needs `MANAGE_COMMUNITY`). The community's `federation_policy` reads it.
    "setCommunityFederationPolicy" fn set_community_federation_policy(
        id: String, mode: String, domains: Vec<String>
    ) -> "Promise<Community>" = |c| {
        let policy = harmony_client::chat::FederationPolicy { mode, domains };
        json(&c.set_community_federation_policy(&id, &policy).await.map_err(chat_error)?)
    };

    /// Deletes the community (the owner only).
    "deleteCommunity" fn delete_community(id: String) -> "Promise<void>" = |c| {
        c.delete_community(&id).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Uses the uploaded image (`uploadImage`) as the community's icon (`null`: removes it).
    "setCommunityIcon" fn set_community_icon(id: String, image: Option<String>) -> "Promise<Community>" =
        |c| json(&c.set_community_icon(&id, image.as_deref()).await.map_err(chat_error)?);

    /// Uses the uploaded image as the community's banner (`null`: removes it).
    "setCommunityBanner" fn set_community_banner(id: String, image: Option<String>) -> "Promise<Community>" =
        |c| json(&c.set_community_banner(&id, image.as_deref()).await.map_err(chat_error)?);

    /// Creates a channel (`kind`: `text`, `announcement`, `forum` or `category`).
    "createChannel" fn create_channel(
        community: String, kind: String, name: String, topic: Option<String>, parent: Option<String>
    ) -> "Promise<Channel>" = |c| {
        let new = harmony_client::chat::NewChannel { kind, name, topic, parent_id: parent };
        json(&c.create_channel(&community, &new).await.map_err(chat_error)?)
    };

    /// Changes a channel or category: `patch` has any of `name`, `topic`, `overwrites`,
    /// `inherit_overwrites`.
    "updateChannel" fn update_channel(id: String, patch: JsValue) -> "Promise<Channel>" =
        |c| json(&c.update_channel(&id, &value_arg(&patch)?).await.map_err(chat_error)?);

    /// Orders the channels and categories: `placements` is `{ id, position, parent }[]`.
    "repositionChannels" fn reposition_channels(community: String, placements: JsValue) -> "Promise<Channel[]>" = |c| {
        #[derive(serde::Deserialize)]
        struct Placement {
            id: String,
            position: i32,
            #[serde(default)]
            parent: Option<String>,
        }
        let list: Vec<Placement> = serde_json::from_value(value_arg(&placements)?).map_err(js_error)?;
        let items: Vec<(String, i32, Option<String>)> =
            list.into_iter().map(|p| (p.id, p.position, p.parent)).collect();
        json(&c.reposition_channels(&community, &items).await.map_err(chat_error)?)
    };

    /// Deletes a channel or category.
    "deleteChannel" fn delete_channel(id: String) -> "Promise<void>" = |c| {
        c.delete_channel(&id).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// The roles of a community (with `@everyone`, whose id is the community's).
    "listRoles" fn list_roles(community: String) -> "Promise<Role[]>" =
        |c| json(&c.list_roles(&community).await.map_err(chat_error)?);

    /// Makes a role (needs `MANAGE_ROLES`).
    "createRole" fn create_role(community: String, name: String) -> "Promise<Role>" = |c| {
        let new = harmony_client::chat::NewRole { name, ..Default::default() };
        json(&c.create_role(&community, &new).await.map_err(chat_error)?)
    };

    /// Changes a role: `patch` has any of `name`, `permissions` (decimal string), `color`
    /// (number or null), `hoist`, `mentionable`.
    "updateRole" fn update_role(id: String, patch: JsValue) -> "Promise<Role>" =
        |c| json(&c.update_role(&id, &value_arg(&patch)?).await.map_err(chat_error)?);

    /// Orders roles: `positions` is `[roleId, position][]`.
    "repositionRoles" fn reposition_roles(community: String, positions: JsValue) -> "Promise<Role[]>" = |c| {
        let list: Vec<(String, i32)> = serde_json::from_value(value_arg(&positions)?).map_err(js_error)?;
        json(&c.reposition_roles(&community, &list).await.map_err(chat_error)?)
    };

    /// Deletes a role.
    "deleteRole" fn delete_role(id: String) -> "Promise<void>" = |c| {
        c.delete_role(&id).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Sets the roles of a member (their ids, without `@everyone`).
    "setMemberRoles" fn set_member_roles(community: String, fid: String, roles: Vec<String>) -> "Promise<Member>" =
        |c| json(&c.update_member(&community, &fid, None, Some(&roles)).await.map_err(chat_error)?);

    /// Leaves a community.
    "leaveCommunity" fn leave_community(community: String) -> "Promise<void>" = |c| {
        c.leave_community(&community).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// The fids this account blocked.
    "listBlocks" fn list_blocks() -> "Promise<string[]>" = |c| json(&c.list_blocks().await.map_err(chat_error)?);

    /// Blocks an actor.
    "block" fn block(fid: String) -> "Promise<void>" = |c| {
        c.block(&fid).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Unblocks an actor.
    "unblock" fn unblock(fid: String) -> "Promise<void>" = |c| {
        c.unblock(&fid).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Removes a member from the community.
    "kickMember" fn kick_member(community: String, fid: String) -> "Promise<void>" = |c| {
        c.kick_member(&community, &fid).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Bans a member.
    "banMember" fn ban_member(community: String, fid: String, reason: Option<String>) -> "Promise<void>" = |c| {
        c.ban_member(&community, &fid, reason.as_deref()).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Mutes a member until `until` (milliseconds since 1970).
    "timeoutMember" fn timeout_member(
        community: String, fid: String, until: f64, reason: Option<String>
    ) -> "Promise<void>" = |c| {
        c.timeout_member(&community, &fid, until as u64, reason.as_deref()).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Reports a message to the community's moderators (`reason`: `spam`, `harassment`, ...).
    "reportMessage" fn report_message(
        channel: String, message: String, reason: String, comment: Option<String>
    ) -> "Promise<Report>" = |c| {
        report_json(&c.report_message(&channel, &message, &reason, comment.as_deref()).await.map_err(chat_error)?)
    };

    /// Reports a message that a content rule matched, naming the rule (one open report per message).
    "reportAutomodMatch" fn report_automod_match(channel: String, message: String, rule: String) -> "Promise<Report>" =
        |c| report_json(&c.report_automod_match(&channel, &message, &rule).await.map_err(chat_error)?);

    /// The reports of a community (needs `MODERATE_REPORTS`).
    "listReports" fn list_reports(community: String) -> "Promise<Report[]>" = |c| {
        let page = c.list_reports(&community, None).await.map_err(chat_error)?;
        let out = js_sys::Array::new();
        for r in &page.items {
            out.push(&report_json(r)?);
        }
        Ok(out.into())
    };

    /// Reports another server to the administrators of this one.
    "reportServer" fn report_server(domain: String, reason: String, comment: Option<String>) -> "Promise<ServerReport>" =
        |c| json(&c.report_server(&domain, &reason, comment.as_deref()).await.map_err(chat_error)?);

    /// Closes a report as resolved or dismissed, with a note.
    "resolveReport" fn resolve_report(id: String, resolved: bool, note: Option<String>) -> "Promise<Report>" =
        |c| report_json(&c.resolve_report(&id, resolved, note.as_deref()).await.map_err(chat_error)?);

    /// A page of the audit log, newest first; `before` is the previous page's `next`.
    "auditLog" fn audit_log(community: String, before: Option<String>) -> "Promise<Paged<AuditEntry>>" = |c| {
        let query = harmony_client::chat::AuditQuery { before, limit: Some(50), ..Default::default() };
        json(&c.audit_log(&community, &query).await.map_err(chat_error)?)
    };

    /// Sets a channel's slow mode in seconds (0: off).
    "setSlowmode" fn set_slowmode(channel: String, seconds: u32) -> "Promise<Channel>" =
        |c| json(&c.set_slowmode(&channel, seconds).await.map_err(chat_error)?);

    /// The content rules in force in a channel (`null`: none).
    "contentRules" fn content_rules(channel: String) -> "Promise<ContentRules | null>" =
        |c| json(&c.content_rules(&channel).await.map_err(chat_error)?);

    /// Sets the content rules of the channels (validated first).
    "setContentRules" fn set_content_rules(channels: Vec<String>, rules: JsValue) -> "Promise<void>" = |c| {
        let rules: harmony_client::chat::ContentRules =
            serde_json::from_value(value_arg(&rules)?).map_err(js_error)?;
        rules.validate().map_err(js_error)?;
        c.set_content_rules(&channels, &rules).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// The webhooks of a community (needs `MANAGE_WEBHOOKS`).
    "listWebhooks" fn list_webhooks(community: String) -> "Promise<Webhook[]>" =
        |c| json(&c.list_webhooks(&community).await.map_err(chat_error)?);

    /// Makes a webhook for a channel; the returned `url` carries its secret and is shown once.
    "createWebhook" fn create_webhook(
        community: String, channel: String, name: String, avatar_url: Option<String>
    ) -> "Promise<CreatedWebhook>" = |c| {
        let made = c.create_webhook(&community, &channel, &name, avatar_url.as_deref())
            .await.map_err(chat_error)?;
        let mut value = serde_json::to_value(&made.webhook).map_err(js_error)?;
        value["url"] = serde_json::Value::String(made.url);
        Ok(to_js(&value))
    };

    /// Renames a webhook.
    "renameWebhook" fn rename_webhook(community: String, id: String, name: String) -> "Promise<Webhook>" =
        |c| json(&c.update_webhook(&community, &id, Some(&name), None).await.map_err(chat_error)?);

    /// Deletes a webhook.
    "deleteWebhook" fn delete_webhook(community: String, id: String) -> "Promise<void>" = |c| {
        c.delete_webhook(&community, &id).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// What `domain`'s server says about itself (who may create communities).
    "serverInfoOn" fn server_info_on(domain: String) -> "Promise<ServerInfo>" =
        |c| json(&c.server_info_on(&domain).await.map_err(chat_error)?);

    /// Creates a community on another server `domain`.
    "createCommunityOn" fn create_community_on(domain: String, name: String) -> "Promise<CommunityView>" =
        |c| json(&c.create_community_on(&domain, &name).await.map_err(chat_error)?);
}

chat_methods! {
    /// The other servers that do not answer, with their communities.
    "unavailableHosts" fn unavailable_hosts() -> "Promise<{ host: string; community_ids: string[] }[]>" =
        |c| json(&c.unavailable_hosts());
    /// The account's space list: the rail's folders and communities, and the pinned channels.
    "listSpaces" fn list_spaces() -> "Promise<Space[]>" =
        |c| json(&c.list_spaces().await.map_err(chat_error)?);

    /// Adds or replaces a space of the list.
    "putSpace" fn put_space(space: JsValue) -> "Promise<Space>" = |c| {
        let space: Space = serde_json::from_value(value_arg(&space)?).map_err(js_error)?;
        json(&c.put_space(&space).await.map_err(chat_error)?)
    };

    /// Removes a space (a folder dissolves: its communities stay).
    "deleteSpace" fn delete_space(key: String) -> "Promise<void>" = |c| {
        c.delete_space(&key).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Every notification setting of the account.
    "notificationSettings" fn notification_settings() -> "Promise<NotificationSettings>" =
        |c| json(&c.notification_settings().await.map_err(chat_error)?);

    /// Changes the notification setting of a community.
    "setCommunityNotifications" fn set_community_notifications(community: String, update: JsValue)
        -> "Promise<NotificationSetting>" = |c| {
        let update = notification_update(&value_arg(&update)?)?;
        json(&c.set_community_notifications(&community, &update).await.map_err(chat_error)?)
    };

    /// Changes the notification setting of a channel or DM.
    "setChannelNotifications" fn set_channel_notifications(channel: String, update: JsValue)
        -> "Promise<NotificationSetting>" = |c| {
        let update = notification_update(&value_arg(&update)?)?;
        json(&c.set_channel_notifications(&channel, &update).await.map_err(chat_error)?)
    };

    /// The VAPID public key (65 bytes, the browser's `applicationServerKey`) of the home server,
    /// or of the host that serves community or channel `host_id`.
    "vapidKey" fn vapid_key(host_id: Option<String>) -> "Promise<Uint8Array>" = |c| {
        let key = match host_id {
            Some(id) => c.vapid_key_on(&id).await,
            None => c.vapid_key().await,
        };
        Ok(bytes_js(&key.map_err(chat_error)?))
    };

    /// Registers this device's browser push subscription (`endpoint`, and `p256dh` and `auth`
    /// in base64url as `PushSubscription.toJSON()` has them) at the home server, or at the host
    /// that serves community or channel `host_id`.
    "registerPushSubscription" fn register_push_subscription(
        endpoint: String, p256dh: String, auth: String, host_id: Option<String>
    ) -> "Promise<PushSubscription>" = |c| {
        let keys = push_keys(&p256dh, &auth).map_err(|e| js_error(&e))?;
        let sub = match host_id {
            Some(id) => c.register_push_subscription_on(&id, &endpoint, &keys).await,
            None => c.register_push_subscription(&endpoint, &keys).await,
        };
        json(&sub.map_err(chat_error)?)
    };

    /// The push subscriptions of the account's devices at the home server.
    "pushSubscriptions" fn push_subscriptions() -> "Promise<PushSubscription[]>" =
        |c| json(&c.push_subscriptions().await.map_err(chat_error)?);

    /// Deletes a push subscription of the account at the home server.
    "deletePushSubscription" fn delete_push_subscription(id: String) -> "Promise<void>" = |c| {
        c.delete_push_subscription(&id).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Where the others stopped reading `channel` (up to `max` entries).
    "readPositions" fn read_positions(channel: String, max: u32) -> "Promise<ReadPosition[]>" =
        |c| json(&c.read_positions(&channel, max as usize).await.map_err(chat_error)?);

    /// Whether this account shares its read positions, and the per-DM overrides.
    "readReceiptPrefs" fn read_receipt_prefs() -> "Promise<ReadReceiptPrefs>" =
        |c| json(&c.read_receipt_prefs().await.map_err(chat_error)?);

    /// Shares (or stops sharing) this account's read positions.
    "setReadReceipts" fn set_read_receipts(send: bool) -> "Promise<ReadReceiptPrefs>" =
        |c| json(&c.set_read_receipts(send).await.map_err(chat_error)?);

    /// Overrides the sharing in one DM (`null` removes the override).
    "setDmReadReceipts" fn set_dm_read_receipts(dm: String, send: Option<bool>)
        -> "Promise<ReadReceiptPrefs>" =
        |c| json(&c.set_dm_read_receipts(&dm, send).await.map_err(chat_error)?);

    /// Ignores (or un-ignores) a message request.
    "ignoreDmRequest" fn ignore_dm_request(request: String, ignored: bool) -> "Promise<void>" = |c| {
        c.ignore_dm_request(&request, ignored).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Blocks the sender of a message request; with `report` it is reported too.
    "blockDmRequest" fn block_dm_request(request: String, report: bool) -> "Promise<void>" = |c| {
        c.block_dm_request(&request, report.then_some("")).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// Who may message this account.
    "dmSettings" fn dm_settings() -> "Promise<DmSettings>" =
        |c| json(&c.dm_settings().await.map_err(chat_error)?);

    /// Sets who may message this account.
    "setDmFrom" fn set_dm_from(value: String) -> "Promise<DmSettings>" =
        |c| json(&c.set_dm_from(&value).await.map_err(chat_error)?);

    /// Allows or forbids DMs from the members of a community (`null`: the default).
    "setCommunityDms" fn set_community_dms(community: String, allow: Option<bool>)
        -> "Promise<DmSettings>" =
        |c| json(&c.set_community_dms(&community, allow).await.map_err(chat_error)?);

    /// The 1:1 DM with `peer`, if there is one (on this or their server).
    "findDm" fn find_dm(peer: String) -> "Promise<Channel | null>" =
        |c| json(&c.find_dm(&peer).await.map_err(chat_error)?);

    /// Starts a DM with `peer` whose first message is `first` (it becomes the message request
    /// if they do not know the account yet); in an existing DM it is sent too.
    "startDm" fn start_dm(peer: String, first: String) -> "Promise<Channel>" =
        |c| json(&c.start_dm_with(&peer, None, Some(&first)).await.map_err(chat_error)?);

    /// Makes a personal invite link (a DM invite).
    "createDmInvite" fn create_dm_invite() -> "Promise<Invite>" =
        |c| json(&c.create_dm_invite(&NewInvite::default()).await.map_err(chat_error)?);

    /// The account's personal invite links.
    "listDmInvites" fn list_dm_invites() -> "Promise<Invite[]>" =
        |c| json(&c.list_dm_invites().await.map_err(chat_error)?);

    /// Opens the DM with the person who made the personal invite link `code` (of the server
    /// `domain`).
    "acceptDmInvite" fn accept_dm_invite(domain: String, code: String) -> "Promise<Channel>" =
        |c| json(&c.accept_dm_invite_on(&domain, &code).await.map_err(chat_error)?);

    /// Revokes an invite (community or personal) by its code.
    "revokeInvite" fn revoke_invite(code: String) -> "Promise<void>" = |c| {
        c.revoke_invite(&code).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };
}

/// The `NotificationUpdate` of a JSON object: a field that is missing stays, `null` clears it.
fn notification_update(value: &serde_json::Value) -> Result<NotificationUpdate, JsValue> {
    let mut update = NotificationUpdate::default();
    if let Some(level) = value.get("level") {
        let level = if level.is_null() {
            None
        } else {
            Some(serde_json::from_value::<NotificationLevel>(level.clone()).map_err(js_error)?)
        };
        update = update.level(level);
    }
    if let Some(until) = value.get("muted_until") {
        update = update.muted_until(until.as_i64());
    }
    Ok(update)
}
