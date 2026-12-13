// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Permission bits and their resolution (spec §2.5). Pure functions, no I/O.

use serde::{Deserialize, Serialize};

pub const VIEW_CHANNEL: u64 = 1 << 0;
pub const SEND_MESSAGES: u64 = 1 << 1;
pub const READ_MESSAGE_HISTORY: u64 = 1 << 2;
pub const ADD_REACTIONS: u64 = 1 << 3;
pub const ATTACH_FILES: u64 = 1 << 4;
pub const EMBED_LINKS: u64 = 1 << 5;
pub const MENTION_EVERYONE: u64 = 1 << 6;
pub const MANAGE_MESSAGES: u64 = 1 << 7;
pub const MANAGE_CHANNELS: u64 = 1 << 8;
pub const MANAGE_ROLES: u64 = 1 << 9;
pub const CREATE_INVITE: u64 = 1 << 10;
pub const MANAGE_COMMUNITY: u64 = 1 << 11;
pub const KICK_MEMBERS: u64 = 1 << 12;
pub const BAN_MEMBERS: u64 = 1 << 13;
pub const CHANGE_NICKNAME: u64 = 1 << 14;
pub const MANAGE_NICKNAMES: u64 = 1 << 15;
pub const MODERATE_REPORTS: u64 = 1 << 16;
pub const VIEW_AUDIT_LOG: u64 = 1 << 17;
/// Join a voice channel (harmony-voice §2.5).
pub const CONNECT: u64 = 1 << 18;
/// Be audible in a voice channel (harmony-voice §2.5).
pub const SPEAK: u64 = 1 << 19;
/// Send camera and screen share in a voice channel (harmony-voice §2.5).
pub const VIDEO: u64 = 1 << 20;
/// Server-mute others in voice (harmony-voice §2.5).
pub const MUTE_MEMBERS: u64 = 1 << 21;
/// Server-deafen others in voice (harmony-voice §2.5).
pub const DEAFEN_MEMBERS: u64 = 1 << 22;
/// Move others between voice channels, or disconnect them (harmony-voice §2.5).
pub const MOVE_MEMBERS: u64 = 1 << 23;
/// Create, rename and delete custom emoji and stickers (spec §2.16, v0.2).
pub const MANAGE_EXPRESSIONS: u64 = 1 << 24;
/// Pin and unpin messages (spec §2.17, v0.2).
pub const PIN_MESSAGES: u64 = 1 << 25;
/// Start threads and forum posts (spec §2.18, v0.2).
pub const CREATE_THREADS: u64 = 1 << 26;
/// Send messages in threads (spec §2.18.2, v0.2).
pub const SEND_MESSAGES_IN_THREADS: u64 = 1 << 27;
/// Rename, archive, lock and delete any thread (spec §2.18.4, v0.2).
pub const MANAGE_THREADS: u64 = 1 << 28;
/// Post top-level messages in announcement channels (spec §2.18.6, v0.2).
pub const POST_ANNOUNCEMENTS: u64 = 1 << 29;
/// Create, rename and delete webhooks (spec §2.20.1, v0.2).
pub const MANAGE_WEBHOOKS: u64 = 1 << 30;
pub const ADMINISTRATOR: u64 = 1 << 31;

/// Bits that make sense in a channel overwrite: VIEW_CHANNEL..CREATE_INVITE and the voice bits.
pub const CHANNEL_SCOPE: u64 = 0x7FF | (0x3F << 18) | PIN_MESSAGES | (0xF << 26);
/// Every bit a client may set (reserved bits 24-30 and 32-63 are rejected, spec §2.5.1).
pub const KNOWN: u64 =
    CHANNEL_SCOPE | (0x7F << 11) | MANAGE_EXPRESSIONS | MANAGE_WEBHOOKS | ADMINISTRATOR;
/// All permissions of a new community's `@everyone` role: `"201344063"`.
pub const DEFAULT_EVERYONE: u64 = VIEW_CHANNEL
    | SEND_MESSAGES
    | READ_MESSAGE_HISTORY
    | ADD_REACTIONS
    | ATTACH_FILES
    | EMBED_LINKS
    | CREATE_INVITE
    | CHANGE_NICKNAME
    | CREATE_THREADS
    | SEND_MESSAGES_IN_THREADS;
/// What a host that implements harmony-voice adds to `@everyone` (harmony-voice §2.1).
pub const VOICE_EVERYONE: u64 = CONNECT | SPEAK | VIDEO;
/// Permissions every DM participant has (bits 0-7, 10 and 25).
pub const DM_PERMISSIONS: u64 = 0xFF | CREATE_INVITE | PIN_MESSAGES;

const NAMES: [(u64, &str); 32] = [
    (VIEW_CHANNEL, "VIEW_CHANNEL"),
    (SEND_MESSAGES, "SEND_MESSAGES"),
    (READ_MESSAGE_HISTORY, "READ_MESSAGE_HISTORY"),
    (ADD_REACTIONS, "ADD_REACTIONS"),
    (ATTACH_FILES, "ATTACH_FILES"),
    (EMBED_LINKS, "EMBED_LINKS"),
    (MENTION_EVERYONE, "MENTION_EVERYONE"),
    (MANAGE_MESSAGES, "MANAGE_MESSAGES"),
    (MANAGE_CHANNELS, "MANAGE_CHANNELS"),
    (MANAGE_ROLES, "MANAGE_ROLES"),
    (CREATE_INVITE, "CREATE_INVITE"),
    (MANAGE_COMMUNITY, "MANAGE_COMMUNITY"),
    (KICK_MEMBERS, "KICK_MEMBERS"),
    (BAN_MEMBERS, "BAN_MEMBERS"),
    (CHANGE_NICKNAME, "CHANGE_NICKNAME"),
    (MANAGE_NICKNAMES, "MANAGE_NICKNAMES"),
    (MODERATE_REPORTS, "MODERATE_REPORTS"),
    (VIEW_AUDIT_LOG, "VIEW_AUDIT_LOG"),
    (CONNECT, "CONNECT"),
    (SPEAK, "SPEAK"),
    (VIDEO, "VIDEO"),
    (MUTE_MEMBERS, "MUTE_MEMBERS"),
    (DEAFEN_MEMBERS, "DEAFEN_MEMBERS"),
    (MOVE_MEMBERS, "MOVE_MEMBERS"),
    (MANAGE_EXPRESSIONS, "MANAGE_EXPRESSIONS"),
    (PIN_MESSAGES, "PIN_MESSAGES"),
    (CREATE_THREADS, "CREATE_THREADS"),
    (SEND_MESSAGES_IN_THREADS, "SEND_MESSAGES_IN_THREADS"),
    (MANAGE_THREADS, "MANAGE_THREADS"),
    (POST_ANNOUNCEMENTS, "POST_ANNOUNCEMENTS"),
    (MANAGE_WEBHOOKS, "MANAGE_WEBHOOKS"),
    (ADMINISTRATOR, "ADMINISTRATOR"),
];

/// The name of a single permission bit, for error details.
#[must_use]
pub fn name(bit: u64) -> &'static str {
    NAMES
        .iter()
        .find(|(b, _)| *b == bit)
        .map_or("UNKNOWN", |(_, n)| n)
}

/// Whether `bits` has only known bits set.
#[must_use]
pub const fn is_valid_bitset(bits: u64) -> bool {
    bits & !KNOWN == 0
}

/// A channel overwrite (spec §2.5.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overwrite {
    /// `role` or `member`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Role id or member FID.
    pub id: String,
    /// Allowed bits, as `uint64s`.
    pub allow: String,
    /// Denied bits, as `uint64s`.
    pub deny: String,
}

impl Overwrite {
    /// The allow bits (0 if malformed; validation rejects malformed ones earlier).
    #[must_use]
    pub fn allow_bits(&self) -> u64 {
        self.allow.parse().unwrap_or(0)
    }

    /// The deny bits.
    #[must_use]
    pub fn deny_bits(&self) -> u64 {
        self.deny.parse().unwrap_or(0)
    }
}

/// Everything resolution needs to know about the member.
#[derive(Clone, Debug)]
pub struct Subject<'a> {
    /// The member's FID.
    pub fid: &'a str,
    /// Whether the member owns the community.
    pub owner: bool,
    /// The community id, which is also the `@everyone` role id.
    pub everyone_role: &'a str,
    /// The member's roles, excluding `@everyone`.
    pub roles: &'a [String],
}

/// Spec §2.5.2: OR of the `@everyone` permissions and the member's roles; the owner or an
/// administrator has everything.
#[must_use]
pub fn base(owner: bool, everyone: u64, role_permissions: impl IntoIterator<Item = u64>) -> u64 {
    if owner {
        return u64::MAX;
    }
    let all = role_permissions
        .into_iter()
        .fold(everyone, |acc, p| acc | p);
    if all & ADMINISTRATOR != 0 {
        u64::MAX
    } else {
        all
    }
}

/// Whether `base` grants everything and skips overwrites.
#[must_use]
pub const fn is_all(base: u64) -> bool {
    base == u64::MAX
}

/// Spec §2.5.4: the permissions in a channel given the base and the effective overwrites.
#[must_use]
pub fn resolve(base: u64, subject: &Subject<'_>, overwrites: &[Overwrite]) -> u64 {
    if is_all(base) {
        return u64::MAX;
    }
    let mut p = base;
    if let Some(o) = overwrites
        .iter()
        .find(|o| o.kind == "role" && o.id == subject.everyone_role)
    {
        p = (p & !o.deny_bits()) | o.allow_bits();
    }
    let (mut allow, mut deny) = (0, 0);
    for o in overwrites
        .iter()
        .filter(|o| o.kind == "role" && subject.roles.contains(&o.id))
    {
        allow |= o.allow_bits();
        deny |= o.deny_bits();
    }
    p = (p & !deny) | allow;
    if let Some(o) = overwrites
        .iter()
        .find(|o| o.kind == "member" && o.id == subject.fid)
    {
        p = (p & !o.deny_bits()) | o.allow_bits();
    }
    if p & VIEW_CHANNEL == 0 {
        // Only community-scope bits remain.
        return p & !CHANNEL_SCOPE;
    }
    if p & SEND_MESSAGES == 0 {
        p &= !(MENTION_EVERYONE | ATTACH_FILES | EMBED_LINKS);
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ow(kind: &str, id: &str, allow: u64, deny: u64) -> Overwrite {
        Overwrite {
            kind: kind.to_owned(),
            id: id.to_owned(),
            allow: allow.to_string(),
            deny: deny.to_string(),
        }
    }

    fn subject(roles: &[String]) -> Subject<'_> {
        Subject {
            fid: "bob@example.org",
            owner: false,
            everyone_role: "C1",
            roles,
        }
    }

    #[test]
    fn default_everyone_matches_the_spec_value() {
        assert_eq!(DEFAULT_EVERYONE, 201_344_063);
    }

    #[test]
    fn reserved_bits_are_rejected() {
        assert!(is_valid_bitset(DEFAULT_EVERYONE | ADMINISTRATOR));
        assert!(is_valid_bitset(MANAGE_WEBHOOKS));
        assert!(!is_valid_bitset(1 << 33));
        assert!(is_valid_bitset(MANAGE_EXPRESSIONS | PIN_MESSAGES));
        assert!(!is_valid_bitset(1 << 32));
        assert!(is_valid_bitset(1 << 18));
    }

    #[test]
    fn owner_and_administrator_have_everything() {
        assert!(is_all(base(true, 0, [])));
        assert!(is_all(base(false, 0, [ADMINISTRATOR])));
        assert!(!is_all(base(false, DEFAULT_EVERYONE, [])));
        let roles = vec![];
        let deny_all = [ow("role", "C1", 0, VIEW_CHANNEL)];
        assert_eq!(resolve(u64::MAX, &subject(&roles), &deny_all), u64::MAX);
    }

    #[test]
    fn everyone_deny_then_role_allow_then_member_deny() {
        let roles = vec!["R1".to_owned()];
        let s = subject(&roles);
        let b = DEFAULT_EVERYONE;
        let list = [ow("role", "C1", 0, VIEW_CHANNEL)];
        assert_eq!(resolve(b, &s, &list) & VIEW_CHANNEL, 0);
        let list = [
            ow("role", "C1", 0, VIEW_CHANNEL),
            ow("role", "R1", VIEW_CHANNEL, 0),
        ];
        assert_ne!(resolve(b, &s, &list) & VIEW_CHANNEL, 0);
        let list = [
            ow("role", "C1", 0, VIEW_CHANNEL),
            ow("role", "R1", VIEW_CHANNEL, 0),
            ow("member", "bob@example.org", 0, VIEW_CHANNEL),
        ];
        assert_eq!(resolve(b, &s, &list) & VIEW_CHANNEL, 0);
    }

    #[test]
    fn no_view_clears_channel_bits_and_no_send_clears_dependents() {
        let roles = vec![];
        let s = subject(&roles);
        let b = DEFAULT_EVERYONE | MANAGE_COMMUNITY;
        let p = resolve(b, &s, &[ow("role", "C1", 0, VIEW_CHANNEL)]);
        assert_eq!(p & CHANNEL_SCOPE, 0);
        assert_ne!(p & MANAGE_COMMUNITY, 0, "community bits come from the base");
        let p = resolve(
            b | MENTION_EVERYONE,
            &s,
            &[ow("role", "C1", 0, SEND_MESSAGES)],
        );
        assert_eq!(
            p & (MENTION_EVERYONE | ATTACH_FILES | EMBED_LINKS | SEND_MESSAGES),
            0
        );
        assert_ne!(p & VIEW_CHANNEL, 0);
    }

    #[test]
    fn overwrites_of_other_roles_do_not_apply() {
        let roles = vec![];
        let p = resolve(
            DEFAULT_EVERYONE,
            &subject(&roles),
            &[ow("role", "OTHER", 0, VIEW_CHANNEL)],
        );
        assert_ne!(p & VIEW_CHANNEL, 0);
    }
}
