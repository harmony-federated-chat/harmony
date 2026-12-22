// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Who can see a channel by what this client knows about it (§2.5.3): from this come both the
//! group the channel has to have (§4.3.9) and the lock the applications show, so that a host
//! cannot open a channel to more people while the lock stays.

use std::collections::{BTreeSet, HashMap};

use harmony_e2ee::{B64, ChannelGroup, scope_id};

use super::model::{Channel, Overwrite};

const VIEW_CHANNEL: u64 = 1;

/// `(type, id, allow, deny)`.
type Rule<'a> = (&'a str, &'a str, u64, u64);

/// The overwrites that apply to a community's channel: its own or its category's. `None` if they
/// make no sense: a category that is something else or of another community, or bits that cannot
/// be read.
fn in_force<'a>(
    channels: &'a HashMap<String, Channel>,
    channel: &'a Channel,
    community: &'a str,
) -> Option<Vec<Rule<'a>>> {
    let list: &[Overwrite] = match &channel.parent_id {
        Some(parent) if channel.inherit_overwrites => match channels.get(parent) {
            Some(p) if p.kind == "category" && p.community_id.as_deref() == Some(community) => {
                &p.overwrites
            }
            Some(_) => return None,
            // A category that is not there hides the channel from @everyone (§2.5.3).
            None => return Some(vec![("role", community, 0, VIEW_CHANNEL)]),
        },
        _ => &channel.overwrites,
    };
    list.iter()
        .map(|o| {
            let (allow, deny) = (o.allow.parse().ok()?, o.deny.parse().ok()?);
            Some((o.kind.as_str(), o.id.as_str(), allow, deny))
        })
        .collect()
}

/// The group channel `id` has to have (§4.3.9), not from the host's `group_id`. `None` for a
/// channel that is not known or whose permissions make no sense: nothing is encrypted for it.
pub(super) fn expected_group(
    channels: &HashMap<String, Channel>,
    host: &str,
    id: &str,
) -> Option<ChannelGroup> {
    let channel = channels.get(id)?;
    let Some(community) = &channel.community_id else {
        let mut people = channel
            .recipients
            .clone()
            .filter(|_| names_everybody(channel))?;
        people.extend(channel.pending_recipients.iter().flatten().cloned());
        return Some(ChannelGroup::dm(
            host,
            id,
            people,
            channel.kind != "group_dm",
        ));
    };
    let scope = scope_id(community, in_force(channels, channel, community)?);
    Some(ChannelGroup::scope(host, id, community, scope))
}

/// Whether the host names everybody in the DM. Older servers left out those who have not accepted
/// yet in some answers, which then have no `pending_recipients` either; two people are all there
/// can be in a one-to-one DM.
pub(super) fn names_everybody(dm: &Channel) -> bool {
    dm.pending_recipients.is_some()
        || (dm.kind == "dm" && dm.recipients.as_ref().is_some_and(|r| r.len() == 2))
}

/// Keeps who is known to be in the DM if the host's news about it does not name everybody.
pub(super) fn keep_people(known: Option<&Channel>, news: &mut Channel) {
    if news.community_id.is_none()
        && !names_everybody(news)
        && let Some(known) = known.filter(|k| names_everybody(k))
    {
        news.recipients.clone_from(&known.recipients);
        news.pending_recipients
            .clone_from(&known.pending_recipients);
    }
}

/// Who can see the channel: whether it is private, and the scope of its group. A change of it is
/// news for the application.
pub(super) fn view_of(
    channels: &HashMap<String, Channel>,
    channel: &Channel,
) -> (bool, Option<B64>) {
    let community = channel.community_id.as_deref();
    let scope = community.and_then(|c| Some(scope_id(c, in_force(channels, channel, c)?)));
    (is_private(channels, channel), scope)
}

/// The group the host names for the channel.
pub(super) fn group_of(channel: &Channel) -> Option<B64> {
    channel.group_id.as_deref().and_then(B64::decode).map(B64)
}

/// The groups the channels have now. A community has older ones too, from before the
/// permissions of a channel changed; the host removes nobody from those.
pub(super) fn groups_in_use(channels: &HashMap<String, Channel>) -> BTreeSet<B64> {
    channels.values().filter_map(group_of).collect()
}

/// Whether the channel is hidden from `@everyone`: what the lock says. No lock for one whose
/// permissions make no sense.
pub(super) fn is_private(channels: &HashMap<String, Channel>, channel: &Channel) -> bool {
    let Some(community) = &channel.community_id else {
        return false;
    };
    in_force(channels, channel, community).is_some_and(|rules| {
        rules.iter().any(|(kind, id, allow, deny)| {
            *kind == "role"
                && id == community
                && deny & VIEW_CHANNEL != 0
                && allow & VIEW_CHANNEL == 0
        })
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const HOST: &str = "c.example";

    fn list(all: &[Value]) -> HashMap<String, Channel> {
        all.iter()
            .map(|v| serde_json::from_value::<Channel>(v.clone()).unwrap())
            .map(|c| (c.id.clone(), c))
            .collect()
    }

    fn hidden(deny: &str) -> Value {
        json!([{ "type": "role", "id": "c1", "allow": "0", "deny": deny }])
    }

    /// `#board` with its own overwrites, and `more` on top.
    fn board(more: &Value) -> Value {
        let mut c = json!({ "id": "board", "type": "text", "community_id": "c1",
            "overwrites": hidden("1") });
        c.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        c
    }

    fn scope(deny: u64) -> ChannelGroup {
        let rule = (deny != 0).then_some(("role", "c1", 0, deny));
        ChannelGroup::scope(HOST, "board", "c1", scope_id("c1", rule))
    }

    fn both(all: &[Value]) -> (Option<ChannelGroup>, bool) {
        let all = list(all);
        (
            expected_group(&all, HOST, "board"),
            is_private(&all, &all["board"]),
        )
    }

    #[test]
    fn the_group_and_the_lock_come_from_the_overwrites_in_force() {
        assert_eq!(both(&[board(&json!({}))]), (Some(scope(1)), true));
        assert_eq!(
            both(&[board(&json!({ "overwrites": [] }))]),
            (Some(scope(0)), false)
        );
        let category = |overwrites: Value| {
            json!({ "id": "cat", "type": "category", "community_id": "c1",
                "overwrites": overwrites })
        };
        let inherits = board(&json!({ "parent_id": "cat", "inherit_overwrites": true }));
        assert_eq!(
            both(&[inherits.clone(), category(json!([]))]),
            (Some(scope(0)), false)
        );
        assert_eq!(
            both(&[inherits.clone(), category(hidden("1"))]),
            (Some(scope(1)), true)
        );
        // Not inherited.
        let own = board(&json!({ "parent_id": "cat" }));
        assert_eq!(both(&[own, category(json!([]))]), (Some(scope(1)), true));
        // The category is not there.
        assert_eq!(both(&[inherits]), (Some(scope(1)), true));
    }

    /// H5: with the channel's own overwrites as they were, no other parent opens it.
    #[test]
    fn only_a_category_of_the_same_community_counts_as_a_parent() {
        let inherits = board(&json!({ "parent_id": "p", "inherit_overwrites": true }));
        for parent in [
            json!({ "id": "p", "type": "text", "community_id": "c1" }),
            json!({ "id": "p", "type": "category", "community_id": "c2" }),
            json!({ "id": "p", "type": "dm", "recipients": [] }),
        ] {
            let found = both(&[inherits.clone(), parent.clone()]);
            assert_eq!(found, (None, false), "{parent}");
        }
    }

    /// H5: bits that one reader takes for 1 and another for 0.
    #[test]
    fn bits_that_cannot_be_read_make_no_group() {
        for deny in ["0x1", "", "-1", "1.0", "99999999999999999999999"] {
            let found = both(&[board(&json!({ "overwrites": hidden(deny) }))]);
            assert_eq!(found, (None, false), "{deny}");
        }
    }

    /// H1: the group of a DM names the people in it.
    #[test]
    fn a_dm_group_is_for_its_people() {
        let dm = |kind: &str| {
            let all = list(&[
                json!({ "id": "d", "type": kind, "recipients": ["a@x", "b@x"],
                "pending_recipients": [] }),
            ]);
            expected_group(&all, HOST, "d").unwrap()
        };
        assert_eq!(dm("dm").participants.len(), 2);
        assert!(dm("dm").fixed);
        assert!(!dm("group_dm").fixed);
        let silent = list(&[json!({ "id": "d", "type": "dm" })]);
        assert_eq!(expected_group(&silent, HOST, "d"), None);
    }

    /// J5: older servers name only those who accepted after the DM's group was made, and in
    /// `ready`. That says nothing about the others.
    #[test]
    fn a_list_without_those_who_have_not_accepted_changes_nobody() {
        let dm = |kind: &str, more: Value| -> Channel {
            let mut c = json!({ "id": "d", "type": kind });
            c.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            serde_json::from_value(c).unwrap()
        };
        let people = |c: &Channel| {
            let all = HashMap::from([(c.id.clone(), c.clone())]);
            expected_group(&all, HOST, "d").map(|g| g.participants.len())
        };
        let full = dm(
            "group_dm",
            json!({ "recipients": ["a@x"], "pending_recipients": ["b@x", "c@x"] }),
        );
        assert_eq!(people(&full), Some(3));
        let mut short = dm("group_dm", json!({ "recipients": ["a@x"], "name": "new" }));
        assert_eq!(people(&short), None);
        keep_people(None, &mut short);
        assert_eq!(people(&short), None);
        keep_people(Some(&full), &mut short);
        assert_eq!(
            (people(&short), short.name.as_deref()),
            (Some(3), Some("new"))
        );
        // A full list counts, also a shorter one.
        let mut left = dm(
            "group_dm",
            json!({ "recipients": ["a@x", "b@x"], "pending_recipients": [] }),
        );
        keep_people(Some(&full), &mut left);
        assert_eq!(people(&left), Some(2));
        assert_eq!(
            people(&dm("dm", json!({ "recipients": ["a@x", "b@x"] }))),
            Some(2)
        );
        assert_eq!(people(&dm("dm", json!({ "recipients": ["a@x"] }))), None);
    }
}
