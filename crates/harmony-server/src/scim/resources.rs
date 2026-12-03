// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Mapping between SCIM JSON (RFC 7643) and stored actors and groups.

use harmony_core::fid::Fid;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::error::ScimError;
use crate::repo::{Actor, ActorData, Email, Group, GroupData};

/// The User schema URN.
pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
/// The Group schema URN.
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";

/// The weak `ETag` for a version.
#[must_use]
pub fn etag(version: i64) -> String {
    format!("W/\"{version}\"")
}

/// Drops the fraction of a `YYYY-MM-DDTHH:MM:SS.mmmZ` timestamp. Pocket ID stores whole seconds and
/// skips an update whose own timestamp is before the provider's `lastModified`, so a millisecond
/// value would hide a change made in the same second the resource was created.
fn whole_seconds(timestamp: &str) -> String {
    match timestamp.split_once('.') {
        Some((seconds, _)) => format!("{seconds}Z"),
        None => timestamp.to_owned(),
    }
}

fn meta(kind: &str, base: &str, id: Uuid, created: &str, modified: &str, version: i64) -> Value {
    json!({
        "resourceType": kind,
        "created": created,
        "lastModified": whole_seconds(modified),
        "location": format!("{base}/{kind}s/{id}"),
        "version": etag(version),
    })
}

/// The SCIM representation of an actor.
#[must_use]
pub fn user_to_json(actor: &Actor, base: &str) -> Value {
    let mut user = Map::new();
    user.insert("schemas".into(), json!([USER_SCHEMA]));
    user.insert("id".into(), actor.id.to_string().into());
    user.insert("externalId".into(), actor.external_id.clone().into());
    user.insert("userName".into(), actor.user_name.clone().into());
    if actor.given_name.is_some() || actor.family_name.is_some() {
        let mut name = Map::new();
        if let Some(given) = &actor.given_name {
            name.insert("givenName".into(), given.clone().into());
        }
        if let Some(family) = &actor.family_name {
            name.insert("familyName".into(), family.clone().into());
        }
        user.insert("name".into(), Value::Object(name));
    }
    if let Some(display) = &actor.display_name {
        user.insert("displayName".into(), display.clone().into());
    }
    if !actor.emails.is_empty() {
        user.insert(
            "emails".into(),
            serde_json::to_value(&actor.emails).unwrap_or_default(),
        );
    }
    user.insert("active".into(), actor.active.into());
    user.insert(
        "meta".into(),
        meta(
            "User",
            base,
            actor.id,
            &actor.created_at,
            &actor.updated_at,
            actor.version,
        ),
    );
    Value::Object(user)
}

/// The SCIM representation of a group.
#[must_use]
pub fn group_to_json(group: &Group, base: &str) -> Value {
    let members: Vec<Value> = group
        .members
        .iter()
        .map(|id| json!({"value": id.to_string(), "$ref": format!("{base}/Users/{id}"), "type": "User"}))
        .collect();
    let mut value = json!({
        "schemas": [GROUP_SCHEMA],
        "id": group.id.to_string(),
        "displayName": group.display_name,
        "members": members,
        "meta": meta("Group", base, group.id, &group.created_at, &group.updated_at, group.version),
    });
    if let Some(external) = &group.external_id {
        value["externalId"] = external.clone().into();
    }
    value
}

fn invalid(detail: impl Into<String>) -> ScimError {
    ScimError::bad("invalidValue", detail)
}

fn optional_string(object: &Map<String, Value>, key: &str) -> Result<Option<String>, ScimError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(invalid(format!("{key} must be a string"))),
    }
}

fn require_schema(object: &Map<String, Value>, schema: &str) -> Result<(), ScimError> {
    match object.get("schemas") {
        Some(Value::Array(list))
            if list
                .iter()
                .any(|s| s.as_str().is_some_and(|s| s.eq_ignore_ascii_case(schema))) =>
        {
            Ok(())
        }
        _ => Err(invalid(format!("schemas must include {schema}"))),
    }
}

/// Maps a SCIM `userName` to an FID localpart (core 6.2 and 3.1). The name is
/// case-insensitive and validated with the FID rules of `harmony-core`.
///
/// # Errors
///
/// `invalidValue` if the name cannot be a localpart.
pub fn localpart_for(user_name: &str, domain: &str) -> Result<String, ScimError> {
    if user_name.contains('@') {
        return Err(invalid("userName must not contain '@'"));
    }
    Fid::try_from(format!("{user_name}@{domain}").as_str())
        .map(|fid| fid.local_name().to_owned())
        .map_err(|err| invalid(format!("userName is not a valid FID localpart: {err}")))
}

/// Reads a full SCIM User (as sent by POST and PUT, or built by PATCH).
///
/// # Errors
///
/// `invalidValue` for missing or malformed attributes.
pub fn user_from_json(value: &Value, domain: &str) -> Result<ActorData, ScimError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid("the body must be a JSON object"))?;
    require_schema(object, USER_SCHEMA)?;
    let user_name = optional_string(object, "userName")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("userName is required"))?;
    let localpart = localpart_for(&user_name, domain)?;
    // Core 6.2.1: the provisioning client MUST set externalId.
    let external_id = optional_string(object, "externalId")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("externalId is required (core 6.2.1)"))?;
    let (mut given_name, mut family_name) = (None, None);
    match object.get("name") {
        None | Some(Value::Null) => {}
        Some(Value::Object(name)) => {
            given_name = optional_string(name, "givenName")?;
            family_name = optional_string(name, "familyName")?;
        }
        Some(_) => return Err(invalid("name must be an object")),
    }
    let active = match object.get("active") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => true,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => false,
        Some(_) => return Err(invalid("active must be a boolean")),
    };
    let mut emails = Vec::new();
    match object.get("emails") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for item in list {
                let item = item
                    .as_object()
                    .ok_or_else(|| invalid("emails entries must be objects"))?;
                let email = optional_string(item, "value")?
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| invalid("emails.value is required"))?;
                emails.push(Email {
                    value: email,
                    kind: optional_string(item, "type")?,
                    primary: matches!(item.get("primary"), Some(Value::Bool(true))),
                });
            }
        }
        Some(_) => return Err(invalid("emails must be an array")),
    }
    Ok(ActorData {
        external_id,
        user_name,
        localpart,
        display_name: optional_string(object, "displayName")?,
        given_name,
        family_name,
        emails,
        active,
    })
}

/// Reads a full SCIM Group. Member IDs are returned unchecked.
///
/// # Errors
///
/// `invalidValue` for missing or malformed attributes.
pub fn group_from_json(value: &Value) -> Result<GroupData, ScimError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid("the body must be a JSON object"))?;
    require_schema(object, GROUP_SCHEMA)?;
    let display_name = optional_string(object, "displayName")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("displayName is required"))?;
    let mut members = Vec::new();
    match object.get("members") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for item in list {
                let id = item
                    .get("value")
                    .and_then(Value::as_str)
                    .and_then(|s| Uuid::parse_str(s).ok())
                    .ok_or_else(|| invalid("members.value must be a user id"))?;
                if !members.contains(&id) {
                    members.push(id);
                }
            }
        }
        Some(_) => return Err(invalid("members must be an array")),
    }
    Ok(GroupData {
        external_id: optional_string(object, "externalId")?.filter(|s| !s.is_empty()),
        display_name,
        members,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(extra: &Value) -> Value {
        let mut base =
            json!({"schemas": [USER_SCHEMA], "userName": "Alice", "externalId": "sub-1"});
        for (k, v) in extra.as_object().unwrap() {
            base[k] = v.clone();
        }
        base
    }

    #[test]
    fn user_name_maps_to_a_lowercase_localpart() {
        let data = user_from_json(&user(&json!({})), "example.org").unwrap();
        assert_eq!(data.localpart, "alice");
        assert_eq!(data.user_name, "Alice");
        assert!(data.active);
    }

    #[test]
    fn invalid_localparts_are_rejected() {
        for bad in ["a b", "a@b", "ü", "", &"x".repeat(161)] {
            let err = user_from_json(&user(&json!({"userName": bad})), "example.org").unwrap_err();
            assert_eq!(err.scim_type, Some("invalidValue"), "{bad:?}");
        }
        assert!(localpart_for("a.b_c%d+e-f", "example.org").is_ok());
    }

    #[test]
    fn external_id_and_schema_are_required() {
        let mut no_ext = user(&json!({}));
        no_ext.as_object_mut().unwrap().remove("externalId");
        assert!(user_from_json(&no_ext, "example.org").is_err());
        let mut no_schema = user(&json!({}));
        no_schema["schemas"] = json!(["urn:other"]);
        assert!(user_from_json(&no_schema, "example.org").is_err());
    }

    #[test]
    fn reads_name_emails_and_string_booleans() {
        let data = user_from_json(
            &user(&json!({
                "name": {"givenName": "A", "familyName": "B"},
                "displayName": "A B",
                "active": "False",
                "emails": [{"value": "a@example.org", "primary": true}],
            })),
            "example.org",
        )
        .unwrap();
        assert_eq!(data.given_name.as_deref(), Some("A"));
        assert_eq!(data.family_name.as_deref(), Some("B"));
        assert!(!data.active);
        assert_eq!(data.emails[0].value, "a@example.org");
        assert!(data.emails[0].primary);
    }

    #[test]
    fn group_members_must_be_user_ids() {
        let id = Uuid::new_v4();
        let ok = group_from_json(&json!({
            "schemas": [GROUP_SCHEMA], "displayName": "g",
            "members": [{"value": id.to_string()}, {"value": id.to_string()}],
        }))
        .unwrap();
        assert_eq!(ok.members, vec![id]);
        assert!(
            group_from_json(&json!({
                "schemas": [GROUP_SCHEMA], "displayName": "g", "members": [{"value": "nope"}],
            }))
            .is_err()
        );
    }
}
