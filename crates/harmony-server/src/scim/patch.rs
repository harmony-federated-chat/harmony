// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! SCIM PATCH (RFC 7644 section 3.5.2) over the JSON form of a resource. The
//! caller converts the stored resource to JSON, applies the operations and
//! validates the result like a PUT body.

use serde_json::{Map, Value};

use super::{error::ScimError, filter::Filter};

/// The `PatchOp` message schema.
pub const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

#[derive(Debug, PartialEq)]
struct Path {
    attr: String,
    filter: Option<String>,
    sub: Option<String>,
}

fn invalid_path(detail: impl Into<String>) -> ScimError {
    ScimError::bad("invalidPath", detail)
}

fn parse_path(path: &str) -> Result<Path, ScimError> {
    // Drop a schema URN prefix: everything up to the last ':' before any '['.
    let head_end = path.find('[').unwrap_or(path.len());
    let start = path[..head_end].rfind(':').map_or(0, |i| i + 1);
    let path = &path[start..];
    let (attr, rest) = match path.find('[') {
        Some(open) => (&path[..open], Some(&path[open..])),
        None => match path.split_once('.') {
            Some((attr, sub)) => {
                return Ok(Path {
                    attr: attr.to_owned(),
                    filter: None,
                    sub: Some(sub.to_owned()),
                });
            }
            None => (path, None),
        },
    };
    if attr.is_empty() {
        return Err(invalid_path("empty attribute in path"));
    }
    let Some(rest) = rest else {
        return Ok(Path {
            attr: attr.to_owned(),
            filter: None,
            sub: None,
        });
    };
    // `[filter]` optionally followed by `.sub`. The filter may hold quoted
    // brackets, so find the closing one outside quotes.
    let mut in_quotes = false;
    let mut escaped = false;
    let mut close = None;
    for (i, c) in rest.char_indices().skip(1) {
        match c {
            _ if escaped => escaped = false,
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ']' if !in_quotes => {
                close = Some(i);
                break;
            }
            _ => {}
        }
    }
    let close = close.ok_or_else(|| invalid_path("unterminated filter in path"))?;
    let filter = rest[1..close].to_owned();
    let tail = &rest[close + 1..];
    let sub = match tail {
        "" => None,
        t if t.starts_with('.') && t.len() > 1 => Some(t[1..].to_owned()),
        _ => return Err(invalid_path("unexpected text after the path filter")),
    };
    Ok(Path {
        attr: attr.to_owned(),
        filter: Some(filter),
        sub,
    })
}

fn canonical<'a>(known: &'a [&str], name: &'a str) -> Result<&'a str, ScimError> {
    known
        .iter()
        .find(|k| k.eq_ignore_ascii_case(name))
        .copied()
        .ok_or_else(|| invalid_path(format!("unknown attribute {name:?}")))
}

fn key_of(object: &Map<String, Value>, name: &str) -> String {
    object
        .keys()
        .find(|k| k.eq_ignore_ascii_case(name))
        .cloned()
        .unwrap_or_else(|| name.to_owned())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Add,
    Replace,
    Remove,
}

fn merge_value(slot: &mut Value, value: Value, kind: Kind) {
    match (kind, slot.is_array(), slot.is_object(), &value) {
        (Kind::Add, true, _, Value::Array(items)) => {
            slot.as_array_mut()
                .expect("checked")
                .extend(items.iter().cloned());
        }
        (Kind::Add, true, _, _) => slot.as_array_mut().expect("checked").push(value),
        (Kind::Add, _, true, Value::Object(new)) => {
            let target = slot.as_object_mut().expect("checked");
            for (k, v) in new {
                let key = key_of(target, k);
                target.insert(key, v.clone());
            }
        }
        _ => *slot = value,
    }
}

fn apply_filtered(
    resource: &mut Map<String, Value>,
    kind: Kind,
    key: &str,
    filter: &str,
    sub: Option<&str>,
    value: Option<Value>,
) -> Result<(), ScimError> {
    let filter =
        Filter::parse(filter).map_err(|e| ScimError::bad("invalidFilter", e.to_string()))?;
    let list = resource
        .get_mut(key)
        .and_then(Value::as_array_mut)
        .ok_or_else(|| ScimError::bad("noTarget", "the attribute has no matching values"))?;
    let matching: Vec<usize> = (0..list.len())
        .filter(|&i| filter.matches(&list[i]))
        .collect();
    if matching.is_empty() {
        return Err(ScimError::bad(
            "noTarget",
            "no value matches the path filter",
        ));
    }
    if kind == Kind::Remove {
        match sub {
            None => {
                for i in matching.into_iter().rev() {
                    list.remove(i);
                }
            }
            Some(sub) => {
                for i in matching {
                    if let Some(object) = list[i].as_object_mut() {
                        let sub_key = key_of(object, sub);
                        object.remove(&sub_key);
                    }
                }
            }
        }
        return Ok(());
    }
    let value =
        value.ok_or_else(|| ScimError::bad("invalidValue", "the operation needs a value"))?;
    for i in matching {
        match sub {
            Some(sub) => {
                if let Some(object) = list[i].as_object_mut() {
                    let sub_key = key_of(object, sub);
                    object.insert(sub_key, value.clone());
                }
            }
            None => list[i] = value.clone(),
        }
    }
    Ok(())
}

fn apply_one(
    resource: &mut Map<String, Value>,
    kind: Kind,
    path: &str,
    value: Option<Value>,
    known: &[&str],
) -> Result<(), ScimError> {
    let path = parse_path(path)?;
    let attr = canonical(known, &path.attr)?.to_owned();
    let key = key_of(resource, &attr);
    let need_value = || {
        value
            .clone()
            .ok_or_else(|| ScimError::bad("invalidValue", "the operation needs a value"))
    };
    if let Some(filter) = &path.filter {
        return apply_filtered(resource, kind, &key, filter, path.sub.as_deref(), value);
    }
    if let Some(sub) = &path.sub {
        if kind == Kind::Remove {
            if let Some(object) = resource.get_mut(&key).and_then(Value::as_object_mut) {
                let sub_key = key_of(object, sub);
                object.remove(&sub_key);
            }
        } else {
            let value = need_value()?;
            let slot = resource
                .entry(key)
                .or_insert_with(|| Value::Object(Map::new()));
            let Some(object) = slot.as_object_mut() else {
                return Err(invalid_path("the attribute has no sub-attributes"));
            };
            let sub_key = key_of(object, sub);
            object.insert(sub_key, value);
        }
        return Ok(());
    }
    if kind == Kind::Remove {
        if let Some(value) = value.filter(|_| attr.eq_ignore_ascii_case("members")) {
            // Group members may be removed by value, as Okta and Entra send it.
            let ids: Vec<String> = value
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|m| m.get("value").and_then(Value::as_str).map(str::to_owned))
                .collect();
            if let Some(list) = resource.get_mut(&key).and_then(Value::as_array_mut) {
                list.retain(|m| {
                    !m.get("value")
                        .and_then(Value::as_str)
                        .is_some_and(|v| ids.iter().any(|i| i.eq_ignore_ascii_case(v)))
                });
            }
        } else {
            resource.remove(&key);
        }
    } else {
        let value = need_value()?;
        match resource.get_mut(&key) {
            Some(slot) => merge_value(slot, value, kind),
            None => {
                resource.insert(key, value);
            }
        }
    }
    Ok(())
}

/// Applies the `Operations` of a `PatchOp` message to `resource`.
///
/// `known` lists the canonical names of the attributes a PATCH may touch.
///
/// # Errors
///
/// A SCIM error (`invalidSyntax`, `invalidPath`, `noTarget`, `invalidValue` or
/// `invalidFilter`) if the message or an operation is malformed.
pub fn apply(resource: &mut Value, message: &Value, known: &[&str]) -> Result<(), ScimError> {
    let schema_ok = message
        .get("schemas")
        .and_then(Value::as_array)
        .is_some_and(|s| s.iter().any(|s| s.as_str() == Some(PATCH_SCHEMA)));
    if !schema_ok {
        return Err(ScimError::bad(
            "invalidSyntax",
            format!("schemas must include {PATCH_SCHEMA}"),
        ));
    }
    let operations = message
        .get("Operations")
        .and_then(Value::as_array)
        .filter(|ops| !ops.is_empty())
        .ok_or_else(|| ScimError::bad("invalidSyntax", "Operations must be a non-empty array"))?;
    let object = resource
        .as_object_mut()
        .ok_or_else(|| ScimError::bad("invalidSyntax", "the resource is not an object"))?;
    for operation in operations {
        let kind = match operation
            .get("op")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
        {
            Some(op) if op == "add" => Kind::Add,
            Some(op) if op == "replace" => Kind::Replace,
            Some(op) if op == "remove" => Kind::Remove,
            _ => {
                return Err(ScimError::bad(
                    "invalidSyntax",
                    "op must be add, remove or replace",
                ));
            }
        };
        let value = operation.get("value").cloned();
        let path = operation
            .get("path")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty());
        if let Some(path) = path {
            apply_one(object, kind, path, value, known)?;
        } else {
            if kind == Kind::Remove {
                return Err(ScimError::bad("noTarget", "remove needs a path"));
            }
            let Some(Value::Object(values)) = value else {
                return Err(ScimError::bad(
                    "invalidValue",
                    "without a path the value must be an object",
                ));
            };
            for (key, value) in values {
                apply_one(object, kind, &key, Some(value), known)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const USER: &[&str] = &[
        "userName",
        "externalId",
        "name",
        "displayName",
        "emails",
        "active",
    ];
    const GROUP: &[&str] = &["displayName", "externalId", "members"];

    fn patch(resource: &mut Value, ops: &Value, known: &[&str]) -> Result<(), ScimError> {
        apply(
            resource,
            &json!({"schemas": [PATCH_SCHEMA], "Operations": ops}),
            known,
        )
    }

    fn base() -> Value {
        json!({
            "userName": "a", "externalId": "x", "active": true,
            "name": {"givenName": "G"},
            "emails": [{"value": "w@e.org", "type": "work", "primary": true},
                       {"value": "h@e.org", "type": "home"}],
        })
    }

    #[test]
    fn parses_paths() {
        let p = parse_path("urn:ietf:params:scim:schemas:core:2.0:User:userName").unwrap();
        assert_eq!(
            p,
            Path {
                attr: "userName".into(),
                filter: None,
                sub: None
            }
        );
        let p = parse_path("name.givenName").unwrap();
        assert_eq!(p.sub.as_deref(), Some("givenName"));
        let p = parse_path(r#"emails[type eq "w]ork"].value"#).unwrap();
        assert_eq!(p.filter.as_deref(), Some(r#"type eq "w]ork""#));
        assert_eq!(p.sub.as_deref(), Some("value"));
        assert!(parse_path("emails[type eq").is_err());
        assert!(parse_path("emails[a eq 1]x").is_err());
    }

    #[test]
    fn replace_and_add_simple_attributes() {
        let mut r = base();
        patch(
            &mut r,
            &json!([{"op": "Replace", "path": "active", "value": false},
                               {"op": "add", "path": "displayName", "value": "D"}]),
            USER,
        )
        .unwrap();
        assert_eq!(r["active"], false);
        assert_eq!(r["displayName"], "D");
    }

    #[test]
    fn no_path_merges_an_object_and_handles_dotted_keys() {
        let mut r = base();
        patch(&mut r, &json!([{"op": "replace", "value":
            {"userName": "b", "name.familyName": "F", "emails[type eq \"home\"].value": "n@e.org"}}]), USER)
            .unwrap();
        assert_eq!(r["userName"], "b");
        assert_eq!(r["name"]["familyName"], "F");
        assert_eq!(r["emails"][1]["value"], "n@e.org");
    }

    #[test]
    fn add_appends_to_multi_valued_attributes_and_replace_overwrites() {
        let mut r = base();
        patch(
            &mut r,
            &json!([{"op": "add", "path": "emails", "value": [{"value": "z@e.org"}]}]),
            USER,
        )
        .unwrap();
        assert_eq!(r["emails"].as_array().unwrap().len(), 3);
        patch(
            &mut r,
            &json!([{"op": "replace", "path": "emails", "value": [{"value": "only@e.org"}]}]),
            USER,
        )
        .unwrap();
        assert_eq!(r["emails"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn remove_by_filter_and_attribute() {
        let mut r = base();
        patch(
            &mut r,
            &json!([{"op": "remove", "path": "emails[type eq \"home\"]"},
                               {"op": "remove", "path": "name.givenName"}]),
            USER,
        )
        .unwrap();
        assert_eq!(r["emails"].as_array().unwrap().len(), 1);
        assert!(r["name"].get("givenName").is_none());
        patch(&mut r, &json!([{"op": "remove", "path": "emails"}]), USER).unwrap();
        assert!(r.get("emails").is_none());
    }

    #[test]
    fn filter_without_match_is_no_target() {
        let mut r = base();
        let err = patch(
            &mut r,
            &json!([{"op": "replace", "path": "emails[type eq \"x\"].value", "value": "a"}]),
            USER,
        )
        .unwrap_err();
        assert_eq!(err.scim_type, Some("noTarget"));
    }

    #[test]
    fn group_members_add_and_remove() {
        let mut g = json!({"displayName": "g", "members": [{"value": "1"}]});
        patch(
            &mut g,
            &json!([{"op": "add", "path": "members", "value": [{"value": "2"}]}]),
            GROUP,
        )
        .unwrap();
        assert_eq!(g["members"].as_array().unwrap().len(), 2);
        patch(
            &mut g,
            &json!([{"op": "remove", "path": "members[value eq \"1\"]"}]),
            GROUP,
        )
        .unwrap();
        assert_eq!(g["members"], json!([{"value": "2"}]));
        patch(
            &mut g,
            &json!([{"op": "remove", "path": "members", "value": [{"value": "2"}]}]),
            GROUP,
        )
        .unwrap();
        assert_eq!(g["members"], json!([]));
    }

    #[test]
    fn malformed_messages_are_rejected() {
        let mut r = base();
        assert!(apply(&mut r, &json!({"Operations": []}), USER).is_err());
        assert!(patch(&mut r, &json!([]), USER).is_err());
        assert!(patch(&mut r, &json!([{"op": "move", "path": "active"}]), USER).is_err());
        assert!(
            patch(
                &mut r,
                &json!([{"op": "replace", "path": "password", "value": "x"}]),
                USER
            )
            .is_err()
        );
        assert!(patch(&mut r, &json!([{"op": "remove"}]), USER).is_err());
        assert!(patch(&mut r, &json!([{"op": "replace", "path": "active"}]), USER).is_err());
    }
}
