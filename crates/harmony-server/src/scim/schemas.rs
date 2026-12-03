// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The discovery documents: `ServiceProviderConfig`, `ResourceTypes` and
//! `Schemas` (RFC 7644 section 4, RFC 7643 sections 5 to 8).

use serde_json::{Value, json};

use super::resources::{GROUP_SCHEMA, USER_SCHEMA};

const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

#[allow(clippy::too_many_arguments)]
fn attribute(
    name: &str,
    kind: &str,
    multi: bool,
    required: bool,
    case_exact: bool,
    mutability: &str,
    uniqueness: &str,
    sub: Vec<Value>,
    description: &str,
) -> Value {
    let mut value = json!({
        "name": name, "type": kind, "multiValued": multi, "description": description,
        "required": required, "caseExact": case_exact, "mutability": mutability,
        "returned": "default", "uniqueness": uniqueness,
    });
    if !sub.is_empty() {
        value["subAttributes"] = Value::Array(sub);
    }
    value
}

fn simple(name: &str, kind: &str, required: bool, description: &str) -> Value {
    attribute(
        name,
        kind,
        false,
        required,
        false,
        "readWrite",
        "none",
        vec![],
        description,
    )
}

fn meta(location: &str, kind: &str, base: &str) -> Value {
    json!({"resourceType": kind, "location": format!("{base}{location}")})
}

/// The `ServiceProviderConfig` document.
#[must_use]
pub fn service_provider_config(base: &str, max_results: u32) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "documentationUri": "https://polyproto.org/docs/protocols/core#62-scim-provisioning-and-identity-mapping",
        "patch": {"supported": true},
        "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": true, "maxResults": max_results},
        "changePassword": {"supported": false},
        "sort": {"supported": false},
        "etag": {"supported": true},
        "authenticationSchemes": [{
            "type": "oauthbearertoken", "name": "Bearer token",
            "description": "A static bearer token shared with the identity provider",
            "specUri": "https://www.rfc-editor.org/rfc/rfc6750", "primary": true,
        }],
        "meta": meta("/ServiceProviderConfig", "ServiceProviderConfig", base),
    })
}

/// The two resource types, as `ResourceType` documents.
#[must_use]
pub fn resource_types(base: &str) -> Vec<Value> {
    vec![
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": "User", "name": "User", "endpoint": "/Users",
            "description": "An actor account", "schema": USER_SCHEMA,
            "meta": meta("/ResourceTypes/User", "ResourceType", base),
        }),
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": "Group", "name": "Group", "endpoint": "/Groups",
            "description": "A group of actors", "schema": GROUP_SCHEMA,
            "meta": meta("/ResourceTypes/Group", "ResourceType", base),
        }),
    ]
}

/// The supported subset of the User and Group schemas.
#[must_use]
pub fn schemas(base: &str) -> Vec<Value> {
    let user = json!({
        "id": USER_SCHEMA, "name": "User",
        "description": "An actor account. userName is the FID localpart (core 3.1 and 6.2).",
        "attributes": [
            attribute("userName", "string", false, true, false, "readWrite", "server", vec![],
                "The FID localpart, case-insensitive: 1 to 160 characters of a-z 0-9 . _ % + -"),
            attribute("externalId", "string", false, true, true, "readWrite", "server", vec![],
                "The stable subject identifier in the identity provider (core 6.2.1)"),
            attribute("name", "complex", false, false, false, "readWrite", "none", vec![
                simple("givenName", "string", false, "The given name"),
                simple("familyName", "string", false, "The family name"),
            ], "The components of the name"),
            simple("displayName", "string", false, "The name shown to people"),
            attribute("emails", "complex", true, false, false, "readWrite", "none", vec![
                simple("value", "string", true, "The address"),
                simple("type", "string", false, "A label such as work"),
                simple("primary", "boolean", false, "Whether this is the primary address"),
            ], "Email addresses"),
            simple("active", "boolean", false, "Whether the account may sign in"),
        ],
        "meta": meta(&format!("/Schemas/{USER_SCHEMA}"), "Schema", base),
    });
    let group = json!({
        "id": GROUP_SCHEMA, "name": "Group", "description": "A group of actors",
        "attributes": [
            simple("displayName", "string", true, "The group name"),
            attribute("externalId", "string", false, false, true, "readWrite", "server", vec![],
                "The identifier in the identity provider"),
            attribute("members", "complex", true, false, false, "readWrite", "none", vec![
                attribute("value", "string", false, true, true, "immutable", "none", vec![], "The SCIM id of a user"),
                attribute("$ref", "reference", false, false, true, "immutable", "none", vec![], "The URI of the user"),
                attribute("type", "string", false, false, false, "immutable", "none", vec![], "Always User"),
            ], "The members of the group"),
        ],
        "meta": meta(&format!("/Schemas/{GROUP_SCHEMA}"), "Schema", base),
    });
    vec![user, group]
}

/// A `ListResponse` over `items`.
#[must_use]
pub fn list(items: &[Value]) -> Value {
    json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": items.len(),
        "startIndex": 1,
        "itemsPerPage": items.len(),
        "Resources": items,
    })
}
