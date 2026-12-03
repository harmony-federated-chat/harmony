// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Wire types of the witnessed login (core §6.1, §6.4, §6.6), shared by the
//! server and the client library.

use serde::{Deserialize, Serialize};

/// Header that carries the fresh ID token of the sensitive action flow
/// (core §6.6).
pub const SENSITIVE_SOLUTION_HEADER: &str = "X-P2-Sensitive-Solution";

/// The `type` of a sensitive action challenge body (core §6.6.1).
pub const SENSITIVE_ACTION_REQUIRED: &str = "sensitive_action_required";

/// Maximum accepted age of `auth_time` in seconds. Core §6.6.1 recommends 120.
pub const MAX_AUTH_AGE_SECS: u64 = 120;

/// Maximum length of `client_hint` in characters (core §6.4.1).
pub const CLIENT_HINT_MAX_CHARS: usize = 128;

/// Path of the authorization endpoint (public clients start the login here).
pub const AUTHORIZE_PATH: &str = "/.p2/core/v1/auth/authorize";

/// Path of the token endpoint.
pub const TOKEN_PATH: &str = "/.p2/core/v1/auth/token";

/// Path of the logout route (revokes the calling session).
pub const LOGOUT_PATH: &str = "/.p2/core/v1/auth/logout";

/// Path of the session collection: `GET` lists, `DELETE` revokes all,
/// `DELETE /{id}` revokes one.
pub const SESSIONS_PATH: &str = "/.p2/core/v1/sessions";

/// The `token_type` of an HSAT.
pub const TOKEN_TYPE: &str = "Bearer";

/// A session record as the home server reports it (core §6.4.1). Everything
/// in the spec's table except the token itself, plus the handle `id` that
/// clients use to revoke a session, because `session_id` is `null` while the
/// session is pending.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Server-assigned handle, used in `DELETE /sessions/{id}`.
    pub id: String,
    /// Session ID from the ID-Cert; `null` while pending.
    pub session_id: Option<String>,
    /// Serial of the bound ID-Cert; `null` while pending.
    pub id_cert_serial: Option<u64>,
    /// UNIX timestamp of session creation.
    pub issued_at: u64,
    /// UNIX timestamp of the last authenticated request.
    pub last_seen_at: u64,
    /// Human-readable client label, at most 128 characters.
    pub client_hint: Option<String>,
    /// Whether the one-time initial ID-Cert allowance has been consumed.
    pub initial_id_cert_issued: bool,
    /// Whether this is the session that made the request.
    #[serde(default)]
    pub current: bool,
    /// The actor's federation ID. Clients need it to build their ID-CSR; an addition of
    /// this server, older servers leave it out.
    #[serde(default)]
    pub fid: Option<String>,
}

/// The answer of `GET` on [`SESSIONS_PATH`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionList {
    /// The caller's active sessions.
    pub sessions: Vec<SessionRecord>,
}

/// The answer of `DELETE` on [`SESSIONS_PATH`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedCount {
    /// How many sessions were revoked.
    pub revoked: usize,
}

/// The answer of the token endpoint: the HSAT and its session record. The
/// client never sees `IdP` tokens (core §6.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    /// The HSAT.
    pub access_token: String,
    /// Always `Bearer`.
    pub token_type: String,
    /// The pending session record the HSAT belongs to.
    pub session: SessionRecord,
}

/// Body of the 401 answer of a sensitive route (core §6.6.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveChallenge {
    /// Always [`SENSITIVE_ACTION_REQUIRED`].
    #[serde(rename = "type")]
    pub kind: String,
    /// The challenge nonce to put in the `IdP` request.
    pub nonce: String,
    /// Maximum acceptable age of `auth_time`, in seconds.
    pub max_auth_age: u64,
}

impl SensitiveChallenge {
    /// Whether the nonce has the shape §6.6.1 demands: 32 to 64 printable
    /// ASCII characters, no space.
    #[must_use]
    pub fn nonce_is_valid(nonce: &str) -> bool {
        (32..=64).contains(&nonce.len()) && nonce.bytes().all(|b| (0x21..=0x7e).contains(&b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_json_shape() {
        let json = serde_json::json!({
            "type": "sensitive_action_required",
            "nonce": "n".repeat(43),
            "max_auth_age": 120
        });
        let challenge: SensitiveChallenge = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(challenge.kind, SENSITIVE_ACTION_REQUIRED);
        assert_eq!(serde_json::to_value(&challenge).unwrap(), json);
    }

    #[test]
    fn nonce_rules() {
        assert!(SensitiveChallenge::nonce_is_valid(&"a".repeat(32)));
        assert!(SensitiveChallenge::nonce_is_valid(&"a".repeat(64)));
        assert!(!SensitiveChallenge::nonce_is_valid(&"a".repeat(31)));
        assert!(!SensitiveChallenge::nonce_is_valid(&"a".repeat(65)));
        assert!(!SensitiveChallenge::nonce_is_valid(&format!(
            "{} {}",
            "a".repeat(20),
            "b".repeat(20)
        )));
    }

    #[test]
    fn session_record_current_defaults_false() {
        let record: SessionRecord = serde_json::from_value(serde_json::json!({
            "id": "x", "session_id": null, "id_cert_serial": null, "issued_at": 1,
            "last_seen_at": 2, "client_hint": null, "initial_id_cert_issued": false
        }))
        .unwrap();
        assert!(!record.current);
    }
}
