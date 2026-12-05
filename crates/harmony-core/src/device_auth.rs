// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Automated actor keys (core §6.9) and the device authorization flow (§6.10): paths, wire
//! types and the code formats, shared by the server and the client library.
//!
//! The spec leaves the routes of §6.9 open; Harmony's choices are in `docs/spec-notes.md`.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand_core::RngCore;
use serde::{Deserialize, Serialize};

/// Path where an automated actor trades its key for a session token.
pub const BOT_TOKEN_PATH: &str = "/.p2/core/v1/bot/token";

/// Path where a constrained device starts the device flow.
pub const DEVICE_AUTHORIZE_PATH: &str = "/.p2/core/v1/device/authorize";

/// Path where the device polls for its session token.
pub const DEVICE_TOKEN_PATH: &str = "/.p2/core/v1/device/token";

/// Path where a signed-in device looks up a user code before approving it.
pub const DEVICE_PREVIEW_PATH: &str = "/.p2/core/v1/device/preview";

/// Path where a signed-in device approves a user code (a sensitive action).
pub const DEVICE_APPROVE_PATH: &str = "/.p2/core/v1/device/approve";

/// Path where a signed-in device denies a user code.
pub const DEVICE_DENY_PATH: &str = "/.p2/core/v1/device/deny";

/// Prefix of an automated actor's API key, so that leaked keys are recognisable.
pub const BOT_KEY_PREFIX: &str = "bsat_";

/// The characters of a user code: no vowels (no words), no `0/O`, `1/I/L` look-alikes.
pub const USER_CODE_ALPHABET: &str = "BCDFGHJKMNPQRSTVWXZ2346789";

/// Characters in a user code, not counting the dash.
pub const USER_CODE_LEN: usize = 8;

/// A new API key: the prefix and 32 random bytes in URL-safe base64.
#[must_use]
pub fn generate_bot_key(rng: &mut impl RngCore) -> String {
    let mut bytes = [0u8; 32];
    rng.fill_bytes(&mut bytes);
    format!("{BOT_KEY_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Whether `token` looks like an API key.
#[must_use]
pub fn is_bot_key(token: &str) -> bool {
    token.starts_with(BOT_KEY_PREFIX)
}

/// A random user code, shown as `XXXX-XXXX`.
#[must_use]
pub fn generate_user_code(rng: &mut impl RngCore) -> String {
    let alphabet = USER_CODE_ALPHABET.as_bytes();
    // The largest multiple of the alphabet size below 256, so every character is equally likely.
    let limit = 256 - (256 % alphabet.len());
    let mut code = String::with_capacity(USER_CODE_LEN + 1);
    while code.len() < USER_CODE_LEN + 1 {
        let mut byte = [0u8; 1];
        rng.fill_bytes(&mut byte);
        if usize::from(byte[0]) >= limit {
            continue;
        }
        if code.len() == 4 {
            code.push('-');
        }
        code.push(char::from(alphabet[usize::from(byte[0]) % alphabet.len()]));
    }
    code
}

/// The canonical `XXXX-XXXX` form of a typed user code (case, spaces and the dash do not
/// matter), or `None` if it cannot be a user code.
#[must_use]
pub fn normalize_user_code(input: &str) -> Option<String> {
    let chars: Vec<char> = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if chars.len() != USER_CODE_LEN || !chars.iter().all(|c| USER_CODE_ALPHABET.contains(*c)) {
        return None;
    }
    let (first, second) = chars.split_at(4);
    Some(format!(
        "{}-{}",
        first.iter().collect::<String>(),
        second.iter().collect::<String>()
    ))
}

/// What the device flow's polling answers while there is no token yet (core §6.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    /// The user has not approved yet.
    AuthorizationPending,
    /// The device polls too fast; it must add 5 seconds to its interval.
    SlowDown,
    /// The device code expired; the flow starts again.
    ExpiredToken,
    /// The user denied the request.
    AccessDenied,
}

impl DeviceError {
    /// The value of the `error` field.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizationPending => "authorization_pending",
            Self::SlowDown => "slow_down",
            Self::ExpiredToken => "expired_token",
            Self::AccessDenied => "access_denied",
        }
    }

    /// The error named by `name`, if it is one.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        [
            Self::AuthorizationPending,
            Self::SlowDown,
            Self::ExpiredToken,
            Self::AccessDenied,
        ]
        .into_iter()
        .find(|e| e.as_str() == name)
    }
}

/// Body of a device polling answer that is not a token: HTTP 400 with `{ "error": ... }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceErrorBody {
    /// A [`DeviceError`] name.
    pub error: String,
}

/// Body of `POST /device/authorize`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAuthorizeRequest {
    /// What the new device is, shown to the person who approves it (at most 128 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_hint: Option<String>,
}

/// The answer of `POST /device/authorize`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAuthorizeResponse {
    /// The secret the device polls with. Single use.
    pub device_code: String,
    /// What the person types or scans on a signed-in device (`XXXX-XXXX`).
    pub user_code: String,
    /// A page that tells the person what to do with the code.
    pub verification_uri: String,
    /// The same page with the code filled in; the app shows it as a QR code.
    pub verification_uri_complete: String,
    /// Seconds until the codes expire.
    pub expires_in: u64,
    /// Seconds between polls.
    pub interval: u64,
}

/// Body of `POST /device/token`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTokenRequest {
    /// The device code.
    pub device_code: String,
}

/// Body of the approve, preview and deny routes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserCodeRequest {
    /// The code as typed.
    pub user_code: String,
}

/// What a pending user code is for, before it is approved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePreview {
    /// The label the new device gave itself.
    pub client_hint: Option<String>,
    /// Seconds left to approve.
    pub expires_in: u64,
}
