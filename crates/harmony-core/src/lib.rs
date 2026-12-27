// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Protocol types for polyproto (core v1.0-beta.16), without any I/O.

pub mod auth;
pub mod canonical_json;
pub mod certs;
pub mod challenge;
pub mod continuity;
pub mod device_auth;
pub mod dn;
mod encoding;
pub mod extension;
pub mod fid;
pub mod gateway;
pub mod keys;
pub mod message;
pub mod migration;
pub mod namespace;
pub mod persona;
pub mod pkce;
pub mod profile;
pub mod services;
pub mod session_id;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

/// The crate version, as set in `Cargo.toml`.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_matches_package() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
