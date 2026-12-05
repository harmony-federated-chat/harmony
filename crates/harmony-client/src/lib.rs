// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Client library for polyproto home servers.

#[cfg(not(target_arch = "wasm32"))]
pub mod certs;
pub mod chat;
pub mod extensions;
pub mod federation;
pub mod gateway;
pub mod keybackup;
pub mod login;
pub mod migration;
pub mod personas;
pub mod seal;
pub mod services;
#[cfg(not(target_arch = "wasm32"))]
pub mod tls;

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
