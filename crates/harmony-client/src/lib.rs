// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Client library for polyproto home servers.

pub mod address;
#[macro_use]
mod path;
pub mod certs;
pub mod chat;
mod discovery;
pub mod extensions;
pub mod federation;
pub mod gateway;
pub mod keybackup;
pub mod login;
pub mod migration;
pub mod personas;
mod rt;
pub mod seal;
pub mod services;
/// SFrame (harmony-voice §6), re-exported for media engines outside this repository (the
/// desktop's), which get the harmony crates through this one.
pub use harmony_sframe as sframe;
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
