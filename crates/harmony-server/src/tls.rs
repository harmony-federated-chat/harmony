// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The process-wide TLS provider for outbound HTTPS (federation, OIDC).
//!
//! rustls runs on aws-lc-rs, which offers the hybrid post-quantum key
//! exchange `X25519MLKEM768` first and falls back to X25519 for peers that do
//! not know it. `reqwest` is built without a provider of its own, so every
//! client must be made after [`install_crypto_provider`] (or through
//! [`client`]).

/// Installs aws-lc-rs as the rustls provider of the process. Safe to call any
/// number of times; if another provider was installed first, that one stays.
pub fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// A plain `reqwest` client with the provider installed.
#[must_use]
pub fn client() -> reqwest::Client {
    install_crypto_provider();
    reqwest::Client::new()
}
