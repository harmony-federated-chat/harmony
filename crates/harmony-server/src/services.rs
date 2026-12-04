// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The services Harmony registers for its own actors.
//!
//! Core §7.2 makes an actor discoverable by a key-value entry in the home server's database. The
//! chat extension is a core feature of Harmony, so the home server makes that entry for the
//! actor when the account becomes active (core §6.5, the first ID-Cert): `harmony-chat` at
//! this server's public URL, as the primary provider. It does so once per actor
//! (`actors.services_defaulted`), so an actor who deletes it, or moves chat to another
//! provider (§7.3), is not registered again. Actors that were active before this existed get the
//! same at start-up, see [`apply_default_services`].

use harmony_core::services::ServiceUrl;

use crate::{AppState, repo::ServiceRepo};

/// The services registered by default: the chat extension.
const DEFAULT_SERVICES: [&str; 1] = [crate::chat::SERVICE];

/// Why registering the defaults failed.
#[derive(Debug)]
pub enum DefaultsError {
    /// The configured public URL is not a usable base URL.
    PublicUrl(String),
    /// The database failed.
    Db(sqlx::Error),
}

impl std::fmt::Display for DefaultsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicUrl(why) => write!(f, "the public URL is not a valid service URL: {why}"),
            Self::Db(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for DefaultsError {}

impl From<sqlx::Error> for DefaultsError {
    fn from(err: sqlx::Error) -> Self {
        Self::Db(err)
    }
}

fn base_url(state: &AppState) -> Result<ServiceUrl, DefaultsError> {
    state
        .config
        .public_url
        .parse()
        .map_err(|e: harmony_core::services::ServiceUrlError| {
            DefaultsError::PublicUrl(e.to_string())
        })
}

/// Registers the default services for one actor, if that was not done yet.
///
/// # Errors
///
/// A bad public URL or the database error.
pub async fn register_defaults(state: &AppState, localpart: &str) -> Result<bool, DefaultsError> {
    let url = base_url(state)?;
    let fid = format!("{localpart}@{}", state.config.domain);
    let defaults: Vec<(&str, &str)> = DEFAULT_SERVICES
        .iter()
        .map(|s| (*s, url.as_str()))
        .collect();
    Ok(ServiceRepo::new(state.pool.clone())
        .apply_defaults(localpart, &fid, &defaults)
        .await?)
}

/// Registers the default services for every active actor that has not got them yet. Run at
/// start-up, after the migrations.
///
/// # Errors
///
/// A bad public URL or the database error.
pub async fn apply_default_services(state: &AppState) -> Result<usize, DefaultsError> {
    let mut done = 0;
    for localpart in ServiceRepo::new(state.pool.clone())
        .actors_without_defaults()
        .await?
    {
        if register_defaults(state, &localpart).await? {
            done += 1;
        }
    }
    Ok(done)
}
