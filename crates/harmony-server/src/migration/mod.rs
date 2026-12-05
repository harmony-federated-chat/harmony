// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Migrations (core §12): what the server needs from whoever stores an actor's messages.
//!
//! Core defines no messages; extensions do. An extension that stores messages (chat) implements
//! [`MigrationHooks`] and registers it with [`Migration::register`], the same pattern as the
//! gateway's `ServiceHooks`. The built-in [`MessageStore`] holds what actors import (§12.5) and
//! what other code hands to [`MessageRepo::insert`]. The routes in `routes::migration` do the
//! protocol (grants, key trials, limits, checks) and call the hooks for the data.

mod store;

use std::sync::{Arc, PoisonError, RwLock};

use harmony_core::{
    certs::IdCert,
    fid::Fid,
    migration::{MessageBatch, ResigningKey},
};
use serde_json::Value;

use crate::{error::ApiError, gateway::BoxFuture};
pub use store::{MessageRepo, MessageStore};

/// A stored message that is yet to be re-signed or is exported.
#[derive(Debug, Clone)]
pub struct StoredMessage {
    /// The message's identifier.
    pub id: String,
    /// The certificate that signed it.
    pub cert: IdCert,
    /// Unpadded base64url signature.
    pub signature: String,
    /// The full content.
    pub content: Value,
}

/// A message the new actor re-signed, already checked by the server (signature valid, the
/// certificate valid and allowed, only ownership fields changed).
#[derive(Debug, Clone)]
pub struct ResignedMessage {
    /// The identifier of the message it replaces.
    pub id: String,
    /// The certificate of the new signature.
    pub cert: IdCert,
    /// The new signature.
    pub signature: String,
    /// The new content.
    pub content: Value,
}

/// What an import did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Imported {
    /// Messages stored.
    pub imported: usize,
    /// Identifiers that were skipped: already present, or not storable here.
    pub skipped: Vec<String>,
}

/// What an extension does for migrations. Every method has a harmless default.
pub trait MigrationHooks: Send + Sync + 'static {
    /// The certificates that signed messages of `owner` that can still be re-signed, narrowed
    /// to `only` (serials) when it is not empty. These are the "keys to verify" of §12.3.
    fn signing_certs<'a>(
        &'a self,
        _owner: &'a Fid,
        _only: &'a [u64],
    ) -> BoxFuture<'a, Result<Vec<IdCert>, ApiError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Up to `limit` messages of `owner` not re-signed yet, signed with a certificate in
    /// `only` (any when empty).
    fn pending<'a>(
        &'a self,
        _owner: &'a Fid,
        _only: &'a [u64],
        _limit: usize,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, ApiError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// The not yet re-signed messages of `owner` with these identifiers; unknown ones are
    /// left out.
    fn originals<'a>(
        &'a self,
        _owner: &'a Fid,
        _ids: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, ApiError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Stores the re-signed variants as `new_owner`'s, next to the originals (§12.1.1: the old
    /// message is preserved). All or nothing.
    fn apply<'a>(
        &'a self,
        _owner: &'a Fid,
        _new_owner: &'a Fid,
        _messages: &'a [ResignedMessage],
    ) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }

    /// Every message `owner` sent that this extension can export (§12.7 `messages.p2mb`).
    fn export<'a>(
        &'a self,
        _owner: &'a Fid,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, ApiError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Takes imported, verified batches of `owner` (§12.5 step 4). The extension keeps what
    /// it can and lists the rest as skipped.
    fn import<'a>(
        &'a self,
        _owner: &'a Fid,
        _batches: &'a [(IdCert, MessageBatch)],
    ) -> BoxFuture<'a, Result<Imported, ApiError>> {
        Box::pin(async { Ok(Imported::default()) })
    }

    /// Removes everything of `owner` (account deletion).
    fn erase<'a>(&'a self, _owner: &'a Fid) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }

    /// A redirect from `source` to `target` is confirmed by both sides (§12.2.1).
    fn redirect_confirmed<'a>(&'a self, _source: &'a Fid, _target: &'a Fid) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// The registered hooks.
#[derive(Default)]
pub struct Migration {
    hooks: RwLock<Vec<Arc<dyn MigrationHooks>>>,
}

impl std::fmt::Debug for Migration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Migration").finish_non_exhaustive()
    }
}

impl Migration {
    /// Adds hooks.
    pub fn register(&self, hooks: Arc<dyn MigrationHooks>) {
        self.hooks
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hooks);
    }

    /// The registered hooks, in registration order.
    #[must_use]
    pub fn all(&self) -> Vec<Arc<dyn MigrationHooks>> {
        self.hooks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The identifier of a key in the grant.
    #[must_use]
    pub fn key_id(cert: &IdCert) -> ResigningKey {
        ResigningKey::of(cert.public_key())
    }
}
