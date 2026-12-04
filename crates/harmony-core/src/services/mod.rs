// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Services and their discovery (core §7) and key material backups (core §9.8).
//!
//! These are the wire types of the routes `/services` and `/session/keymaterial`, which the
//! pinned spec leaves to its API documentation. Harmony's reading is in `docs/spec-notes.md`.

mod keybackup;
mod service;
#[cfg(test)]
mod tests;

pub use keybackup::{KeyBackup, KeyBackupError, MAX_ALGORITHMS, MAX_KEY_DATA_LEN};
pub use service::{
    MAX_SERVICE_NAME_LEN, MAX_SERVICE_URL_LEN, Service, ServiceError, ServiceName, ServiceUrl,
    ServiceUrlError,
};
