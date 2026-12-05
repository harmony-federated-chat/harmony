// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Migrations (core §12): message batches and re-signing (§12.3, §12.4), resource addressing
//! with relative roots (§12.6) and the export/import archive (§12.7). Pure types and checks;
//! the routes are the server's, the calls the client's.

mod archive;
mod batch;
mod rawr;
#[cfg(test)]
mod tests;

pub use archive::{ArchiveError, ExportArchive, RawrFile, export_file_name};
pub use batch::{
    BatchError, BatchMessage, MessageBatch, OWNERSHIP_FIELDS, ResigningKey, ownership_only_change,
    resign_batch,
};
pub use rawr::{AccessProperties, RESOURCE_PATH, ResourceId, resource_id};
