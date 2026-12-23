// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Certificate seam: which Ed25519 key made an envelope signature (core §9.5).
//!
//! The real implementation looks the ID-Cert up (own actors from the database, foreign actors
//! through the certificate cache of core §9.6) and evaluates its status per §9.5.3. The chat
//! routes only accept envelopes whose evaluation result is `currentVerified` (spec §4.8.1).

use std::{collections::HashMap, sync::Mutex};

use harmony_core::keys::VerifyingKey;

use crate::gateway::BoxFuture;

/// Result of looking up a signing certificate.
#[derive(Clone, Debug)]
pub enum CertLookup {
    /// Valid now (`currentVerified`): the certificate's public key.
    Verified(VerifyingKey),
    /// Status cannot be established now (fetch failing, `degradedContinuity`, ...).
    Unverifiable,
    /// The certificate is unknown, revoked, expired or does not belong to the device.
    Rejected,
}

/// Looks up the ID-Cert of a device by serial number.
pub trait ChatCerts: Send + Sync + 'static {
    /// The key of the certificate `serial` of `(fid, session_id)`.
    fn lookup<'a>(
        &'a self,
        fid: &'a str,
        session_id: &'a str,
        serial: &'a str,
    ) -> BoxFuture<'a, CertLookup>;

    /// The sessions of a local actor with the keys of their certificates that are valid now.
    fn session_keys<'a>(&'a self, _fid: &'a str) -> BoxFuture<'a, Vec<(String, VerifyingKey)>> {
        Box::pin(async { Vec::new() })
    }

    /// The key of a certificate this server knows and that was valid when it was last seen,
    /// whose status cannot be checked with the home server now (core §11.2.3, availability
    /// profile). `None` if the certificate is not known, expired or marked invalid.
    fn lookup_degraded<'a>(
        &'a self,
        _fid: &'a str,
        _session_id: &'a str,
        _serial: &'a str,
    ) -> BoxFuture<'a, Option<VerifyingKey>> {
        Box::pin(async { None })
    }
}

/// Never verifies anything; every write is answered `CERT_UNVERIFIABLE`. The default until the
/// certificate store is wired in.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnverifiableCerts;

impl ChatCerts for UnverifiableCerts {
    fn lookup<'a>(&'a self, _: &'a str, _: &'a str, _: &'a str) -> BoxFuture<'a, CertLookup> {
        Box::pin(async { CertLookup::Unverifiable })
    }
}

/// An in-memory certificate directory for tests.
#[derive(Debug, Default)]
pub struct StaticCerts {
    keys: Mutex<HashMap<(String, String, String), CertLookup>>,
}

impl StaticCerts {
    /// Registers the key of a certificate.
    pub fn insert(&self, fid: &str, session: &str, serial: &str, result: CertLookup) {
        self.keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                (fid.to_owned(), session.to_owned(), serial.to_owned()),
                result,
            );
    }
}

impl ChatCerts for StaticCerts {
    fn lookup<'a>(
        &'a self,
        fid: &'a str,
        session_id: &'a str,
        serial: &'a str,
    ) -> BoxFuture<'a, CertLookup> {
        let found = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(fid.to_owned(), session_id.to_owned(), serial.to_owned()))
            .cloned()
            .unwrap_or(CertLookup::Rejected);
        Box::pin(async move { found })
    }

    fn session_keys<'a>(&'a self, fid: &'a str) -> BoxFuture<'a, Vec<(String, VerifyingKey)>> {
        let found = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|((owner, ..), _)| owner == fid)
            .filter_map(|((_, session, _), result)| match result {
                CertLookup::Verified(key) => Some((session.clone(), key.clone())),
                CertLookup::Unverifiable | CertLookup::Rejected => None,
            })
            .collect();
        Box::pin(async move { found })
    }
}
