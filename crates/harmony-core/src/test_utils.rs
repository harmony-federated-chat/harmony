// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fixtures for tests: a home server with a self-signed certificate, and actor
//! certificates issued by it. Enabled by the `test-utils` feature.
//!
//! Keys come from the caller's random number generator, so tests choose
//! between determinism (a seeded RNG) and fresh keys.

use rand_core::CryptoRngCore;

use crate::certs::{IdCert, IdCsr, Serial, ValidityPeriod};
use crate::fid::Fid;
use crate::keys::SigningKey;
use crate::session_id::SessionId;

/// A fixed "current time" for fixtures: 2026-12-03T00:00:00Z.
pub const NOW: u64 = 1_796_256_000;
/// Lifetime of fixture certificates: 30 days.
pub const ACTOR_LIFETIME: u64 = 30 * 24 * 3600;
/// Lifetime of the fixture home server certificate: 1 year.
pub const SERVER_LIFETIME: u64 = 365 * 24 * 3600;

/// A home server: identity key and self-signed certificate.
#[derive(Debug, Clone)]
pub struct HomeServer {
    /// The home server's private identity key.
    pub key: SigningKey,
    /// Its self-signed certificate (serial 1, valid from [`NOW`] for a year).
    pub cert: IdCert,
    /// The next serial number [`HomeServer::issue_actor`] will use.
    pub next_serial: u64,
}

/// An actor session: key, request and certificate.
#[derive(Debug, Clone)]
pub struct Actor {
    /// The session's private identity key.
    pub key: SigningKey,
    /// The request that was sent.
    pub csr: IdCsr,
    /// The certificate the home server issued.
    pub cert: IdCert,
}

/// Creates a home server for `domain` with a fresh key.
///
/// # Panics
///
/// If `domain` is not a valid domain name.
pub fn home_server(rng: &mut impl CryptoRngCore, domain: &str) -> HomeServer {
    home_server_with_key(SigningKey::generate_ed25519(rng), domain)
}

/// Creates a home server for `domain` with the given key.
///
/// # Panics
///
/// If `domain` is not a valid domain name.
#[must_use]
pub fn home_server_with_key(key: SigningKey, domain: &str) -> HomeServer {
    let csr = IdCsr::home_server(domain, &key).expect("valid home server CSR");
    let validity = ValidityPeriod {
        not_before: NOW,
        not_after: NOW + SERVER_LIFETIME,
    };
    let cert = IdCert::self_sign(&csr, &key, Serial::try_from(1).unwrap(), validity)
        .expect("self-signed home server certificate");
    HomeServer {
        key,
        cert,
        next_serial: 2,
    }
}

impl HomeServer {
    /// Issues a certificate for a new actor session with a fresh key.
    ///
    /// # Panics
    ///
    /// If `fid` or `session_id` is invalid or the FID's domain is not this
    /// server's.
    pub fn issue_actor(
        &mut self,
        rng: &mut impl CryptoRngCore,
        fid: &str,
        session_id: &str,
    ) -> Actor {
        self.issue_actor_with_key(SigningKey::generate_ed25519(rng), fid, session_id)
    }

    /// Like [`HomeServer::issue_actor`] with a given key.
    ///
    /// # Panics
    ///
    /// As [`HomeServer::issue_actor`].
    pub fn issue_actor_with_key(&mut self, key: SigningKey, fid: &str, session_id: &str) -> Actor {
        let fid: Fid = fid.parse().expect("valid FID");
        let sid: SessionId = session_id.parse().expect("valid session ID");
        let csr = IdCsr::actor(&fid, sid, &key).expect("valid actor CSR");
        let validity = ValidityPeriod {
            not_before: NOW,
            not_after: NOW + ACTOR_LIFETIME,
        };
        let serial = Serial::try_from(self.next_serial).unwrap();
        self.next_serial += 1;
        let cert = IdCert::issue(&csr, &self.cert, &self.key, serial, validity, NOW)
            .expect("actor certificate");
        Actor { key, csr, cert }
    }
}
