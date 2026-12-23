// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Revocations that members send to their groups (§4.2.7, §4.6.5), so that a provider cannot
//! keep them from somebody unnoticed.
//!
//! Such a message shows that the key of an approved device signed it, not that its owner did: a
//! thief can send one, too, and the provider that refused it is not heard. So nothing is accepted
//! from a message. The devices it takes away are *doubted*, and hold their groups, until the
//! provider answered a question asked after it. Then only what the provider serves counts. Whoever
//! signed something that the provider does not have is not heard again under that root: one stolen
//! key makes a pause once.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{E2eeEngine, Judgement, weigh};
use crate::approval::{ApprovalSet, ApprovalStatement, Claim, Revocation, Statements};
use crate::resolver::{CertResolver, Lookup};
use crate::storage::Storage;
use crate::{B64, E2eeError};

const TOLD_PREFIX: &str = "approval-told/";
/// The longest message that is looked at: 32 approvals of 10 kB and a revocation of 32 kB.
pub(super) const MAX_MESSAGE: usize = 512 * 1024;
/// Revocations of an actor that wait for the provider's answer at most, and those of one signer.
/// With more, all devices of the actor are doubted until it is there.
const MAX_WAITING: usize = 16;
const MAX_WAITING_PER_SIGNER: usize = 4;

/// What members said about the devices of an actor.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
pub(super) struct Told {
    /// The root it is about.
    root: B64,
    waiting: Vec<Waiting>,
    /// There were more than are kept.
    full: bool,
    /// The keys that signed what the provider does not have.
    caught: BTreeSet<B64>,
}

/// A revocation the provider has not answered for.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
struct Waiting {
    claim: Claim,
    /// The keys that are not approved if it holds.
    doubted: Vec<B64>,
    /// The approvals in it (by hash) that the provider served before.
    served: Vec<B64>,
}

fn hashes(statements: &Statements) -> BTreeSet<[u8; 32]> {
    (statements.approvals.iter().map(ApprovalStatement::hash))
        .chain(statements.revocations.iter().map(Revocation::hash))
        .filter_map(Result::ok)
        .collect()
}

/// Who signed the first statement of the claim that is not among `served`.
fn unserved(claim: &Claim, served: &BTreeSet<[u8; 32]>) -> Option<B64> {
    (claim.approvals.iter().map(|s| (s.hash(), &s.signer)))
        .chain([(claim.revocation.hash(), &claim.revocation.signer)])
        .find(|(hash, _)| hash.as_ref().is_ok_and(|h| !served.contains(h)))
        .map(|(_, signer)| signer.clone())
}

impl Told {
    fn claims(&self) -> Vec<Claim> {
        self.waiting.iter().map(|w| w.claim.clone()).collect()
    }

    /// The provider answered with `statements`, which give `set`. What it has is judged by that,
    /// and what it does not have is dropped, but for one case: if it does not show an approval any
    /// more that it served before, it is the one that hides something.
    fn answered(&mut self, statements: &Statements, set: &ApprovalSet) {
        if self.root.as_slice() != set.root {
            *self = Self::default();
            return;
        }
        self.full = false;
        if self.waiting.is_empty() {
            return;
        }
        let served = hashes(statements);
        let shown = |h: &B64| served.iter().any(|s| s == h.as_slice());
        let caught = &mut self.caught;
        self.waiting.retain(|w| {
            let Some(signer) = unserved(&w.claim, &served) else {
                return false;
            };
            if w.served.iter().all(shown) {
                caught.insert(signer);
                return false;
            }
            true
        });
    }
}

impl<S: Storage> E2eeEngine<S> {
    pub(super) fn told_raw(&self, fid: &str) -> Result<Option<Vec<u8>>, E2eeError> {
        Ok(self.storage.get(&format!("{TOLD_PREFIX}{fid}"))?)
    }

    fn told(&self, fid: &str) -> Result<Told, E2eeError> {
        Ok(match self.told_raw(fid)? {
            Some(raw) => serde_json::from_slice(&raw)?,
            None => Told::default(),
        })
    }

    fn save_told(&self, fid: &str, told: &Told) -> Result<(), E2eeError> {
        let key = format!("{TOLD_PREFIX}{fid}");
        if *told == Told::default() {
            return Ok(self.storage.delete(&key)?);
        }
        Ok(self.storage.put(&key, &serde_json::to_vec(told)?)?)
    }

    /// [`weigh`] with an answer of the provider: with what members said that it does not settle.
    /// `note`: it is settled from now on.
    pub(super) fn weigh_answer(
        &self,
        fid: &str,
        statements: &Statements,
        note: bool,
    ) -> Result<Judgement, E2eeError> {
        let pin = self.pin_of(fid)?;
        let judgement = weigh(fid, statements, pin.as_ref(), self.now_ms(), &[]);
        let Judgement::Approvals(set) = &judgement else {
            return Ok(judgement);
        };
        let before = self.told(fid)?;
        if before == Told::default() {
            return Ok(judgement);
        }
        let mut told = before.clone();
        told.answered(statements, set);
        if note && told != before {
            self.save_told(fid, &told)?;
        }
        if told.waiting.is_empty() {
            return Ok(judgement);
        }
        let claims = told.claims();
        Ok(weigh(fid, statements, pin.as_ref(), self.now_ms(), &claims))
    }

    /// Whether the key is doubted while the provider has not answered.
    pub(super) fn is_doubted(&self, fid: &str, key: &[u8]) -> Result<bool, E2eeError> {
        let told = self.told(fid)?;
        Ok(told.full
            || (told.waiting.iter()).any(|w| w.doubted.iter().any(|k| k.as_slice() == key)))
    }

    /// Takes a revocation that came by message, from whomever. Whether devices are doubted for
    /// it: then the provider is asked again.
    pub(super) fn take_told(
        &self,
        claim: Claim,
        resolver: &dyn CertResolver,
    ) -> Result<bool, E2eeError> {
        let now = self.now_ms();
        let fid = claim.revocation.fid.clone();
        // Of whom no root is known nobody was accepted by one.
        let Some(root) = self.pin_of(&fid)?.map(|p| p.root) else {
            return Ok(false);
        };
        if claim.revocation.root != root || claim.verify(now).is_err() {
            return Ok(false);
        }
        let list = match list_for(&claim, resolver) {
            Some(list) => {
                // It may say so already.
                self.judge(&fid, &list)?;
                Some(list)
            }
            None => None,
        };
        let Some(pin) = self.pin_of(&fid)?.filter(|p| p.root == root) else {
            return Ok(false);
        };
        let hash = claim.revocation.hash()?;
        if (pin.revocations.iter()).any(|r| r.hash().is_ok_and(|h| h == hash)) {
            return Ok(false);
        }
        let mut told = self.told(&fid)?;
        if told.root != root {
            told = Told {
                root,
                ..Told::default()
            };
        }
        let known =
            (told.waiting.iter()).any(|w| w.claim.revocation.hash().is_ok_and(|h| h == hash));
        if told.full || known {
            return Ok(false);
        }
        let served = list.as_ref().map_or_else(BTreeSet::new, hashes);
        let heard = if list.is_some() {
            // Nothing new if it is all there.
            unserved(&claim, &served).is_some_and(|signer| !told.caught.contains(&signer))
        } else {
            !(claim.approvals.iter().map(|s| &s.signer))
                .chain([&claim.revocation.signer])
                .any(|signer| told.caught.contains(signer))
        };
        if !heard {
            return Ok(false);
        }

        // What it would take away.
        let complete = list.is_some();
        let base = list.unwrap_or_else(|| claim.approvals.clone().into());
        let judge = |claims: &[Claim]| weigh(&fid, &base, Some(&pin), now, claims);
        let (Judgement::Approvals(plain), Judgement::Approvals(without)) =
            (judge(&[]), judge(&told.claims()))
        else {
            return Ok(false);
        };
        let mut claims = told.claims();
        claims.push(claim.clone());
        let Judgement::Approvals(with) = judge(&claims) else {
            return Ok(false);
        };
        let mut doubted: Vec<B64> = (with.disputed().difference(without.disputed()))
            .map(|k| B64(k.to_vec()))
            .collect();
        let signer = <[u8; 32]>::try_from(claim.revocation.signer.as_slice());
        if !complete && signer.is_ok_and(|k| plain.is_approver(&k)) {
            // Without the list only the devices approved last are known.
            let devices = pin.devices.iter().flatten().map(|(_, key)| key);
            doubted.extend(
                devices
                    .filter(|k| claim.revocation.revoked.contains(k))
                    .cloned(),
            );
        }
        if doubted.is_empty() {
            return Ok(false);
        }
        let by_signer = (told.waiting.iter())
            .filter(|w| w.claim.revocation.signer == claim.revocation.signer)
            .count();
        if told.waiting.len() >= MAX_WAITING || by_signer >= MAX_WAITING_PER_SIGNER {
            told.full = true;
        } else {
            let served = (claim.approvals.iter())
                .filter_map(|s| s.hash().ok())
                .filter(|h| served.contains(h))
                .map(|h| B64(h.to_vec()))
                .collect();
            told.waiting.push(Waiting {
                claim,
                doubted,
                served,
            });
        }
        self.save_told(&fid, &told)?;
        if let Ok(fid) = fid.parse() {
            resolver.forget_approvals(&fid);
        }
        self.look_again(&fid)?;
        Ok(true)
    }
}

/// The list of the actor as far as the resolver has it.
fn list_for(claim: &Claim, resolver: &dyn CertResolver) -> Option<Statements> {
    let fid = claim.revocation.fid.parse().ok()?;
    let session = (claim.approvals.iter().rev())
        .find_map(|s| s.session_id.as_deref())?
        .parse()
        .ok()?;
    match resolver.approvals(&fid, &session) {
        Lookup::Found(list) => Some(list),
        Lookup::Pending | Lookup::NotFound => None,
    }
}
