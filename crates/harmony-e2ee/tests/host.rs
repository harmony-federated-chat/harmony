// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The host's public view of a group (`harmony_e2ee::host`): what a delivery service learns from
//! commits and key packages, and what it refuses.

mod common;

use common::{World, expected_ext};
use harmony_core::keys::SigningKey;
use harmony_e2ee::B64;
use harmony_e2ee::host::HostValidator;
use harmony_e2ee::wire::{
    ClaimedKeyPackage, CommitKind, CommitRequest, DeviceRef, GroupKind, ReconcileLease, RemoveEntry,
};

const COMMUNITY: &str = "01JE7R2V000000000000000000";

struct Fixture {
    w: World,
    gid: B64,
    owner: DeviceRef,
    bob: DeviceRef,
    carol: DeviceRef,
}

fn fixture() -> Fixture {
    let mut w = World::new();
    let owner = w.add_device("owner@a.example", "o1");
    let bob = w.add_device("bob@b.example", "b1");
    let carol = w.add_device("carol@c.example", "c1");
    let gid = w.create_group(&owner, GroupKind::Scope, Some(COMMUNITY), None);
    Fixture {
        w,
        gid,
        owner,
        bob,
        carol,
    }
}

impl Fixture {
    /// The commit a lease for these changes makes, not yet posted.
    fn commit(&mut self, add: &[DeviceRef], remove: &[DeviceRef]) -> CommitRequest {
        let hg = self.w.host.group(&self.gid);
        let epoch = hg.group.epoch;
        let members = self.w.engine(&self.owner).group_members(&self.gid).unwrap();
        let removes: Vec<RemoveEntry> = members
            .iter()
            .filter_map(|m| {
                let d = m.device.as_ref()?;
                remove.contains(d).then(|| RemoveEntry {
                    leaf_index: m.leaf_index,
                    fid: d.fid.clone(),
                    session_id: d.session_id.clone(),
                })
            })
            .collect();
        let lease = ReconcileLease {
            lease_id: self.w.host.next_id(),
            group_id: self.gid.clone(),
            epoch,
            expires_at: self.w.clock.ms() + 30_000,
            add: add.to_vec(),
            remove: removes,
            rotate: false,
        };
        let kps: Vec<ClaimedKeyPackage> = add
            .iter()
            .map(|d| ClaimedKeyPackage {
                fid: d.fid.clone(),
                session_id: d.session_id.clone(),
                key_package: self.w.host.claim(d).unwrap(),
            })
            .collect();
        let resolver = self.w.resolver.clone();
        let owner = self.owner.clone();
        self.w
            .engine(&owner)
            .reconcile(&lease, &kps, &resolver)
            .unwrap()
            .commit
            .unwrap()
    }

    fn check(
        &self,
        req: &CommitRequest,
    ) -> Result<harmony_e2ee::host::CommitFacts, harmony_e2ee::E2eeError> {
        let hg = self.w.host.group(&self.gid);
        HostValidator::new().unwrap().check_commit(
            hg.group_info.as_slice(),
            req.commit.as_slice(),
            req.group_info.as_slice(),
            req.welcome.as_ref().map(B64::as_slice),
            &expected_ext(&hg.group),
            self.gid.as_slice(),
        )
    }
}

#[test]
fn the_roster_comes_from_the_commit() {
    let mut f = fixture();
    let (bob, carol, owner) = (f.bob.clone(), f.carol.clone(), f.owner.clone());
    let req = f.commit(&[bob.clone(), carol.clone()], &[]);
    let facts = f.check(&req).unwrap();
    assert!(!facts.external);
    assert_eq!(facts.sender.as_ref().unwrap().device, owner);
    let mut added: Vec<_> = facts.adds.iter().map(|l| l.device.clone()).collect();
    added.sort();
    assert_eq!(added, [bob.clone(), carol.clone()]);
    assert!(facts.removes.is_empty());
    assert_eq!(facts.new_epoch, 1);
    assert!(facts.before.contains(&owner) && !facts.before.contains(&bob));
    assert!(facts.after.contains(&bob) && facts.after.contains(&carol));
    // The committer's new leaf comes with the update path and must be checked too.
    assert_eq!(facts.path_leaf.as_ref().unwrap().device, owner);

    f.w.post_and_deliver(&req, &owner, &[bob.clone(), carol.clone()], &[], &[]);
    let req = f.commit(&[], std::slice::from_ref(&bob));
    let facts = f.check(&req).unwrap();
    assert!(facts.adds.is_empty());
    assert_eq!(facts.removes.len(), 1);
    assert_eq!(facts.removes[0].device, bob);
    assert!(facts.removes[0].leaf_index.is_some());
    assert!(facts.before.contains(&bob) && !facts.after.contains(&bob));
    assert!(facts.after.contains(&carol));
}

#[test]
fn commits_that_do_not_fit_the_group_are_refused() {
    let mut f = fixture();
    let (bob, carol, owner) = (f.bob.clone(), f.carol.clone(), f.owner.clone());
    let req = f.commit(std::slice::from_ref(&bob), &[]);
    f.check(&req).unwrap();

    // A Welcome is required exactly when members are added.
    let mut no_welcome = req.clone();
    no_welcome.welcome = None;
    assert!(f.check(&no_welcome).is_err());
    // ... and it must be the one of this commit.
    let other = f.commit(std::slice::from_ref(&carol), &[]);
    let mut swapped = req.clone();
    swapped.welcome = other.welcome.clone();
    assert!(f.check(&swapped).is_err());
    // The GroupInfo must be the one the commit leads to.
    let mut wrong_info = req.clone();
    wrong_info.group_info = f.w.host.group(&f.gid).group_info.clone();
    assert!(f.check(&wrong_info).is_err());
    // Truncated or foreign bytes.
    let mut cut = req.clone();
    cut.commit = B64(req.commit.as_slice()[..req.commit.as_slice().len() / 2].to_vec());
    assert!(f.check(&cut).is_err());
    let mut junk = req.clone();
    junk.commit = B64(vec![1, 2, 3]);
    assert!(f.check(&junk).is_err());
    // A group extension of another community.
    let hg = f.w.host.group(&f.gid);
    let mut other_group = expected_ext(&hg.group);
    other_group.community_id = Some("01JE7R2V000000000000000001".into());
    let validator = HostValidator::new().unwrap();
    assert!(
        validator
            .check_commit(
                hg.group_info.as_slice(),
                req.commit.as_slice(),
                req.group_info.as_slice(),
                req.welcome.as_ref().map(B64::as_slice),
                &other_group,
                f.gid.as_slice(),
            )
            .is_err()
    );
    // A commit of an earlier epoch is not valid for the group's state any more.
    f.w.post_and_deliver(&req, &owner, &[bob], &[], &[]);
    assert!(f.check(&req).is_err());
}

#[test]
fn external_commits_name_the_joiner_and_a_resync_the_old_leaf() {
    let mut f = fixture();
    let (bob, owner) = (f.bob.clone(), f.owner.clone());
    let req = f.commit(std::slice::from_ref(&bob), &[]);
    f.w.post_and_deliver(&req, &owner, std::slice::from_ref(&bob), &[], &[]);
    f.w.pump();
    // Bob loses his state and rejoins with a new key.
    let hg = f.w.host.group(&f.gid);
    let info = harmony_e2ee::wire::GroupInfoResponse {
        epoch: hg.group.epoch,
        group_info: hg.group_info.clone(),
    };
    let group = hg.group.clone();
    let resolver = f.w.resolver.clone();
    let req =
        f.w.engine(&bob)
            .external_join(common::HOST, &group, &info, CommitKind::Resync, &resolver)
            .unwrap();
    let facts = f.check(&req).unwrap();
    assert!(facts.external);
    assert!(facts.sender.is_none());
    assert_eq!(facts.path_leaf.as_ref().unwrap().device, bob);
    assert_eq!(
        facts.old_leaves_of_joiner.len(),
        1,
        "the old leaf is left behind"
    );
    assert_eq!(facts.old_leaves_of_joiner[0].device, bob);
}

#[test]
fn key_packages_are_inspected() {
    let mut f = fixture();
    let bob = f.bob.clone();
    let up = f.w.engine(&bob).key_package_batch(1, true).unwrap();
    let v = HostValidator::new().unwrap();
    let facts = v
        .inspect_key_package(up.key_packages[0].as_slice())
        .unwrap();
    assert_eq!(facts.leaf.device, bob);
    assert!(!facts.last_resort);
    assert!(
        v.inspect_key_package(up.last_resort.as_ref().unwrap().as_slice())
            .unwrap()
            .last_resort
    );
    // A flipped byte breaks the signature (or the encoding).
    let mut bytes = up.key_packages[0].as_slice().to_vec();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x55;
    assert!(v.inspect_key_package(&bytes).is_err());
    assert!(v.inspect_key_package(b"nonsense").is_err());
    // A GroupInfo is not a key package.
    let gi = f.w.host.group(&f.gid).group_info.clone();
    assert!(v.inspect_key_package(gi.as_slice()).is_err());
}

#[test]
fn a_credential_is_verified_with_the_certificates_key() {
    let mut f = fixture();
    let bob = f.bob.clone();
    let (identity, _) = f.w.identities[&bob].clone();
    let cred = f.w.engine(&bob).credential().clone();
    let now = f.w.clock.ms();
    let key = identity.verifying_key();
    let device = cred
        .verify_with_cert_key(cred.mls_key.as_slice(), &key, now)
        .unwrap();
    assert_eq!(device.fid.to_string(), bob.fid);
    // Another certificate key, another MLS key, or a credential from the future.
    let other = SigningKey::generate(&mut rand_core::OsRng).verifying_key();
    assert!(
        cred.verify_with_cert_key(cred.mls_key.as_slice(), &other, now)
            .is_err()
    );
    assert!(cred.verify_with_cert_key(&[7u8; 32], &key, now).is_err());
    assert!(
        cred.verify_with_cert_key(cred.mls_key.as_slice(), &key, 0)
            .is_err()
    );
}
