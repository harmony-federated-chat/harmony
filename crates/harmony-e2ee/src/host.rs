// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The host's public view of a group (§4.4.4): what a delivery service checks on key packages
//! and commits without ever holding a secret. It uses openmls' `PublicGroup` over the ratchet
//! tree of the stored `GroupInfo`, so the host learns the roster from the MLS objects instead of
//! trusting what the client says.
//!
//! The checks that need the certificate store (credential rules 1, 2 and 5 of §4.2.4) are
//! left to the caller, which holds that store: the results name every credential that must be
//! verified, and [`HarmonyCredential::verify_with_cert_key`] does the cryptographic part.

use std::collections::BTreeSet;

use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{
    Capabilities, CredentialType, ExtensionType, KeyPackage, LeafNode, LeafNodeIndex,
    LeafNodeLifetimePolicy, MlsMessageBodyIn, MlsMessageIn, ProcessedMessageContent, ProposalStore,
    ProposalType, ProtocolMessage, ProtocolVersion, PublicGroup, Sender,
};
use openmls_libcrux_crypto::CryptoProvider;
use openmls_memory_storage::MemoryStorage;

use crate::credential::HarmonyCredential;
use crate::group_ext::GroupExt;
use crate::wire::DeviceRef;
use crate::{CIPHERSUITE, CREDENTIAL_TYPE, E2eeError, GROUP_EXTENSION_TYPE};

/// A key package lives at most 30 days (§4.2.5); the margin covers the `not_before` skew the
/// engine allows.
const MAX_LIFETIME_S: u64 = 30 * 24 * 3600 + 2 * 3600;

/// A leaf as the host sees it: the device its credential names and the keys it carries.
#[derive(Debug, Clone)]
pub struct LeafFacts {
    /// The device named by the credential.
    pub device: DeviceRef,
    /// The parsed credential, to verify against the certificate store.
    pub credential: HarmonyCredential,
    /// The leaf's MLS signature key.
    pub signature_key: Vec<u8>,
    /// The leaf index, for leaves of a tree; `None` for key packages and new leaves.
    pub leaf_index: Option<u32>,
}

/// What [`HostValidator::inspect_key_package`] found.
#[derive(Debug, Clone)]
pub struct KeyPackageFacts {
    /// The device the key package is for.
    pub leaf: LeafFacts,
    /// Whether it is a last-resort key package.
    pub last_resort: bool,
}

/// What [`HostValidator::check_commit`] found in a commit.
#[derive(Debug, Clone)]
pub struct CommitFacts {
    /// The committer's leaf in the old tree; `None` for an external commit.
    pub sender: Option<LeafFacts>,
    /// Whether the commit is an external one (`NewMemberCommit`).
    pub external: bool,
    /// The leaf the committer put in the tree with its update path, if any. For an external
    /// commit this is the joining device's new leaf.
    pub path_leaf: Option<LeafFacts>,
    /// The leaves added by `Add` proposals, with their key packages' credentials.
    pub adds: Vec<LeafFacts>,
    /// The leaves removed by `Remove` proposals.
    pub removes: Vec<LeafFacts>,
    /// The epoch the commit creates.
    pub new_epoch: u64,
    /// Devices with a leaf before the commit.
    pub before: BTreeSet<DeviceRef>,
    /// Devices with a leaf after it.
    pub after: BTreeSet<DeviceRef>,
    /// Leaves of the joining device other than its new one, after an external commit
    /// (a resync leaves the old leaf behind, §4.4.7).
    pub old_leaves_of_joiner: Vec<LeafFacts>,
}

/// The public group checks. Holds the crypto provider; cheap to share.
pub struct HostValidator {
    crypto: CryptoProvider,
}

impl std::fmt::Debug for HostValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostValidator").finish_non_exhaustive()
    }
}

fn parse_mls(bytes: &[u8]) -> Result<MlsMessageBodyIn, E2eeError> {
    MlsMessageIn::tls_deserialize_exact(bytes)
        .map(MlsMessageIn::extract)
        .map_err(|e| E2eeError::malformed(format!("MLS message: {e}")))
}

fn leaf_facts(
    credential: &openmls::prelude::Credential,
    signature_key: &[u8],
    leaf_index: Option<u32>,
) -> Result<LeafFacts, E2eeError> {
    let cred = HarmonyCredential::from_mls(credential)?;
    let device = cred.device()?;
    // Rule 4 of §4.2.4 needs no certificate.
    if cred.mls_key.as_slice() != signature_key || signature_key.len() != 32 {
        return Err(E2eeError::InvalidCredential(
            "mls_key differs from the leaf signature key".into(),
        ));
    }
    Ok(LeafFacts {
        device: DeviceRef::new(device.fid.to_string(), device.session_id.to_string()),
        credential: cred,
        signature_key: signature_key.to_vec(),
        leaf_index,
    })
}

fn leaf_node_facts(leaf: &LeafNode, leaf_index: Option<u32>) -> Result<LeafFacts, E2eeError> {
    leaf_facts(
        leaf.credential(),
        leaf.signature_key().as_slice(),
        leaf_index,
    )
}

fn capabilities_ok(c: &Capabilities) -> bool {
    c.ciphersuites().contains(&CIPHERSUITE.into())
        && c.credentials()
            .contains(&CredentialType::Other(CREDENTIAL_TYPE))
        && c.extensions()
            .contains(&ExtensionType::Unknown(GROUP_EXTENSION_TYPE))
}

fn devices(group: &PublicGroup) -> BTreeSet<DeviceRef> {
    group
        .members()
        .filter_map(|m| leaf_facts(&m.credential, &m.signature_key, None).ok())
        .map(|f| f.device)
        .collect()
}

impl HostValidator {
    /// A validator with a fresh crypto provider.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Mls`] if the provider cannot start.
    pub fn new() -> Result<Self, E2eeError> {
        Ok(Self {
            crypto: CryptoProvider::new().map_err(E2eeError::mls)?,
        })
    }

    /// Checks a key package for `POST /mls/key-packages` (§4.2.5): ciphersuite `0x004F`,
    /// signature and lifetime (openmls), capabilities, lifetime at most 30 days, and a
    /// `harmony_idcert` credential whose key is the leaf's. Which device the credential names,
    /// and whether the certificate is valid, is for the caller to check.
    ///
    /// # Errors
    ///
    /// [`E2eeError`] describing what is wrong.
    pub fn inspect_key_package(&self, bytes: &[u8]) -> Result<KeyPackageFacts, E2eeError> {
        let MlsMessageBodyIn::KeyPackage(kp_in) = parse_mls(bytes)? else {
            return Err(E2eeError::malformed("not a key package"));
        };
        let kp: KeyPackage = kp_in
            .validate(&self.crypto, ProtocolVersion::Mls10)
            .map_err(E2eeError::mls)?;
        if kp.ciphersuite() != CIPHERSUITE {
            return Err(E2eeError::Profile("wrong ciphersuite".into()));
        }
        let leaf = kp.leaf_node();
        if !capabilities_ok(leaf.capabilities()) {
            return Err(E2eeError::Profile(
                "capabilities must list the suite, credential type 0xF4A2 and extension 0xF4A1"
                    .into(),
            ));
        }
        let life = kp.life_time();
        if life.not_after().saturating_sub(life.not_before()) > MAX_LIFETIME_S {
            return Err(E2eeError::Profile("lifetime above 30 days".into()));
        }
        Ok(KeyPackageFacts {
            leaf: leaf_node_facts(leaf, None)?,
            last_resort: kp.last_resort(),
        })
    }

    /// Loads the public group a `GroupInfo` describes: the signature, the tree hash and the leaf
    /// signatures are verified. Lifetimes of existing leaves are not checked, since a leaf
    /// outlives its key package.
    fn load(&self, group_info: &[u8]) -> Result<PublicGroup, E2eeError> {
        let MlsMessageBodyIn::GroupInfo(vgi) = parse_mls(group_info)? else {
            return Err(E2eeError::malformed("not a group info"));
        };
        if vgi.ciphersuite() != CIPHERSUITE {
            return Err(E2eeError::Profile("wrong ciphersuite".into()));
        }
        let tree = vgi
            .extensions()
            .ratchet_tree()
            .ok_or_else(|| E2eeError::Profile("the GroupInfo has no ratchet tree".into()))?
            .ratchet_tree()
            .clone();
        let (group, _) = PublicGroup::from_external_with_lifetime_policy(
            &self.crypto,
            &MemoryStorage::default(),
            tree,
            vgi,
            ProposalStore::new(),
            LeafNodeLifetimePolicy::Skip,
        )
        .map_err(E2eeError::mls)?;
        Ok(group)
    }

    fn check_group(
        group: &PublicGroup,
        expect: &GroupExt,
        group_id: &[u8],
    ) -> Result<(), E2eeError> {
        if group.group_id().as_slice() != group_id {
            return Err(E2eeError::GroupMismatch);
        }
        if GroupExt::from_extensions(group.group_context().extensions())? != *expect {
            return Err(E2eeError::GroupMismatch);
        }
        Ok(())
    }

    /// The leaves of the group a `GroupInfo` describes, for checking stale-leaf reports.
    ///
    /// # Errors
    ///
    /// [`E2eeError`] if the `GroupInfo` is invalid.
    pub fn members(&self, group_info: &[u8]) -> Result<Vec<Option<LeafFacts>>, E2eeError> {
        let group = self.load(group_info)?;
        Ok(group
            .members()
            .map(|m| leaf_facts(&m.credential, &m.signature_key, Some(m.index.u32())).ok())
            .collect())
    }

    /// Checks the first `GroupInfo` of a new group (`POST /mls/groups`): epoch 0, the expected
    /// extension and group id, and the creator as the only leaf.
    ///
    /// # Errors
    ///
    /// [`E2eeError`] describing what is wrong.
    pub fn check_new_group(
        &self,
        group_info: &[u8],
        expect: &GroupExt,
        group_id: &[u8],
    ) -> Result<LeafFacts, E2eeError> {
        let group = self.load(group_info)?;
        Self::check_group(&group, expect, group_id)?;
        if group.group_context().epoch().as_u64() != 0 {
            return Err(E2eeError::Profile("a new group starts at epoch 0".into()));
        }
        let mut members = group.members();
        let (Some(only), None) = (members.next(), members.next()) else {
            return Err(E2eeError::Profile(
                "a new group has exactly one member".into(),
            ));
        };
        leaf_facts(
            &only.credential,
            &only.signature_key,
            Some(only.index.u32()),
        )
    }

    /// Processes a commit against the previous `GroupInfo` and checks the uploaded one and the
    /// Welcome against the result (§4.4.4 steps 2, 4 and 5): the commit must be valid for the
    /// group (framing, sender signature, proposals, path, confirmation tag), use only `Add`,
    /// `Remove` and `ExternalInit` proposals, and the new `GroupInfo` must describe exactly the
    /// resulting group, with the expected extension, the new epoch and the ratchet tree. A
    /// Welcome must carry one secret for each added key package, and no other.
    ///
    /// # Errors
    ///
    /// [`E2eeError`] describing what is wrong.
    #[allow(clippy::too_many_lines)]
    pub fn check_commit(
        &self,
        previous_group_info: &[u8],
        commit: &[u8],
        new_group_info: &[u8],
        welcome: Option<&[u8]>,
        expect: &GroupExt,
        group_id: &[u8],
    ) -> Result<CommitFacts, E2eeError> {
        let mut group = self.load(previous_group_info)?;
        Self::check_group(&group, expect, group_id)?;
        let before = devices(&group);
        let new_epoch = group.group_context().epoch().as_u64() + 1;
        let MlsMessageBodyIn::PublicMessage(pm) = parse_mls(commit)? else {
            return Err(E2eeError::Profile(
                "handshake must be a PublicMessage".into(),
            ));
        };
        let processed = group
            .process_message(&self.crypto, ProtocolMessage::from(pm))
            .map_err(E2eeError::mls)?;
        let sender = processed.sender().clone();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err(E2eeError::Profile("expected a commit".into()));
        };
        if let Some(bad) = staged
            .queued_proposals()
            .map(|q| q.proposal().proposal_type())
            .find(|t| {
                !matches!(
                    t,
                    ProposalType::Add | ProposalType::Remove | ProposalType::ExternalInit
                )
            })
        {
            return Err(E2eeError::Profile(format!("proposal {bad:?} not allowed")));
        }
        let (external, sender_leaf) = match sender {
            Sender::Member(index) => {
                let leaf = group
                    .leaf(index)
                    .ok_or_else(|| E2eeError::Profile("unknown sender leaf".into()))?;
                (false, Some(leaf_node_facts(leaf, Some(index.u32()))?))
            }
            Sender::NewMemberCommit => (true, None),
            _ => return Err(E2eeError::Profile("a commit comes from a member".into())),
        };
        let mut adds = Vec::new();
        let mut add_refs = Vec::new();
        for add in staged.add_proposals() {
            let kp = add.add_proposal().key_package();
            if kp.ciphersuite() != CIPHERSUITE || !capabilities_ok(kp.leaf_node().capabilities()) {
                return Err(E2eeError::Profile(
                    "an added key package is off profile".into(),
                ));
            }
            adds.push(leaf_node_facts(kp.leaf_node(), None)?);
            add_refs.push(kp.hash_ref(&self.crypto).map_err(E2eeError::mls)?);
        }
        let mut removes = Vec::new();
        for rm in staged.remove_proposals() {
            let index: LeafNodeIndex = rm.remove_proposal().removed();
            let leaf = group
                .leaf(index)
                .ok_or_else(|| E2eeError::Profile("remove of an empty leaf".into()))?;
            removes.push(leaf_node_facts(leaf, Some(index.u32()))?);
        }
        let path_leaf = staged
            .update_path_leaf_node()
            .map(|l| leaf_node_facts(l, None))
            .transpose()?;
        if external && (path_leaf.is_none() || !adds.is_empty() || !removes.is_empty()) {
            return Err(E2eeError::Profile(
                "an external commit has a path and no other proposals".into(),
            ));
        }
        group
            .merge_commit(&MemoryStorage::default(), *staged)
            .map_err(E2eeError::mls)?;
        let after = devices(&group);

        // The uploaded `GroupInfo` must describe the merged group.
        let uploaded = self.load(new_group_info)?;
        Self::check_group(&uploaded, expect, group_id)?;
        if uploaded.group_context().epoch().as_u64() != new_epoch
            || uploaded.group_context() != group.group_context()
            || uploaded.confirmation_tag() != group.confirmation_tag()
        {
            return Err(E2eeError::Profile(
                "the GroupInfo does not match the commit".into(),
            ));
        }

        match (welcome, adds.is_empty()) {
            (Some(w), false) => {
                let MlsMessageBodyIn::Welcome(w) = parse_mls(w)? else {
                    return Err(E2eeError::malformed("not a welcome"));
                };
                let mut got: Vec<_> = w
                    .secrets()
                    .iter()
                    .map(openmls::prelude::EncryptedGroupSecrets::new_member)
                    .collect();
                let mut want = add_refs;
                if w.ciphersuite() != CIPHERSUITE || got.len() != want.len() {
                    return Err(E2eeError::Profile(
                        "the Welcome does not fit the adds".into(),
                    ));
                }
                got.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
                want.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
                if got != want {
                    return Err(E2eeError::Profile(
                        "the Welcome does not fit the adds".into(),
                    ));
                }
            }
            (None, true) => {}
            _ => {
                return Err(E2eeError::Profile(
                    "a Welcome goes with added members, and only with them".into(),
                ));
            }
        }

        let old_leaves_of_joiner = match (&path_leaf, external) {
            (Some(new), true) => group
                .members()
                .filter(|m| m.signature_key != new.signature_key)
                .filter_map(|m| {
                    leaf_facts(&m.credential, &m.signature_key, Some(m.index.u32())).ok()
                })
                .filter(|f| f.device == new.device)
                .collect(),
            _ => Vec::new(),
        };
        Ok(CommitFacts {
            sender: sender_leaf,
            external,
            path_leaf,
            adds,
            removes,
            new_epoch,
            before,
            after,
            old_leaves_of_joiner,
        })
    }
}
