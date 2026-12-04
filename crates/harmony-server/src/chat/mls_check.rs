// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The host's validation of MLS objects (spec §4.4.4, §4.2.4, §4.2.5): the public group checks
//! of `harmony_e2ee::host` plus the part that needs the certificate store, the credential
//! check against [`ChatCerts`](super::ChatCerts).

use std::{collections::HashMap, sync::Arc};

use harmony_e2ee::{
    B64, E2eeError,
    group_ext::GroupExt,
    host::{HostValidator, LeafFacts},
    wire::GroupKind,
};

use super::{
    certs::CertLookup,
    error::{ChatCode, ChatError, ChatResult},
    ids::now_ms,
    scope::GroupRow,
    state::ChatState,
};

/// How strictly the host checks MLS objects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MlsPolicy {
    /// Parse and validate key packages, new groups and commits (spec §4.4.4). The default.
    #[default]
    Strict,
    /// Treat MLS objects as opaque bytes and take membership changes from the request's
    /// `added` and `removed` fields. For tests of the delivery service that use made-up blobs.
    Trusting,
}

/// A validator shared by all requests.
pub(crate) type Validator = Arc<HostValidator>;

pub(crate) fn new_validator() -> Validator {
    Arc::new(HostValidator::new().expect("the MLS crypto provider starts"))
}

pub(crate) fn invalid(err: &E2eeError) -> ChatError {
    ChatError::new(
        ChatCode::InvalidCommit,
        format!("invalid MLS object: {err}"),
    )
}

/// The group extension a group's MLS objects must carry (spec §4.2.3).
pub(crate) fn expected_ext(
    host: &str,
    kind: &str,
    community_id: Option<&str>,
    scope_id: Option<&str>,
    channel_id: Option<&str>,
    fid: Option<&str>,
) -> ChatResult<GroupExt> {
    let kind = match kind {
        "scope" => GroupKind::Scope,
        "dm" => GroupKind::Dm,
        "personal" => GroupKind::Personal,
        _ => return Err(ChatError::new(ChatCode::Internal, "unknown group kind")),
    };
    let scope = scope_id
        .map(|s| {
            super::ids::unb64u(s)
                .map(B64)
                .ok_or_else(|| ChatError::new(ChatCode::Internal, "bad stored scope id"))
        })
        .transpose()?;
    Ok(GroupExt::new(
        host,
        kind,
        community_id.map(str::to_owned),
        scope,
        channel_id.map(str::to_owned),
        fid.map(str::to_owned),
    ))
}

/// [`expected_ext`] for a stored group.
pub(crate) fn group_ext(state: &ChatState, g: &GroupRow) -> ChatResult<GroupExt> {
    expected_ext(
        state.host(),
        &g.kind,
        g.community_id.as_deref(),
        g.scope_id.as_deref(),
        g.channel_id.as_deref(),
        g.fid.as_deref(),
    )
}

/// Checks the credentials of `leaves` against the certificate store (spec §4.2.4 rules 1 to 5):
/// the certificate it names is current for the device, and its key signed the credential.
pub(crate) async fn verify_credentials(state: &ChatState, leaves: &[&LeafFacts]) -> ChatResult<()> {
    let mut seen: HashMap<(String, String, String), CertLookup> = HashMap::new();
    for leaf in leaves {
        let key = (
            leaf.device.fid.clone(),
            leaf.device.session_id.clone(),
            leaf.credential.cert_serial.clone(),
        );
        let found = match seen.get(&key) {
            Some(found) => found.clone(),
            None => {
                let found = state.certs().lookup(&key.0, &key.1, &key.2).await;
                seen.insert(key, found.clone());
                found
            }
        };
        match found {
            CertLookup::Verified(cert_key) => {
                let now = u64::try_from(now_ms()).unwrap_or(0);
                leaf.credential
                    .verify_with_cert_key(&leaf.signature_key, &cert_key, now)
                    .map_err(|e| invalid(&e))?;
            }
            CertLookup::Unverifiable => {
                return Err(ChatError::new(
                    ChatCode::CertUnverifiable,
                    "a credential's certificate cannot be verified now",
                ));
            }
            CertLookup::Rejected => {
                return Err(ChatError::new(
                    ChatCode::InvalidCommit,
                    format!(
                        "the credential of {} names no valid certificate",
                        leaf.device.fid
                    ),
                ));
            }
        }
    }
    Ok(())
}
