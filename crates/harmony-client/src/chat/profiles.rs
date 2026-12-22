// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Profile pages and personas (spec §2.11): bio and banner, community banners, personas in DMs,
//! and the check of a persona certificate that every reader makes.

use std::sync::Arc;
use std::time::Duration;

use harmony_core::persona::{PersonaCert, PersonaError, PersonaProfile};
use harmony_e2ee::Lookup;
use reqwest::Method;
use serde_json::json;

use super::client::ChatClient;
use super::error::ChatResult;
use super::inner::ClientStorage;
use super::model::{Channel, Community, CommunityView, JoinedCommunity, Profile};

/// Why a persona certificate is not shown (§2.11.4). The reader shows the root identity then.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PersonaRejected {
    /// The certificate was found in another community or DM than it was made for.
    #[error("the persona certificate is for another place")]
    WrongScope,
    /// It is not (or no longer) valid in time: expired, from the future, or too long-lived.
    #[error("{0}")]
    Time(PersonaError),
    /// The certificates of the signing session are not known (yet), or the named one is not
    /// among them. Worth another try later.
    #[error("the signing certificate is not known yet")]
    Unknown,
    /// The ID-Cert does not chain to the actor's home server, is not valid, or its session was
    /// revoked.
    #[error("the signing certificate is not valid")]
    Untrusted,
    /// The signature does not verify.
    #[error("the persona certificate's signature does not verify")]
    BadSignature,
}

/// The time a lookup that needs the network may take before it gives up (the resolver fetches
/// in the background and answers `Pending` meanwhile).
const LOOKUP_WAIT: Duration = Duration::from_secs(4);

/// Signs the persona certificate for a place named by its scope (`chat:<id>`, `dm:<id>`).
/// An error is the reason it could not be signed.
pub type PersonaSigner<'a> = &'a (dyn Fn(&str) -> Result<PersonaCert, String> + Send + Sync);

/// A fresh ULID for a DM the caller creates with a persona (the certificate is scoped to it).
fn new_dm_id() -> String {
    const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let ms = u128::from(crate::rt::unix_ms());
    let value = (ms << 80) | (rand::random::<u128>() & ((1u128 << 80) - 1));
    (0..26)
        .map(|i| CROCKFORD[usize::try_from((value >> (5 * (25 - i))) & 31).unwrap_or(0)] as char)
        .collect()
}

impl<S: ClientStorage> ChatClient<S> {
    /// Joins a community with an invite, as a persona when `persona` is given: the certificate
    /// goes in the join request, so the member is never seen without it (§2.11.6). `domain` is
    /// the invite's host when it is not the home server.
    ///
    /// # Errors
    ///
    /// `INVITE_INVALID`, `BANNED`, `VALIDATION_FAILED` for a certificate the host refuses, or
    /// any API error.
    pub async fn accept_invite_as(
        &self,
        domain: Option<&str>,
        code: &str,
        persona: Option<PersonaSigner<'_>>,
    ) -> ChatResult<JoinedCommunity> {
        let Some(sign) = persona else {
            return match domain {
                Some(d) => self.accept_invite_on(d, code).await,
                None => self.accept_invite(code).await,
            };
        };
        let (host, preview) = match domain {
            Some(d) => (
                self.registry.host(d).await?,
                self.preview_invite_on(d, code).await?,
            ),
            None => (Arc::clone(&self.inner), self.preview_invite(code).await?),
        };
        let community = preview.community["id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let cert = sign(&format!("chat:{community}")).map_err(super::error::ChatError::protocol)?;
        let joined: JoinedCommunity = host
            .api
            .typed(
                Method::POST,
                &api_path!("/invites/{}/accept", code),
                &[],
                Some(&json!({ "persona": cert })),
            )
            .await?;
        let mut view: CommunityView = host
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}", joined.community.id),
                &[],
                None,
            )
            .await?;
        host.route_own(&view.community.id);
        host.remember_view(&mut view)?;
        if !host.home {
            self.registry
                .list_community(&host.host, &joined.community.id, true)
                .await;
        }
        Ok(joined)
    }

    /// Starts a DM with one or more people on the home server, presenting `persona` in it from
    /// the first moment (§2.11.5). If a DM with the person exists already it is returned and
    /// the persona is set on it with [`Self::set_dm_persona`].
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn create_dm_as(
        &self,
        recipients: &[&str],
        name: Option<&str>,
        persona: PersonaSigner<'_>,
    ) -> ChatResult<Channel> {
        self.create_dm_with(recipients, name, Some(persona), None)
            .await
    }

    /// `POST /dms` with a persona, without telling the recipients' providers.
    pub(crate) async fn create_dm_raw_as(
        &self,
        recipients: &[&str],
        name: Option<&str>,
        persona: PersonaSigner<'_>,
    ) -> ChatResult<Channel> {
        let id = new_dm_id();
        let cert = persona(&format!("dm:{id}")).map_err(super::error::ChatError::protocol)?;
        let mut body = json!({ "recipients": recipients, "id": id, "persona": cert });
        if let Some(n) = name {
            body["name"] = json!(n);
        }
        let channel: Channel = self
            .inner
            .api
            .typed(Method::POST, "/dms", &[], Some(&body))
            .await?;
        if channel.id != id {
            self.set_dm_persona(
                &channel.id,
                &persona(&format!("dm:{}", channel.id))
                    .map_err(super::error::ChatError::protocol)?,
            )
            .await?;
        }
        self.inner.remember(&channel)?;
        Ok(channel)
    }

    /// The bytes of a public image kept by the provider of `fid` (its avatar, banner or a
    /// persona's), which may be another server.
    ///
    /// # Errors
    ///
    /// If the provider cannot be reached or has no such image.
    pub async fn download_actor_image(&self, fid: &str, id: &str) -> ChatResult<Vec<u8>> {
        self.provider_api(fid)
            .await?
            .get_bytes(&api_path!("/images/{}", id))
            .await
    }

    /// Sets this actor's bio (plain text, at most 256 characters), or clears it (`None`).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn set_bio(&self, bio: Option<&str>) -> ChatResult<Profile> {
        self.api()
            .typed(
                Method::PATCH,
                "/me/profile",
                &[],
                Some(&json!({ "bio": bio })),
            )
            .await
    }

    /// Sets this actor's banner to an uploaded image, or removes it (`None`).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn set_banner(&self, image: Option<&str>) -> ChatResult<Profile> {
        self.api()
            .typed(
                Method::PATCH,
                "/me/profile",
                &[],
                Some(&json!({ "banner": image })),
            )
            .await
    }

    /// Sets a community's banner to an uploaded image, or removes it (`None`).
    ///
    /// # Errors
    ///
    /// If the caller may not manage the community, or on any API error.
    pub async fn set_community_banner(
        &self,
        community_id: &str,
        image: Option<&str>,
    ) -> ChatResult<Community> {
        self.on_id(community_id)
            .api
            .typed(
                Method::PATCH,
                &api_path!("/communities/{}", community_id),
                &[],
                Some(&json!({ "banner": image })),
            )
            .await
    }

    /// Presents a persona in a DM with a certificate for it
    /// ([`crate::personas::dm_cert`]); the DM's host checks it like a community's (§2.11.5).
    ///
    /// # Errors
    ///
    /// `SIGNATURE_INVALID` for a certificate the host cannot verify, and other API errors.
    pub async fn set_dm_persona(
        &self,
        channel_id: &str,
        cert: &PersonaCert,
    ) -> ChatResult<Channel> {
        let body = serde_json::to_value(cert)
            .map_err(|e| super::error::ChatError::protocol(e.to_string()))?;
        self.on_id(channel_id)
            .api
            .typed(
                Method::PUT,
                &api_path!("/dms/{}/recipients/@me/persona", channel_id),
                &[],
                Some(&body),
            )
            .await
    }

    /// Goes back to the root identity in a DM.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn clear_dm_persona(&self, channel_id: &str) -> ChatResult<Channel> {
        self.on_id(channel_id)
            .api
            .typed(
                Method::DELETE,
                &api_path!("/dms/{}/recipients/@me/persona", channel_id),
                &[],
                None,
            )
            .await
    }

    /// Checks a persona certificate found in `scope` (`chat:<community id>` or `dm:<channel
    /// id>`) as every reader must before showing it (§2.11.4): the scope, the time rules, and
    /// the signature with the key of the ID-Cert it names, which must chain to the actor's home
    /// server (valid when the certificate was issued) and belong to a session that was not
    /// revoked by then. Returns the persona's profile to show.
    ///
    /// # Errors
    ///
    /// [`PersonaRejected`]; show the root identity.
    pub async fn verify_persona(
        &self,
        cert: &PersonaCert,
        scope: &str,
    ) -> Result<PersonaProfile, PersonaRejected> {
        let st = cert.statement();
        if st.scope() != scope {
            return Err(PersonaRejected::WrongScope);
        }
        let now = super::now_ms() / 1000;
        st.check_validity(now).map_err(PersonaRejected::Time)?;
        let certs = self.session_certs(st.fid(), st.session_id()).await?;
        let id_cert = certs
            .certs
            .iter()
            .find(|c| c.serial().to_decimal() == st.cert_serial())
            .ok_or(PersonaRejected::Unknown)?;
        // Valid when the persona was issued, as for a message sent then.
        if id_cert.verify(&certs.home_server, st.issued_at()).is_err()
            || certs
                .revoked_at
                .is_some_and(|r| r <= st.issued_at().saturating_mul(1000))
        {
            return Err(PersonaRejected::Untrusted);
        }
        cert.verify_key(id_cert.public_key())
            .map_err(|_| PersonaRejected::BadSignature)?;
        Ok(st.profile().clone())
    }

    /// The certificates of a session, waiting a moment for a resolver that fetches them.
    async fn session_certs(
        &self,
        fid: &harmony_core::fid::Fid,
        session: &harmony_core::session_id::SessionId,
    ) -> Result<harmony_e2ee::SessionCerts, PersonaRejected> {
        let deadline = crate::rt::Instant::now() + LOOKUP_WAIT;
        loop {
            match self.resolver().session_certs(fid, session) {
                Lookup::Found(certs) => return Ok(certs),
                Lookup::NotFound => return Err(PersonaRejected::Unknown),
                Lookup::Pending if crate::rt::Instant::now() >= deadline => {
                    return Err(PersonaRejected::Unknown);
                }
                Lookup::Pending => crate::rt::sleep(Duration::from_millis(100)).await,
            }
        }
    }
}
