// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Identity provider integration. Harmony is a confidential OIDC client and a
//! SCIM service provider of its identity provider (polyproto core sections 6.1 and 6.2).

pub mod pocket_id;

/// Path of the OIDC redirect URI, below the server's public URL. Core 6.1 does
/// not fix a path; it lives under the polyproto base path `/.p2/core/v1/`
/// (core section 1) so that the reverse proxy needs no extra rule.
pub const OIDC_CALLBACK_PATH: &str = "/.p2/core/v1/auth/oidc/callback";

/// Path of the OIDC back-channel logout endpoint, below the server's URL.
pub const OIDC_BACKCHANNEL_LOGOUT_PATH: &str = "/.p2/core/v1/auth/oidc/backchannel-logout";

/// Base path of Harmony's SCIM 2.0 service provider (core 6.2). The provider appends
/// `/Users`, `/Groups` and so on, so the full resource URLs are
/// `<base>/Users`. The endpoints themselves arrive with milestone M3; until
/// then the identity provider's sync fails, which the bootstrap tolerates.
pub const SCIM_BASE_PATH: &str = "/.p2/core/v1/scim/v2";
