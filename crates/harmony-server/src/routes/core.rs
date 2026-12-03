// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Routes under `/.p2/core/v1/`.

use std::sync::Arc;

use axum::{Extension, Json, Router, routing::get};

use crate::{
    AppState,
    capabilities::{
        CORE_BASE_PATH, CORE_NAMESPACE, CORE_VERSION, Capabilities, Capability, Endpoint,
    },
    error::{ApiError, ErrorCode},
    idp::SCIM_BASE_PATH,
    scim,
};

/// Registers core's own capability and endpoints. Other features do the same
/// from their own module.
pub fn register(capabilities: &mut Capabilities) {
    capabilities.register_capability(Capability::new(CORE_NAMESPACE, [CORE_VERSION]));
    capabilities.register_endpoint(Endpoint::get(format!("{CORE_BASE_PATH}/capabilities")));
    super::auth::register(capabilities);
    scim::register(capabilities);
}

pub fn routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .nest(
            SCIM_BASE_PATH
                .strip_prefix(CORE_BASE_PATH)
                .expect("SCIM lives below core"),
            scim::routes(state),
        )
        .route("/capabilities", get(capabilities))
        .merge(super::auth::routes())
        // HOOK(server-identity): replace this stub with the server's ID-Cert
        // once server identity keys exist. §5.2 point 5 requires it for
        // discovery through a different domain. Not listed in capabilities
        // until it is real.
        .route("/idcert/server", get(server_idcert))
}

async fn capabilities(
    Extension(capabilities): Extension<Arc<Capabilities>>,
) -> Json<Arc<Capabilities>> {
    Json(capabilities)
}

async fn server_idcert() -> ApiError {
    ApiError::new(ErrorCode::NotImplemented).detail("the server certificate is not available yet")
}
