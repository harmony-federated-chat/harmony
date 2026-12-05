// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Routes under `/.p2/core/v1/`.

use std::sync::Arc;

use axum::{Extension, Json, Router, routing::get};

use super::{bot_token, device, federation, idcert, keymaterial, migration, personas, services};
use crate::{
    AppState,
    capabilities::{
        CORE_BASE_PATH, CORE_NAMESPACE, CORE_VERSION, Capabilities, Capability, Endpoint,
    },
    idp::SCIM_BASE_PATH,
    scim,
};

/// Registers core's own capability and endpoints. Other features do the same
/// from their own module.
pub fn register(capabilities: &mut Capabilities) {
    capabilities.register_capability(Capability::new(CORE_NAMESPACE, [CORE_VERSION]));
    capabilities.register_endpoint(Endpoint::get(format!("{CORE_BASE_PATH}/capabilities")));
    super::auth::register(capabilities);
    bot_token::register(capabilities);
    device::register(capabilities);
    idcert::register(capabilities);
    federation::register(capabilities);
    services::register(capabilities);
    personas::register(capabilities);
    keymaterial::register(capabilities);
    migration::register(capabilities);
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
        .merge(bot_token::routes())
        .merge(device::routes())
        // The server's ID-Cert is what §5.2 point 5 checks for discovery
        // through a different domain; see `idcert`.
        .merge(idcert::routes())
        .merge(federation::routes())
        .merge(services::routes())
        .merge(personas::routes())
        .merge(keymaterial::routes())
        .merge(migration::routes())
}

async fn capabilities(
    Extension(capabilities): Extension<Arc<Capabilities>>,
) -> Json<Arc<Capabilities>> {
    Json(capabilities)
}
