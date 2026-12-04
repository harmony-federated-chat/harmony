// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The capability registry (core §5.7). Every feature registers what it
//! supports here, and `GET /.p2/core/v1/capabilities` serves the result, so a
//! later milestone only adds entries and never touches the route.

use axum::{Router, http::Method};
use serde::Serialize;

use crate::AppState;

/// The namespace of polyproto-core (see the spec's header table).
pub const CORE_NAMESPACE: &str = "urn:oid:1.3.6.1.4.1.61536.1.1";
/// The core spec version this server implements.
pub const CORE_VERSION: &str = "1.0-beta.16";
/// Base path of the core routes.
pub const CORE_BASE_PATH: &str = "/.p2/core/v1";

/// A supported protocol or extension.
#[derive(Clone, Debug, Serialize)]
pub struct Capability {
    /// Extension namespace URI (§3.5).
    pub namespace: String,
    /// Supported versions of it.
    pub versions: Vec<String>,
}

impl Capability {
    /// Creates a capability.
    pub fn new<V: Into<String>>(
        namespace: impl Into<String>,
        versions: impl IntoIterator<Item = V>,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            versions: versions.into_iter().map(Into::into).collect(),
        }
    }
}

/// An API endpoint the server supports.
#[derive(Clone, Debug, Serialize)]
pub struct Endpoint {
    /// HTTP method.
    pub method: String,
    /// Absolute path.
    pub path: String,
}

impl Endpoint {
    /// Creates an endpoint.
    pub fn new(method: &Method, path: impl Into<String>) -> Self {
        Self {
            method: method.to_string(),
            path: path.into(),
        }
    }

    /// A `GET` endpoint.
    pub fn get(path: impl Into<String>) -> Self {
        Self::new(&Method::GET, path)
    }

    /// A `POST` endpoint.
    pub fn post(path: impl Into<String>) -> Self {
        Self::new(&Method::POST, path)
    }

    /// A `PUT` endpoint.
    pub fn put(path: impl Into<String>) -> Self {
        Self::new(&Method::PUT, path)
    }

    /// A `DELETE` endpoint.
    pub fn delete(path: impl Into<String>) -> Self {
        Self::new(&Method::DELETE, path)
    }
}

/// What the server supports. Built once at startup.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Capabilities {
    /// Supported protocols and extensions, in registration order.
    pub capabilities: Vec<Capability>,
    /// Supported endpoints, in registration order.
    pub endpoints: Vec<Endpoint>,
}

impl Capabilities {
    /// Adds a capability.
    pub fn register_capability(&mut self, capability: Capability) {
        self.capabilities.push(capability);
    }

    /// Adds an endpoint.
    pub fn register_endpoint(&mut self, endpoint: Endpoint) {
        self.endpoints.push(endpoint);
    }
}

/// A protocol extension mounted under its own `/.p2/...` base path (§13.5).
pub struct Extension {
    pub(crate) base_path: String,
    pub(crate) capability: Capability,
    pub(crate) endpoints: Vec<Endpoint>,
    pub(crate) router: Router<AppState>,
}

impl Extension {
    /// Creates an extension that serves `router` below `base_path`.
    ///
    /// # Panics
    ///
    /// Panics if the base path is not below `/.p2/` or collides with core,
    /// because that is a programming error found at startup.
    #[must_use]
    pub fn new(
        base_path: impl Into<String>,
        capability: Capability,
        router: Router<AppState>,
    ) -> Self {
        let base_path = base_path.into();
        assert!(
            base_path.starts_with("/.p2/") && !base_path.ends_with('/'),
            "extension base path must look like /.p2/<namespace>/<version>, got {base_path:?}"
        );
        assert!(
            !(base_path == "/.p2/core" || base_path.starts_with("/.p2/core/")),
            "extension base path must not be under the core namespace /.p2/core, got {base_path:?}"
        );
        Self {
            base_path,
            capability,
            endpoints: Vec::new(),
            router,
        }
    }

    /// Lists an endpoint of this extension in the capabilities response.
    #[must_use]
    pub fn endpoint(mut self, endpoint: Endpoint) -> Self {
        self.endpoints.push(endpoint);
        self
    }
}
