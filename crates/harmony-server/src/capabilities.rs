// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The capability registry (core §5.7). Every feature registers what it
//! supports here, and `GET /.p2/core/v1/capabilities` serves the result, so a
//! later milestone only adds entries and never touches the route.

use std::collections::BTreeMap;

use axum::{Router, http::Method};
use harmony_core::extension::{Version, VersionReq};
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
    /// Supported versions of it, oldest first. Yanked versions are not listed here.
    pub versions: Vec<String>,
    /// Versions that are still served but yanked (§13.3.1): clients SHOULD NOT start using them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub yanked: Vec<String>,
    /// What each version depends on (§13.4), by version.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, Vec<Dependency>>,
}

/// A dependency of an extension version (§13.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Dependency {
    /// The namespace of the extension depended on.
    pub namespace: String,
    /// The accepted versions, in the short syntax of §13.4 (`1`, `1.0` or `1.0.0`).
    pub version: String,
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
            yanked: Vec::new(),
            dependencies: BTreeMap::new(),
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
///
/// One `Extension` is one version of one namespace. Hand them to
/// [`ExtensionRegistry`](crate::extensions::ExtensionRegistry), which checks versions and
/// dependencies, mounts the routes and builds the capability entries.
pub struct Extension {
    pub(crate) base_path: String,
    pub(crate) capability: Capability,
    /// The parsed version; `None` for extensions made with [`Extension::new`] whose version is
    /// not Semantic Versioning. Those cannot be depended on.
    pub(crate) version: Option<Version>,
    pub(crate) yanked: bool,
    pub(crate) dependencies: Vec<(String, VersionReq)>,
    pub(crate) endpoints: Vec<Endpoint>,
    pub(crate) router: Router<AppState>,
}

impl Extension {
    /// Creates an extension that serves `router` below `base_path`.
    ///
    /// Prefer [`Extension::versioned`], which checks that the version is Semantic Versioning.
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
        check_base_path(&base_path);
        let version = match capability.versions.as_slice() {
            [one] => one.parse().ok(),
            _ => None,
        };
        Self {
            base_path,
            capability,
            version,
            yanked: false,
            dependencies: Vec::new(),
            endpoints: Vec::new(),
            router,
        }
    }

    /// Creates version `version` of the extension `namespace` (§13.3), served below `base_path`.
    ///
    /// # Panics
    ///
    /// Panics on a bad base path (see [`Extension::new`]) or a version that is not Semantic
    /// Versioning 2.0.0.
    #[must_use]
    pub fn versioned(
        namespace: impl Into<String>,
        version: &str,
        base_path: impl Into<String>,
        router: Router<AppState>,
    ) -> Self {
        let parsed: Version = version
            .parse()
            .unwrap_or_else(|e| panic!("extension version must be Semantic Versioning: {e}"));
        let mut extension = Self::new(base_path, Capability::new(namespace, [version]), router);
        extension.version = Some(parsed);
        extension
    }

    /// Marks this version as yanked (§13.3.1): still served, but advertised as yanked.
    #[must_use]
    pub fn yanked(mut self) -> Self {
        self.yanked = true;
        self
    }

    /// Declares a dependency on another extension (§13.4). `requirement` uses the syntax `1`,
    /// `1.0` or `1.0.0`.
    ///
    /// # Panics
    ///
    /// Panics if `requirement` is malformed.
    #[must_use]
    pub fn depends_on(mut self, namespace: impl Into<String>, requirement: &str) -> Self {
        let requirement = requirement
            .parse()
            .unwrap_or_else(|e| panic!("dependency requirement: {e}"));
        self.dependencies.push((namespace.into(), requirement));
        self
    }

    /// Lists an endpoint of this extension in the capabilities response.
    #[must_use]
    pub fn endpoint(mut self, endpoint: Endpoint) -> Self {
        self.endpoints.push(endpoint);
        self
    }

    /// Moves the extension to another base path (tests of conflicts).
    #[doc(hidden)]
    pub fn set_base_path(&mut self, base_path: impl Into<String>) {
        let base_path = base_path.into();
        check_base_path(&base_path);
        self.base_path = base_path;
    }
}

fn check_base_path(base_path: &str) {
    assert!(
        base_path.starts_with("/.p2/") && !base_path.ends_with('/'),
        "extension base path must look like /.p2/<namespace>/<version>, got {base_path:?}"
    );
    assert!(
        !(base_path == "/.p2/core" || base_path.starts_with("/.p2/core/")),
        "extension base path must not be under the core namespace /.p2/core, got {base_path:?}"
    );
}
