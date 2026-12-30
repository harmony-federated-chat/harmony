// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Extension and capability discovery (core §5.7, §13) from the client's side.
//!
//! [`fetch`] reads a server's capabilities response. [`ServerCapabilities::negotiate`] then
//! tells whether the server offers an extension in a version the client can speak, before the
//! client uses any of its routes. Yanked versions (§13.3.1) are never negotiated: the server
//! still serves them, but a client SHOULD NOT start using them.

use std::collections::BTreeMap;

use harmony_core::extension::{ExtensionError, Version, VersionReq, negotiate};
use serde::Deserialize;

use crate::login::LoginError;

const CAPABILITIES: &str = "/.p2/core/v1/capabilities";

/// A dependency of an extension version (§13.4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Dependency {
    /// The namespace of the extension depended on.
    pub namespace: String,
    /// The accepted versions, in the short syntax of §13.4.
    pub version: String,
}

/// One protocol or extension a server supports.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExtensionInfo {
    /// The extension's namespace.
    pub namespace: String,
    /// The supported versions, yanked ones excluded.
    #[serde(default)]
    pub versions: Vec<String>,
    /// Versions the server still serves but has yanked.
    #[serde(default)]
    pub yanked: Vec<String>,
    /// The dependencies of each version.
    #[serde(default)]
    pub dependencies: BTreeMap<String, Vec<Dependency>>,
}

/// An API endpoint the server lists.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EndpointInfo {
    /// HTTP method.
    pub method: String,
    /// Absolute path.
    pub path: String,
}

/// What a server says it supports (core §5.7).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ServerCapabilities {
    /// Protocols and extensions.
    #[serde(default)]
    pub capabilities: Vec<ExtensionInfo>,
    /// Endpoints.
    #[serde(default)]
    pub endpoints: Vec<EndpointInfo>,
}

fn versions(list: &[String]) -> impl Iterator<Item = Version> + '_ {
    // A version that is not Semantic Versioning (core's `1.0-beta.16`) cannot be negotiated.
    list.iter().filter_map(|v| v.parse().ok())
}

impl ServerCapabilities {
    /// Reads a capabilities response body.
    ///
    /// # Errors
    ///
    /// [`LoginError::Protocol`] if the body is not a capabilities response.
    pub fn parse(body: &[u8]) -> Result<Self, LoginError> {
        serde_json::from_slice(body).map_err(|e| LoginError::Protocol(e.to_string()))
    }

    /// The entry of `namespace`, if the server supports it.
    #[must_use]
    pub fn extension(&self, namespace: &str) -> Option<&ExtensionInfo> {
        self.capabilities.iter().find(|c| c.namespace == namespace)
    }

    /// Whether the server lists the endpoint.
    #[must_use]
    pub fn has_endpoint(&self, method: &str, path: &str) -> bool {
        self.endpoints
            .iter()
            .any(|e| e.method == method && e.path == path)
    }

    /// The version of `namespace` to use: the highest one that satisfies `wanted` and is not
    /// yanked (§13.4).
    ///
    /// # Errors
    ///
    /// [`ExtensionError::Missing`] if the server lacks the extension,
    /// [`ExtensionError::IncompatibleVersion`] if no offered version fits, and
    /// [`ExtensionError::Yanked`] if only a yanked one does.
    pub fn negotiate(
        &self,
        namespace: &str,
        wanted: &VersionReq,
    ) -> Result<Version, ExtensionError> {
        let info = self
            .extension(namespace)
            .ok_or_else(|| ExtensionError::Missing {
                namespace: namespace.to_owned(),
            })?;
        negotiate(
            namespace,
            wanted,
            versions(&info.versions),
            versions(&info.yanked),
        )
    }
}

/// Asks the server at `server_url` what it supports.
///
/// # Errors
///
/// [`LoginError::InvalidUrl`], transport errors, [`LoginError::Server`] for a non-success
/// status and [`LoginError::Protocol`] for an answer that is not a capabilities response.
pub async fn fetch(
    http: &reqwest::Client,
    server_url: &str,
) -> Result<ServerCapabilities, LoginError> {
    let base = crate::login::base(server_url)?;
    let response = http
        .get(format!("{base}{CAPABILITIES}"))
        .timeout(crate::rt::REQUEST_LIMIT)
        .send()
        .await?;
    let status = response.status().as_u16();
    let body = response.bytes().await?;
    if !(200..300).contains(&status) {
        return Err(LoginError::Server {
            status,
            code: String::new(),
            detail: String::new(),
        });
    }
    ServerCapabilities::parse(&body)
}
