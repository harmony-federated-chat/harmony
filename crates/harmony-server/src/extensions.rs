// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The extension registry (core §13).
//!
//! Every p2 extension the server serves, including Harmony's own `harmony-chat` and
//! `harmony-admin`, is an [`Extension`](crate::Extension) handed to [`ExtensionRegistry`]. The
//! registry checks, once at startup:
//!
//! - a namespace and version is registered once (§13.3);
//! - base paths do not overlap, so no extension changes routes of another (§13.5);
//! - every dependency is registered in a version that fits and is not yanked (§13.4), and
//!   dependencies do not form a cycle.
//!
//! It then mounts the routes and builds the capability entries (§5.7): one per namespace, its
//! versions oldest first, yanked ones (§13.3.1) apart under `yanked`, and the dependencies by
//! version. A yanked version stays mounted, because yanking only deprecates it.
//!
//! Dependencies on the core namespace are not checked: core is always present, and its
//! version `1.0-beta.16` is not Semantic Versioning.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::Router;
use harmony_core::extension::Version;

use crate::{
    AppState,
    capabilities::{CORE_NAMESPACE, Capabilities, Capability, Dependency, Extension},
};

/// Why a set of extensions cannot be served.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistryError {
    /// A namespace and version was registered twice.
    DuplicateVersion {
        /// The namespace.
        namespace: String,
        /// The version.
        version: String,
    },
    /// Two base paths are equal or one lies below the other (§13.5).
    PathConflict {
        /// One base path.
        first: String,
        /// The other.
        second: String,
    },
    /// A dependency's namespace is not registered.
    MissingDependency {
        /// The extension, as `namespace version`.
        extension: String,
        /// The namespace it needs.
        dependency: String,
    },
    /// The dependency is registered, but no version fits.
    UnsatisfiedDependency {
        /// The extension, as `namespace version`.
        extension: String,
        /// The namespace it needs.
        dependency: String,
        /// The requirement as written.
        wanted: String,
        /// The registered versions.
        available: Vec<String>,
    },
    /// Only yanked versions of the dependency fit.
    YankedDependency {
        /// The extension, as `namespace version`.
        extension: String,
        /// The namespace it needs.
        dependency: String,
        /// The requirement as written.
        wanted: String,
    },
    /// Extensions depend on each other in a circle.
    Cycle {
        /// A namespace on the cycle.
        namespace: String,
    },
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateVersion { namespace, version } => {
                write!(f, "extension {namespace} {version} is registered twice")
            }
            Self::PathConflict { first, second } => {
                write!(f, "extension base paths {first} and {second} overlap")
            }
            Self::MissingDependency {
                extension,
                dependency,
            } => write!(
                f,
                "{extension} depends on {dependency}, which is not registered"
            ),
            Self::UnsatisfiedDependency {
                extension,
                dependency,
                wanted,
                available,
            } => write!(
                f,
                "{extension} needs {dependency} {wanted}, only {available:?} is registered"
            ),
            Self::YankedDependency {
                extension,
                dependency,
                wanted,
            } => write!(
                f,
                "{extension} needs {dependency} {wanted}, which only fits yanked versions"
            ),
            Self::Cycle { namespace } => {
                write!(f, "extension {namespace} takes part in a dependency cycle")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// The validated set of extensions of a server.
pub struct ExtensionRegistry {
    extensions: Vec<Extension>,
}

impl ExtensionRegistry {
    /// Validates `extensions`.
    ///
    /// # Errors
    ///
    /// The first [`RegistryError`] found.
    pub fn new(extensions: Vec<Extension>) -> Result<Self, RegistryError> {
        let label = |e: &Extension| {
            format!(
                "{} {}",
                e.capability.namespace,
                e.capability.versions.join(",")
            )
        };

        let mut seen = HashSet::new();
        for e in &extensions {
            for version in &e.capability.versions {
                if !seen.insert((e.capability.namespace.clone(), version.clone())) {
                    return Err(RegistryError::DuplicateVersion {
                        namespace: e.capability.namespace.clone(),
                        version: version.clone(),
                    });
                }
            }
        }
        for (i, a) in extensions.iter().enumerate() {
            for b in &extensions[i + 1..] {
                let overlap = |x: &str, y: &str| x == y || x.starts_with(&format!("{y}/"));
                if overlap(&a.base_path, &b.base_path) || overlap(&b.base_path, &a.base_path) {
                    return Err(RegistryError::PathConflict {
                        first: a.base_path.clone(),
                        second: b.base_path.clone(),
                    });
                }
            }
        }

        // namespace -> (version, yanked)
        let mut by_namespace: HashMap<&str, Vec<(&Version, bool)>> = HashMap::new();
        for e in &extensions {
            if let Some(v) = &e.version {
                by_namespace
                    .entry(&e.capability.namespace)
                    .or_default()
                    .push((v, e.yanked));
            }
        }
        for e in &extensions {
            for (namespace, wanted) in &e.dependencies {
                if namespace == CORE_NAMESPACE {
                    continue;
                }
                let Some(versions) = by_namespace.get(namespace.as_str()) else {
                    return Err(RegistryError::MissingDependency {
                        extension: label(e),
                        dependency: namespace.clone(),
                    });
                };
                if versions
                    .iter()
                    .any(|(v, yanked)| !yanked && wanted.matches(v))
                {
                    continue;
                }
                return Err(if versions.iter().any(|(v, _)| wanted.matches(v)) {
                    RegistryError::YankedDependency {
                        extension: label(e),
                        dependency: namespace.clone(),
                        wanted: wanted.to_string(),
                    }
                } else {
                    RegistryError::UnsatisfiedDependency {
                        extension: label(e),
                        dependency: namespace.clone(),
                        wanted: wanted.to_string(),
                        available: versions.iter().map(|(v, _)| v.to_string()).collect(),
                    }
                });
            }
        }

        check_cycles(&extensions)?;
        Ok(Self { extensions })
    }

    /// The capability entries, one per namespace in order of first registration.
    #[must_use]
    pub fn capabilities(&self) -> Vec<Capability> {
        let mut order: Vec<&str> = Vec::new();
        let mut by_namespace: HashMap<&str, Vec<&Extension>> = HashMap::new();
        for e in &self.extensions {
            let list = by_namespace.entry(&e.capability.namespace).or_default();
            if list.is_empty() {
                order.push(&e.capability.namespace);
            }
            list.push(e);
        }
        order
            .into_iter()
            .map(|namespace| {
                let mut group = by_namespace.remove(namespace).unwrap_or_default();
                // Oldest first; versions that are not Semantic Versioning keep their place.
                group.sort_by(|a, b| a.version.cmp(&b.version));
                let mut capability = Capability::new(namespace, std::iter::empty::<String>());
                for e in group {
                    let (live, yanked): (Vec<_>, Vec<_>) = e
                        .capability
                        .versions
                        .iter()
                        .map(|v| (v.clone(), e.yanked))
                        .partition(|(_, y)| !y);
                    capability.versions.extend(live.into_iter().map(|(v, _)| v));
                    capability.yanked.extend(yanked.into_iter().map(|(v, _)| v));
                    if !e.dependencies.is_empty() {
                        let deps: Vec<Dependency> = e
                            .dependencies
                            .iter()
                            .map(|(ns, req)| Dependency {
                                namespace: ns.clone(),
                                version: req.to_string(),
                            })
                            .collect();
                        for v in &e.capability.versions {
                            capability.dependencies.insert(v.clone(), deps.clone());
                        }
                    }
                }
                capability
            })
            .collect()
    }

    /// Mounts every extension's routes on `app` and lists capabilities and endpoints in
    /// `capabilities`.
    pub fn mount(
        self,
        mut app: Router<AppState>,
        capabilities: &mut Capabilities,
    ) -> Router<AppState> {
        for capability in self.capabilities() {
            capabilities.register_capability(capability);
        }
        let mut endpoints = BTreeMap::new();
        for (i, e) in self.extensions.iter().enumerate() {
            endpoints.insert(i, e.endpoints.clone());
        }
        for (i, e) in self.extensions.into_iter().enumerate() {
            for endpoint in endpoints.remove(&i).unwrap_or_default() {
                capabilities.register_endpoint(endpoint);
            }
            app = app.nest(&e.base_path, e.router);
        }
        app
    }
}

/// Cycles between namespaces: repeatedly drop namespaces nothing remains to wait for.
fn check_cycles(extensions: &[Extension]) -> Result<(), RegistryError> {
    let mut waits: HashMap<&str, HashSet<&str>> = HashMap::new();
    for e in extensions {
        let entry = waits.entry(&e.capability.namespace).or_default();
        for (dep, _) in &e.dependencies {
            if dep != CORE_NAMESPACE {
                entry.insert(dep);
            }
        }
    }
    loop {
        let done: Vec<&str> = waits
            .iter()
            .filter(|(_, deps)| deps.is_empty())
            .map(|(ns, _)| *ns)
            .collect();
        if done.is_empty() {
            break;
        }
        for ns in done {
            waits.remove(ns);
            for deps in waits.values_mut() {
                deps.remove(ns);
            }
        }
    }
    if let Some(namespace) = waits.keys().min() {
        return Err(RegistryError::Cycle {
            namespace: (*namespace).to_owned(),
        });
    }

    Ok(())
}
