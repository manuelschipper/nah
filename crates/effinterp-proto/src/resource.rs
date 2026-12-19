//! Resource expression wire contract and normalization entry points.

mod display;
mod family;
mod filesystem_path;
mod identity;
mod normalization;
mod shell_properties;
mod unwalked_spelling;

use serde::{Deserialize, Serialize};

pub use display::{display_identity, display_resource, display_resource_with_scope};
pub use family::{ResourceFamily, identity_family, resource_domain, selector_family};
pub use filesystem_path::{
    PathPlatform, fold_fs_join, is_absolute_path, normalize_path, path_comparison_text,
    windows_local_path,
};
pub use identity::{
    ArtifactEcosystem, ArtifactReference, ContainerStorage, KubernetesNamespace, RegistryHive,
    ResourceIdentity,
};
pub(crate) use normalization::normalize_identity;
pub use normalization::{canonical_environment_name, normalize_container_runtime};
pub use unwalked_spelling::{UNWALKED_SPELLING, unwalked_spelling};

use normalization::normalize_resource_context;

pub(crate) const MAX_PROCESS_ARGV: usize = 64;

/// A bounded expression tree describing an effect's target. Unresolvable
/// targets widen to `Pattern` or `Unresolved`; they never disappear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "expr", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResourceExpr {
    /// A typed identity; nested namespace fields may still be unknown.
    Concrete {
        identity: ResourceIdentity,
    },
    Literal {
        value: String,
    },
    /// A caller- or function-parameter reference.
    Parameter {
        name: String,
    },
    /// An environment variable reference.
    Environment {
        name: String,
    },
    /// Property selection on another expression, e.g. `tenant.id`.
    Property {
        base: Box<ResourceExpr>,
        name: String,
    },
    /// Path or identifier concatenation of the parts in order.
    Join {
        parts: Vec<ResourceExpr>,
    },
    /// Exactly one of a finite set of alternatives.
    Union {
        alternatives: Vec<ResourceExpr>,
    },
    /// A bounded pattern over a family, e.g. glob `/tmp/build-*`.
    Pattern {
        pattern: crate::ResourcePattern,
    },
    /// Known family, unknown identity.
    Unresolved {
        family: ResourceFamily,
    },
}

/// Pure canonicalization for the resource value language. Join fragments keep
/// their lexical path text until composition is complete; roots and typed
/// identity fields are normalized, and unions are sorted and deduplicated.
///
/// Process argv truncation: normalization is lossy for long command lines. A
/// process identity with more than 64 argv entries keeps its first 63 and ends
/// with an unresolved `process` entry, which relations report as
/// [`MatchReason::TruncatedArgv`](crate::MatchReason::TruncatedArgv). The exact tail is gone, so
/// processes differing only past that point share one normalized identity (and
/// effect ID); inspect the original arguments before normalizing if the tail
/// matters.
pub fn normalize_resource(expr: ResourceExpr, platform: PathPlatform) -> ResourceExpr {
    normalize_resource_context(expr, platform, false)
}

/// Construct an exact path when its base is known, otherwise retain the cwd
/// derivation as a join.
pub fn filesystem_path(
    path: impl Into<String>,
    cwd: Option<ResourceExpr>,
    platform: PathPlatform,
) -> ResourceExpr {
    let path = path.into();
    let leaf = ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath {
            path: normalize_path(&path, platform),
        },
    };
    if is_absolute_path(&path, platform) {
        leaf
    } else {
        normalize_resource(
            ResourceExpr::Join {
                parts: vec![
                    cwd.unwrap_or_else(|| ResourceExpr::Parameter {
                        name: "cwd".to_string(),
                    }),
                    leaf,
                ],
            },
            platform,
        )
    }
}
