use super::{Match, MatchReason, Proof, RelationEvaluator, and, truth, unknown, yes};
use crate::{ExecutionRealm, PathPlatform, ResourceExpr, ResourceIdentity, ResourcePattern};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualifiedIdentity {
    #[serde(default)]
    pub realm: ExecutionRealm,
    pub identity: ResourceIdentity,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualifiedExpr {
    #[serde(default)]
    pub realm: ExecutionRealm,
    pub expr: ResourceExpr,
}

/// Realm matching can be indeterminate when a Kubernetes namespace or
/// container, or a chroot host root, is absent.
pub(super) fn realm_match(a: &ExecutionRealm, b: &ExecutionRealm) -> Match {
    let a = serde_json::to_value(a).expect("realm");
    let b = serde_json::to_value(b).expect("realm");
    let mut result = compare_json(&a, &b);
    if a.get("realm") == b.get("realm")
        && a.get("realm").and_then(serde_json::Value::as_str) == Some("kubernetes")
        && ["namespace", "container"]
            .iter()
            .any(|key| a.get(key).is_none() || b.get(key).is_none())
    {
        result = and(result, unknown(MatchReason::UnderqualifiedRealm));
    }
    if a.get("realm") == b.get("realm")
        && a.get("realm").and_then(serde_json::Value::as_str) == Some("chroot")
        && (a.get("host_root").is_none() || b.get("host_root").is_none())
    {
        result = and(result, unknown(MatchReason::UnderqualifiedRealm));
    }
    match result {
        Match::Indeterminate { .. } => unknown(MatchReason::UnderqualifiedRealm),
        other => other,
    }
}
fn compare_json(a: &serde_json::Value, b: &serde_json::Value) -> Match {
    use serde_json::Value;
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            let keys: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).collect();
            keys.into_iter().fold(yes(), |result, key| {
                and(
                    result,
                    compare_json(
                        a.get(key).unwrap_or(&Value::Null),
                        b.get(key).unwrap_or(&Value::Null),
                    ),
                )
            })
        }
        (Value::Null, Value::Null) => yes(),
        (Value::Null, _) | (_, Value::Null) => unknown(MatchReason::UnderqualifiedFields),
        _ => truth(a == b),
    }
}
impl RelationEvaluator<'_> {
    /// Exact identity matching preserves the supplied order of nested union
    /// alternatives so proof indexes still refer to that input.
    pub(super) fn exact_identity_match(
        &mut self,
        identity: &ResourceIdentity,
        expected: &ResourceIdentity,
    ) -> Match {
        if let Err(reason) = self
            .budget
            .serialized(identity)
            .and_then(|_| self.budget.serialized(expected))
        {
            return unknown(reason);
        }
        if crate::identity_family(identity) != crate::identity_family(expected) {
            return Match::NotSatisfied;
        }
        // An unstated cloud ID may name the other resource or another one.
        if [identity, expected]
            .iter()
            .any(|identity| matches!(identity, ResourceIdentity::CloudResource { id: None, .. }))
        {
            return unknown(MatchReason::UnderqualifiedFields);
        }
        if let (ResourceIdentity::FsPath { path: a }, ResourceIdentity::FsPath { path: b }) =
            (identity, expected)
        {
            return match (
                self.bound_fs_path(a.clone(), vec![]),
                self.bound_fs_path(b.clone(), vec![]),
            ) {
                (Ok((a, mut proof)), Ok((b, other))) => {
                    proof.extend(other);
                    and(
                        truth(a == b),
                        Match::Satisfied {
                            proof: Proof { steps: proof },
                        },
                    )
                }
                (Err(reason), _) | (_, Err(reason)) => unknown(reason),
            };
        }
        if let (
            ResourceIdentity::Process {
                executable: a,
                argv,
                path: ap,
                cwd: ac,
            },
            ResourceIdentity::Process {
                executable: b,
                argv: expected,
                path: bp,
                cwd: bc,
            },
        ) = (identity, expected)
        {
            let mut result = truth(a == b);
            result = and(
                result,
                compare_json(&serde_json::json!(ap), &serde_json::json!(bp)),
            );
            result = and(
                result,
                if argv.iter().chain(expected).any(is_truncated_process_arg) {
                    unknown(MatchReason::TruncatedArgv)
                } else {
                    truth(argv.len() == expected.len())
                },
            );
            let previous_cwd = self.local_cwd.take();
            self.local_cwd = ac
                .as_ref()
                .and_then(|cwd| self.bound_resource_text(cwd, true).ok())
                .and_then(|(value, steps)| self.bound_fs_path(value, steps).ok());
            for (arg, expected) in argv.iter().zip(expected) {
                result = and(result, self.match_argument_expr(arg, expected));
            }
            self.local_cwd = previous_cwd;
            result = and(
                result,
                self.compare_value(&serde_json::json!(ac), &serde_json::json!(bc)),
            );
            return result;
        }
        if let (
            ResourceIdentity::GitRepository {
                worktree: a,
                git_dir: ad,
                pathspec: ap,
            },
            ResourceIdentity::GitRepository {
                worktree: b,
                git_dir: bd,
                pathspec: bp,
            },
        ) = (identity, expected)
        {
            let mut result = and(
                self.compare_value(&serde_json::json!(a), &serde_json::json!(b)),
                self.compare_value(&serde_json::json!(ad), &serde_json::json!(bd)),
            );
            let previous_cwd = self.local_cwd.take();
            self.local_cwd = a
                .as_ref()
                .and_then(|worktree| self.bound_resource_text(worktree, true).ok())
                .and_then(|(value, steps)| self.bound_fs_path(value, steps).ok());
            result = and(
                result,
                self.compare_value(&serde_json::json!(ap), &serde_json::json!(bp)),
            );
            self.local_cwd = previous_cwd;
            return result;
        }
        let a = normalize_relation_identity(identity, self.bindings.platform);
        let b = normalize_relation_identity(expected, self.bindings.platform);
        self.compare_value(
            &serde_json::to_value(a).expect("identity"),
            &serde_json::to_value(b).expect("identity"),
        )
    }
    fn compare_value(&mut self, a: &serde_json::Value, b: &serde_json::Value) -> Match {
        use serde_json::Value;
        if let Err(reason) = self.budget.charge(1, 0) {
            return unknown(reason);
        }
        if a.get("expr").is_some() && b.get("expr").is_some() {
            let a: ResourceExpr = serde_json::from_value(a.clone()).expect("nested expression");
            let b: ResourceExpr = serde_json::from_value(b.clone()).expect("nested expression");
            return match &a {
                ResourceExpr::Concrete { identity } => self.resource_member(identity, &b),
                _ => match &b {
                    ResourceExpr::Concrete { identity } => self.resource_member(identity, &a),
                    _ => self.match_argument_expr(&a, &b),
                },
            };
        }
        if a.get("state").and_then(Value::as_str) == Some("unknown")
            || b.get("state").and_then(Value::as_str) == Some("unknown")
        {
            return unknown(MatchReason::UnderqualifiedFields);
        }
        match (a, b) {
            (Value::Object(a), Value::Object(b)) => {
                let keys: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).collect();
                let mut result = yes();
                for key in keys {
                    if key == "access" && a.contains_key("identity") && b.contains_key("identity") {
                        continue;
                    }
                    if key == "kind"
                        && a.contains_key("identity")
                        && b.contains_key("identity")
                        && (a.get(key).and_then(Value::as_str) == Some("unsupported")
                            || b.get(key).and_then(Value::as_str) == Some("unsupported"))
                    {
                        result = and(result, unknown(MatchReason::UnderqualifiedFields));
                        continue;
                    }
                    result = and(
                        result,
                        self.compare_value(
                            a.get(key).unwrap_or(&Value::Null),
                            b.get(key).unwrap_or(&Value::Null),
                        ),
                    );
                }
                result
            }
            (Value::Array(a), Value::Array(b)) => {
                if a.is_empty() != b.is_empty() {
                    return unknown(MatchReason::UnderqualifiedFields);
                }
                let mut result = truth(a.len() == b.len());
                for (a, b) in a.iter().zip(b) {
                    result = and(result, self.compare_value(a, b));
                }
                result
            }
            _ => compare_json(a, b),
        }
    }
    pub(super) fn match_argument_expr(
        &mut self,
        arg: &ResourceExpr,
        expected: &ResourceExpr,
    ) -> Match {
        if matches!(arg,ResourceExpr::Unresolved { family } if family.0 == "process")
            || matches!(expected,ResourceExpr::Unresolved { family } if family.0 == "process")
        {
            return unknown(MatchReason::TruncatedArgv);
        }
        if let ResourceExpr::Union { alternatives } = arg {
            return self.match_union_alternatives(alternatives, true, |this, arg| {
                this.match_argument_expr(arg, expected)
            });
        }
        if matches!(arg, ResourceExpr::Pattern { .. }) && arg == expected {
            return yes();
        }
        let value = self.bound_resource_text(arg, false);
        let Ok((value, steps)) = value else {
            return unknown(value.unwrap_err());
        };
        let result = match expected {
            ResourceExpr::Pattern {
                pattern: ResourcePattern::ArtifactField { glob },
            } => self.match_relation_glob(glob, &value, None),
            ResourceExpr::Pattern {
                pattern: ResourcePattern::FsPath { .. },
            } => self.resource_member(
                &ResourceIdentity::FsPath {
                    path: value.clone(),
                },
                expected,
            ),
            ResourceExpr::Union { alternatives } => {
                self.match_union_alternatives(alternatives, false, |this, expr| {
                    this.match_argument_expr(arg, expr)
                })
            }
            _ => match self.bound_resource_text(expected, false) {
                Ok((expected, proof)) => and(
                    truth(value == expected),
                    Match::Satisfied {
                        proof: Proof { steps: proof },
                    },
                ),
                Err(reason) => unknown(reason),
            },
        };
        and(
            result,
            Match::Satisfied {
                proof: Proof { steps },
            },
        )
    }
}
pub(super) fn is_truncated_process_arg(expr: &ResourceExpr) -> bool {
    matches!(expr,ResourceExpr::Unresolved { family } if family.0 == "process")
}
// Keep nested union order intact: proof indexes refer to the supplied alternatives.
fn normalize_relation_identity(
    identity: &ResourceIdentity,
    platform: PathPlatform,
) -> ResourceIdentity {
    let mut normalized = crate::resource::normalize_identity(identity.clone(), platform);
    for (original, value) in identity
        .infrastructure_values()
        .into_iter()
        .zip(normalized.infrastructure_values_mut())
    {
        *value = original.clone();
    }
    if let (Some(original), Some(scope)) = (identity.scope(), normalized.scope_mut()) {
        *scope = original.clone();
    }
    if let (
        ResourceIdentity::Container {
            storage: original, ..
        },
        ResourceIdentity::Container { storage, .. },
    ) = (identity, &mut normalized)
    {
        *storage = original.clone();
        storage.sort_by_cached_key(|item| {
            crate::canonical_json(&crate::resource::normalize_identity(
                ResourceIdentity::Container {
                    runtime: String::new(),
                    name: None,
                    image: None,
                    storage: vec![item.clone()],
                },
                platform,
            ))
        });
        storage.dedup();
    }
    normalized
}
