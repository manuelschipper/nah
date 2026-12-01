use super::qualified_identity::realm_match;
use super::relation_budget::RelationBudget;
use super::union_alternatives::{join_union, replace_join_alternative};
use super::{
    Bindings, Match, MatchReason, Proof, QualifiedExpr, RelationEvaluator, and, truth, unknown, yes,
};
use crate::{ExecutionRealm, ResourceExpr, ResourceIdentity, ResourcePattern};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    #[serde(deserialize_with = "required_scope_realm")]
    pub realm: Option<ExecutionRealm>,
    pub set: ScopeSet,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScopeSet {
    Exact { identity: ResourceIdentity },
    Pattern { pattern: ResourcePattern },
    FsSubtree { root: String },
}

/// Subtree membership includes the root and follows path-component boundaries.
pub(super) fn path_in_subtree(root: &str, path: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|tail| root.ends_with('/') || tail.starts_with('/'))
}

/// Resource scope relations require absolute subtree roots before normalization.
pub(super) fn evaluate_scope_relation(
    scope: &Scope,
    expr: &QualifiedExpr,
    bindings: &Bindings,
    contains: bool,
) -> Match {
    let mut budget = RelationBudget::default();
    let check = budget
        .expr(&expr.expr, 0)
        .and_then(|_| budget.serialized(bindings))
        .and_then(|_| budget.serialized(&scope.realm))
        .and_then(|_| budget.serialized(&expr.realm))
        .and_then(|_| match &scope.set {
            ScopeSet::Exact { identity } => budget.identity(identity, 0),
            ScopeSet::Pattern { pattern } => budget.pattern(pattern, 0),
            ScopeSet::FsSubtree { root } => {
                budget.charge(root.len(), root.len())?;
                if crate::is_absolute_path(root, bindings.platform) {
                    Ok(())
                } else {
                    Err(MatchReason::InvalidInput)
                }
            }
        });
    if let Err(reason) = check {
        return unknown(reason);
    }
    let realm = scope
        .realm
        .as_ref()
        .map_or_else(yes, |realm| realm_match(realm, &expr.realm));
    if realm == Match::NotSatisfied {
        return realm;
    }
    let mut evaluator = RelationEvaluator {
        bindings,
        host: expr.realm.is_host(),
        local_cwd: None,
        budget,
    };
    let normalized = match &scope.set {
        ScopeSet::FsSubtree { root } => Some(Scope {
            realm: None,
            set: ScopeSet::FsSubtree {
                root: crate::normalize_path(root, bindings.platform),
            },
        }),
        _ => None,
    };
    and(
        realm,
        evaluator.match_scope(normalized.as_ref().unwrap_or(scope), &expr.expr, contains),
    )
}

impl RelationEvaluator<'_> {
    /// Containment requires every alternative. Intersection needs a shared point.
    pub(super) fn match_scope(
        &mut self,
        scope: &Scope,
        expr: &ResourceExpr,
        contains: bool,
    ) -> Match {
        if let Err(reason) = self.budget.charge(1, 0) {
            return unknown(reason);
        }
        if let ResourceExpr::Union { alternatives } = expr {
            return self.match_union_alternatives(alternatives, contains, |this, expr| {
                this.match_scope(scope, expr, contains)
            });
        }
        if matches!(expr, ResourceExpr::Join { .. })
            && let Some((path, alternatives)) = join_union(expr)
        {
            return self.match_union_alternatives(alternatives, contains, |this, alternative| {
                if let Err(reason) = this.budget.serialized(expr) {
                    return unknown(reason);
                }
                let branch = replace_join_alternative(expr, &path, alternative);
                this.match_scope(scope, &branch, contains)
            });
        }
        let domain = match &scope.set {
            ScopeSet::Exact { identity } => {
                crate::ResourceFamily::new(crate::identity_family(identity)).domain()
            }
            ScopeSet::Pattern { pattern } => pattern.family().domain(),
            ScopeSet::FsSubtree { .. } => Some("filesystem"),
        };
        if let (Some(a), Some(b)) = (domain, crate::resource_domain(expr))
            && a != b
        {
            return Match::NotSatisfied;
        }
        if matches!(
            &scope.set,
            ScopeSet::Pattern {
                pattern: ResourcePattern::ArtifactField { .. }
            }
        ) || matches!(
            expr,
            ResourceExpr::Pattern {
                pattern: ResourcePattern::ArtifactField { .. }
            }
        ) {
            return unknown(MatchReason::UnsupportedShape);
        }
        if let ScopeSet::Pattern {
            pattern: ResourcePattern::FsPath { glob, narrowing },
        } = &scope.set
        {
            // The glob matching below reads a narrowed selection as every
            // match of its glob. That over-approximates what an expression
            // selects, which is sound wherever it stands; a narrowed scope
            // read that way would claim to contain entries it leaves out.
            if contains && !narrowing.is_none() {
                return unknown(MatchReason::UnsupportedShape);
            }
            let (resolved, steps) = match self.filesystem_glob(glob) {
                Ok(value) => value,
                Err(reason) => return unknown(reason),
            };
            if &resolved != glob {
                let scope = Scope {
                    realm: None,
                    set: ScopeSet::Pattern {
                        pattern: ResourcePattern::FsPath {
                            glob: resolved,
                            narrowing: narrowing.clone(),
                        },
                    },
                };
                return and(
                    self.match_scope(&scope, expr, contains),
                    Match::Satisfied {
                        proof: Proof { steps },
                    },
                );
            }
        }
        if matches!(expr, ResourceExpr::Join { .. }) {
            match self.joined_glob(expr) {
                Ok(Some((glob, steps))) => {
                    return and(
                        self.match_scope(
                            scope,
                            &ResourceExpr::Pattern {
                                pattern: ResourcePattern::FsPath {
                                    glob,
                                    narrowing: Default::default(),
                                },
                            },
                            contains,
                        ),
                        Match::Satisfied {
                            proof: Proof { steps },
                        },
                    );
                }
                Err(reason) => return unknown(reason),
                _ => (),
            }
        }
        if let ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, narrowing },
        } = expr
        {
            let (resolved, steps) = match self.filesystem_glob(glob) {
                Ok(value) => value,
                Err(reason) => return unknown(reason),
            };
            if &resolved != glob {
                let expr = ResourceExpr::Pattern {
                    pattern: ResourcePattern::FsPath {
                        glob: resolved,
                        narrowing: narrowing.clone(),
                    },
                };
                return and(
                    self.match_scope(scope, &expr, contains),
                    Match::Satisfied {
                        proof: Proof { steps },
                    },
                );
            }
        }
        if let ScopeSet::Exact { identity } = &scope.set {
            if !contains {
                return self.resource_member(identity, expr);
            }
            if let ResourceExpr::Concrete { identity: actual } = expr {
                return self.exact_identity_match(actual, identity);
            }
        }
        if let ResourceExpr::Concrete { identity } = expr {
            return match &scope.set {
                ScopeSet::Exact { identity: expected } => {
                    self.exact_identity_match(identity, expected)
                }
                ScopeSet::Pattern { pattern } => self.pattern_member(identity, pattern),
                ScopeSet::FsSubtree { root } => match identity {
                    ResourceIdentity::FsPath { path } => {
                        match self.bound_fs_path(path.clone(), vec![]) {
                            Ok((path, steps)) => and(
                                truth(path_in_subtree(
                                    &crate::normalize_path(root, self.bindings.platform),
                                    &path,
                                )),
                                Match::Satisfied {
                                    proof: Proof { steps },
                                },
                            ),
                            Err(reason) => unknown(reason),
                        }
                    }
                    _ => Match::NotSatisfied,
                },
            };
        }
        if !contains
            && let ResourceExpr::Pattern {
                pattern: ResourcePattern::FsPath { glob, .. },
            } = expr
        {
            let mut candidates = Vec::new();
            let mut globs = vec![glob.as_str()];
            match &scope.set {
                ScopeSet::FsSubtree { root } => candidates.push(root.clone()),
                ScopeSet::Pattern {
                    pattern: ResourcePattern::FsPath { glob, .. },
                } => globs.push(glob),
                _ => (),
            }
            for glob in globs {
                if let Err(reason) = self
                    .budget
                    .charge(glob.len(), glob.len().saturating_mul(64))
                {
                    return unknown(reason);
                }
                match crate::glob::glob_witness(glob, &mut self.budget.work) {
                    Ok(Some(candidate)) => candidates.push(candidate),
                    Err(crate::glob::GlobError::Limit) => return unknown(MatchReason::Limit),
                    _ => (),
                }
            }
            for path in candidates {
                let identity = ResourceIdentity::FsPath { path };
                let in_expr = self.resource_member(&identity, expr);
                let in_scope = self.match_scope(scope, &ResourceExpr::Concrete { identity }, false);
                let matched = and(in_expr, in_scope);
                if matches!(matched, Match::Satisfied { .. }) {
                    return matched;
                }
            }
        }
        if let (ScopeSet::Pattern { pattern: expected }, ResourceExpr::Pattern { pattern }) =
            (&scope.set, expr)
        {
            if expected.domain() != pattern.domain() {
                return Match::NotSatisfied;
            }
            if contains && expected == pattern {
                return yes();
            }
        }
        if let (
            ScopeSet::FsSubtree { root },
            ResourceExpr::Pattern {
                pattern: ResourcePattern::FsPath { glob, .. },
            },
        ) = (&scope.set, expr)
        {
            let mut prefix = glob
                .split('/')
                .take_while(|segment| !segment.contains(['*', '?', '[', '\\']))
                .collect::<Vec<_>>()
                .join("/");
            if prefix.is_empty() && glob.starts_with('/') {
                prefix.push('/');
            }
            if !crate::is_absolute_path(glob, self.bindings.platform) {
                return unknown(MatchReason::Unbound {
                    names: vec!["cwd".into()],
                });
            }
            if contains && path_in_subtree(root, &prefix) {
                return yes();
            }
            // An empty prefix supplies no literal branch to prove disjointness.
            if !prefix.is_empty()
                && !path_in_subtree(root, &prefix)
                && !path_in_subtree(&prefix, root)
            {
                return Match::NotSatisfied;
            }
        }
        if matches!(expr, ResourceExpr::Unresolved { .. }) {
            return unknown(MatchReason::UnresolvedFamily);
        }
        if matches!(
            expr,
            ResourceExpr::Literal { .. }
                | ResourceExpr::Environment { .. }
                | ResourceExpr::Parameter { .. }
                | ResourceExpr::Join { .. }
        ) && domain == Some("filesystem")
        {
            return match self
                .bound_resource_text(expr, true)
                .and_then(|(value, steps)| self.bound_fs_path(value, steps))
            {
                Ok((path, steps)) => and(
                    self.match_scope(
                        scope,
                        &ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path },
                        },
                        contains,
                    ),
                    Match::Satisfied {
                        proof: Proof { steps },
                    },
                ),
                Err(reason) => unknown(reason),
            };
        }
        unknown(MatchReason::UnsupportedShape)
    }
}

fn required_scope_realm<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ExecutionRealm>, D::Error> {
    Option::<ExecutionRealm>::deserialize(deserializer)
}
