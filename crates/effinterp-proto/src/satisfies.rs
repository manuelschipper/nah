//! Resource relations over explicit inputs, with bounded work and proof steps.

use crate::ResourceExpr;
use serde::{Deserialize, Serialize};

mod effect_query;
mod qualified_identity;
mod relation_budget;
mod resource_bindings;
mod resource_glob;
mod resource_membership;
mod satisfies_case;
mod scope_relation;
mod union_alternatives;

pub use effect_query::{EffectQuery, EffectTarget};
use qualified_identity::realm_match;
pub use qualified_identity::{QualifiedExpr, QualifiedIdentity};
use relation_budget::RelationBudget;
pub(crate) use relation_budget::validate_pattern_input;
pub use resource_bindings::{Binding, BindingSource, Bindings};
use resource_glob::PreparedFsGlob;
pub use satisfies_case::{SATISFIES_CASE_SCHEMA_V1, SatisfiesCase};
use scope_relation::evaluate_scope_relation;
pub use scope_relation::{Scope, ScopeSet};

pub const RELATION_WORK_LIMIT: usize = 1_048_576;
pub const RELATION_BYTE_LIMIT: usize = 1_048_576;
pub const RELATION_DEPTH_LIMIT: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProofStep {
    Binding { name: String, source: BindingSource },
    Pattern,
    RecursiveExtent,
    Alternative { index: usize },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub steps: Vec<ProofStep>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MatchReason {
    Unbound { names: Vec<String> },
    UnresolvedFamily,
    UnsupportedShape,
    UnderqualifiedFields,
    UnderqualifiedRealm,
    TruncatedArgv,
    InvalidInput,
    Limit,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Match {
    Satisfied { proof: Proof },
    NotSatisfied,
    Indeterminate { reason: MatchReason },
}
/// A resource relation: compares one resource expression with a concrete
/// identity or scope, exactly as supplied. It knows no operation, so it has no
/// recursive extent, and a filesystem subtree root must be absolute. To ask
/// whether an effect reaches a resource, use [`EffectQuery`] instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelationRequest {
    Satisfies {
        concrete: QualifiedIdentity,
        expr: QualifiedExpr,
        bindings: Bindings,
    },
    Contains {
        scope: Scope,
        expr: QualifiedExpr,
        bindings: Bindings,
    },
    Intersects {
        scope: Scope,
        expr: QualifiedExpr,
        bindings: Bindings,
    },
}
impl RelationRequest {
    pub fn validate(&self) -> Result<(), MatchReason> {
        let mut budget = RelationBudget::default();
        match self {
            Self::Satisfies {
                concrete,
                expr,
                bindings,
            } => {
                budget.identity(&concrete.identity, 0)?;
                budget.expr(&expr.expr, 0)?;
                budget.serialized(bindings)?;
                budget.serialized(&concrete.realm)?;
                budget.serialized(&expr.realm)?;
            }
            Self::Contains {
                scope,
                expr,
                bindings,
            }
            | Self::Intersects {
                scope,
                expr,
                bindings,
            } => {
                budget.expr(&expr.expr, 0)?;
                budget.serialized(bindings)?;
                budget.serialized(&scope.realm)?;
                budget.serialized(&expr.realm)?;
                match &scope.set {
                    ScopeSet::Exact { identity } => budget.identity(identity, 0)?,
                    ScopeSet::Pattern { pattern } => budget.pattern(pattern, 0)?,
                    ScopeSet::FsSubtree { root } => {
                        budget.charge(root.len(), root.len())?;
                        if !crate::is_absolute_path(root, bindings.platform) {
                            return Err(MatchReason::InvalidInput);
                        }
                    }
                }
            }
        }
        Ok(())
    }
    pub fn evaluate(&self) -> Match {
        match self {
            Self::Satisfies {
                concrete,
                expr,
                bindings,
            } => satisfies(concrete, expr, bindings),
            Self::Contains {
                scope,
                expr,
                bindings,
            } => evaluate_scope_relation(scope, expr, bindings, true),
            Self::Intersects {
                scope,
                expr,
                bindings,
            } => scope_intersects(scope, expr, bindings),
        }
    }
}

/// Resource membership is independent of policy and whole-plan coverage.
pub fn satisfies(concrete: &QualifiedIdentity, expr: &QualifiedExpr, bindings: &Bindings) -> Match {
    let mut budget = RelationBudget::default();
    if let Err(reason) = budget
        .serialized(&concrete.realm)
        .and_then(|_| budget.serialized(&expr.realm))
    {
        return unknown(reason);
    }
    let realm = realm_match(&concrete.realm, &expr.realm);
    if realm == Match::NotSatisfied {
        return realm;
    }
    let known_family = match &expr.expr {
        ResourceExpr::Concrete { identity } => {
            crate::ResourceFamily::new(crate::identity_family(identity)).domain()
        }
        ResourceExpr::Pattern { pattern } => pattern.family().domain(),
        ResourceExpr::Unresolved { family } => family.domain(),
        _ => None,
    };
    if known_family.is_some_and(|family| {
        Some(family)
            != crate::ResourceFamily::new(crate::identity_family(&concrete.identity)).domain()
    }) {
        return Match::NotSatisfied;
    }
    let check = budget
        .identity(&concrete.identity, 0)
        .and_then(|_| budget.expr(&expr.expr, 0))
        .and_then(|_| budget.serialized(bindings));
    if let Err(reason) = check {
        return unknown(reason);
    }
    let mut evaluator = RelationEvaluator {
        bindings,
        host: expr.realm.is_host(),
        local_cwd: None,
        budget,
    };
    and(
        realm,
        evaluator.resource_member(&concrete.identity, &expr.expr),
    )
}

/// [`satisfies`] for each of `concretes` against one expression, in order.
/// Each answer, `Indeterminate` and the work limit included, is the one
/// [`satisfies`] gives that identity alone. For a filesystem glob and host
/// paths, the expression, realm and bindings are checked and the glob
/// normalized and parsed once, rather than once per path.
pub fn satisfies_each<'a>(
    concretes: impl IntoIterator<Item = &'a QualifiedIdentity>,
    expr: &QualifiedExpr,
    bindings: &Bindings,
) -> Vec<Match> {
    let mut concretes = concretes.into_iter().peekable();
    // With nothing to answer, such as a selection whose paths another matcher
    // answers, the glob is never prepared.
    if concretes.peek().is_none() {
        return Vec::new();
    }
    let prepared = PreparedFsGlob::new(expr, bindings);
    concretes
        .map(|concrete| {
            prepared
                .as_ref()
                .and_then(|prepared| prepared.satisfies_host_path(concrete))
                .unwrap_or_else(|| satisfies(concrete, expr, bindings))
        })
        .collect()
}

/// Overlap succeeds only through membership of a shared point.
pub fn scope_intersects(scope: &Scope, expr: &QualifiedExpr, bindings: &Bindings) -> Match {
    evaluate_scope_relation(scope, expr, bindings, false)
}

struct RelationEvaluator<'a> {
    bindings: &'a Bindings,
    host: bool,
    local_cwd: Option<(String, Vec<ProofStep>)>,
    budget: RelationBudget,
}

fn yes() -> Match {
    Match::Satisfied {
        proof: Proof { steps: Vec::new() },
    }
}
fn unknown(reason: MatchReason) -> Match {
    Match::Indeterminate { reason }
}
fn truth(value: bool) -> Match {
    if value { yes() } else { Match::NotSatisfied }
}
/// Three-valued truth component of [`Match`] without proof/reason payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MatchKind {
    Satisfied,
    NotSatisfied,
    Indeterminate,
}

impl Match {
    const fn kind(&self) -> MatchKind {
        match self {
            Self::Satisfied { .. } => MatchKind::Satisfied,
            Self::NotSatisfied => MatchKind::NotSatisfied,
            Self::Indeterminate { .. } => MatchKind::Indeterminate,
        }
    }
}

/// Kleene conjunction over [`MatchKind`].
const fn combine_match_and(a: MatchKind, b: MatchKind) -> MatchKind {
    match (a, b) {
        (MatchKind::NotSatisfied, _) | (_, MatchKind::NotSatisfied) => MatchKind::NotSatisfied,
        (MatchKind::Indeterminate, _) | (_, MatchKind::Indeterminate) => MatchKind::Indeterminate,
        (MatchKind::Satisfied, MatchKind::Satisfied) => MatchKind::Satisfied,
    }
}

/// Kleene disjunction over [`MatchKind`] (existential union).
const fn combine_match_or(a: MatchKind, b: MatchKind) -> MatchKind {
    match (a, b) {
        (MatchKind::Satisfied, _) | (_, MatchKind::Satisfied) => MatchKind::Satisfied,
        (MatchKind::Indeterminate, _) | (_, MatchKind::Indeterminate) => MatchKind::Indeterminate,
        (MatchKind::NotSatisfied, MatchKind::NotSatisfied) => MatchKind::NotSatisfied,
    }
}

fn and(a: Match, b: Match) -> Match {
    match combine_match_and(a.kind(), b.kind()) {
        MatchKind::NotSatisfied => Match::NotSatisfied,
        MatchKind::Indeterminate => match (a, b) {
            (
                Match::Indeterminate {
                    reason: MatchReason::Unbound { mut names },
                },
                Match::Indeterminate {
                    reason: MatchReason::Unbound { names: other },
                },
            ) => {
                names.extend(other);
                names.sort();
                names.dedup();
                unknown(MatchReason::Unbound { names })
            }
            (a @ Match::Indeterminate { .. }, _) | (_, a @ Match::Indeterminate { .. }) => a,
            _ => unreachable!(),
        },
        MatchKind::Satisfied => match (a, b) {
            (Match::Satisfied { mut proof }, Match::Satisfied { proof: other }) => {
                proof.steps.extend(other.steps);
                Match::Satisfied { proof }
            }
            _ => unreachable!(),
        },
    }
}
fn step(result: Match, step: ProofStep) -> Match {
    if let Match::Satisfied { mut proof } = result {
        proof.steps.push(step);
        Match::Satisfied { proof }
    } else {
        result
    }
}

#[cfg(kani)]
mod kani_proofs;
