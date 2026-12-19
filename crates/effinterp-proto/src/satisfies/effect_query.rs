use super::qualified_identity::realm_match;
use super::relation_budget::RelationBudget;
use super::scope_relation::path_in_subtree;
use super::union_alternatives::{join_union, replace_join_alternative};
use super::{
    Bindings, Match, MatchReason, Proof, ProofStep, QualifiedIdentity, RelationEvaluator, Scope,
    ScopeSet, and, step, truth, unknown, yes,
};
use crate::{ExecutionRealm, ResourceExpr, ResourceIdentity, ResourcePattern};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Borrowed effect target. Optional proof dimensions are absent only when the
/// source representation does not carry them, such as a causal occurrence.
#[derive(Debug, Clone, Copy)]
pub struct EffectTarget<'a> {
    pub operation: &'a crate::Operation,
    pub resource: &'a ResourceExpr,
    pub attributes: &'a BTreeMap<String, crate::AttrValue>,
    pub realm: &'a ExecutionRealm,
    pub modality: Option<crate::Modality>,
    pub request_assurance: Option<crate::RequestAssurance>,
    pub condition: Option<&'a Option<crate::Condition>>,
    pub execution_assurance: Option<crate::ExecutionAssurance>,
    /// The process table of the owning execution, where the target has one.
    pub process_table: Option<crate::ProcessTable>,
}
impl<'a> From<&'a crate::Effect> for EffectTarget<'a> {
    fn from(effect: &'a crate::Effect) -> Self {
        Self {
            operation: &effect.operation,
            resource: &effect.resource,
            attributes: &effect.attributes,
            realm: &effect.realm,
            modality: Some(effect.modality),
            request_assurance: Some(effect.request_assurance),
            condition: Some(&effect.condition),
            execution_assurance: None,
            process_table: None,
        }
    }
}
impl<'a> From<&'a crate::EffectFact> for EffectTarget<'a> {
    fn from(effect: &'a crate::EffectFact) -> Self {
        Self {
            operation: &effect.operation,
            resource: &effect.resource,
            attributes: &effect.attributes,
            realm: &effect.realm,
            modality: Some(effect.modality),
            request_assurance: Some(effect.request_assurance),
            condition: Some(&effect.condition),
            execution_assurance: None,
            process_table: None,
        }
    }
}
/// Effect queries retain request-local operands; no host context is inferred.
///
/// An effect query evaluates reach from the operation and resource expression.
/// See [`EffectQuery::evaluate`] and [`RelationRequest`](super::RelationRequest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum EffectQuery {
    Satisfies { concrete: QualifiedIdentity },
    Contains { scope: Scope },
    Intersects { scope: Scope },
}
impl EffectQuery {
    pub fn validate(
        &self,
        target: EffectTarget<'_>,
        bindings: &Bindings,
    ) -> Result<(), MatchReason> {
        let mut budget = RelationBudget::default();
        self.inspect(&mut budget)?;
        budget.expr(target.resource, 0)?;
        budget.serialized(bindings)?;
        budget.serialized(target.realm)
    }
    /// Evaluates whether the effect's reach relates to the query operand.
    ///
    /// The query's realm and the domain implied by its operand must match the
    /// target's realm and operation domain. A filesystem effect whose `recursive`
    /// attribute is `true` reaches its whole subtree, root included, so descendants
    /// can satisfy `Contains` or `Intersects`. A relative subtree root is resolved
    /// against the explicit cwd in `bindings`, as target paths are.
    ///
    /// Only the target's operation, resource, `recursive` attribute, and realm are
    /// evaluated. Its modality, request assurance, condition, and execution
    /// assurance are not, so a match does not prove the effect is certain,
    /// unconditional, or executed.
    pub fn evaluate(&self, target: EffectTarget<'_>, bindings: &Bindings) -> Match {
        let mut budget = RelationBudget::default();
        let (realm, domain) = match self {
            Self::Satisfies { concrete } => (
                Some(&concrete.realm),
                crate::ResourceFamily::new(crate::identity_family(&concrete.identity)).domain(),
            ),
            Self::Contains { scope } | Self::Intersects { scope } => (
                scope.realm.as_ref(),
                match &scope.set {
                    ScopeSet::Exact { identity } => {
                        crate::ResourceFamily::new(crate::identity_family(identity)).domain()
                    }
                    ScopeSet::Pattern { pattern } => pattern.family().domain(),
                    ScopeSet::FsSubtree { .. } => Some("filesystem"),
                },
            ),
        };
        if let Err(reason) = budget
            .serialized(target.realm)
            .and_then(|_| budget.serialized(&realm))
        {
            return unknown(reason);
        }
        let realm = realm.map_or_else(yes, |realm| realm_match(realm, target.realm));
        if realm == Match::NotSatisfied
            || domain.is_some_and(|domain| domain != target.operation.domain())
        {
            return Match::NotSatisfied;
        }
        let check = budget
            .expr(target.resource, 0)
            .and_then(|_| budget.serialized(bindings))
            .and_then(|_| self.inspect(&mut budget));
        if let Err(reason) = check {
            return unknown(reason);
        }
        let recursive = if target.operation.domain() == "filesystem" {
            match target.attributes.get("recursive") {
                None | Some(crate::AttrValue::Bool(false)) => false,
                Some(crate::AttrValue::Bool(true)) => true,
                Some(_) => return and(realm, unknown(MatchReason::UnsupportedShape)),
            }
        } else {
            false
        };
        let mut evaluator = RelationEvaluator {
            bindings,
            host: target.realm.is_host(),
            local_cwd: None,
            budget,
        };
        // Relative effect scopes need the same explicit cwd evidence as target paths.
        let mut scope_steps = Vec::new();
        let normalized = match self {
            Self::Contains { scope } | Self::Intersects { scope } => match &scope.set {
                ScopeSet::FsSubtree { root } => {
                    let (root, steps) = match evaluator.bound_fs_path(root.clone(), Vec::new()) {
                        Ok(path) => path,
                        Err(reason) => return and(realm, unknown(reason)),
                    };
                    scope_steps = steps;
                    let scope = Scope {
                        realm: None,
                        set: ScopeSet::FsSubtree { root },
                    };
                    Some(match self {
                        Self::Contains { .. } => Self::Contains { scope },
                        _ => Self::Intersects { scope },
                    })
                }
                _ => None,
            },
            _ => None,
        };
        and(
            and(
                realm,
                Match::Satisfied {
                    proof: Proof { steps: scope_steps },
                },
            ),
            evaluator.match_effect_reach(
                normalized.as_ref().unwrap_or(self),
                target.resource,
                recursive,
            ),
        )
    }
    fn inspect(&self, budget: &mut RelationBudget) -> Result<(), MatchReason> {
        match self {
            Self::Satisfies { concrete } => budget.identity(&concrete.identity, 0),
            Self::Contains { scope } | Self::Intersects { scope } => match &scope.set {
                ScopeSet::Exact { identity } => budget.identity(identity, 0),
                ScopeSet::Pattern { pattern } => budget.pattern(pattern, 0),
                ScopeSet::FsSubtree { root } => {
                    budget.charge(root.len(), root.len())?;
                    if !root.is_empty() {
                        Ok(())
                    } else {
                        Err(MatchReason::InvalidInput)
                    }
                }
            },
        }
    }
}
impl RelationEvaluator<'_> {
    /// Recursive effect extent includes the root and records a proof step.
    fn match_effect_reach(
        &mut self,
        query: &EffectQuery,
        expr: &ResourceExpr,
        recursive: bool,
    ) -> Match {
        if let Err(reason) = self.budget.charge(1, 0) {
            return unknown(reason);
        }
        if !recursive {
            return match query {
                EffectQuery::Satisfies { concrete } => {
                    self.resource_member(&concrete.identity, expr)
                }
                EffectQuery::Contains { scope } => self.match_scope(scope, expr, true),
                EffectQuery::Intersects { scope } => self.match_scope(scope, expr, false),
            };
        }
        if let Some((path, alternatives)) = join_union(expr) {
            return self.match_union_alternatives(
                alternatives,
                matches!(query, EffectQuery::Contains { .. }),
                |this, alternative| {
                    if path.is_empty() {
                        return this.match_effect_reach(query, alternative, true);
                    }
                    if let Err(reason) = this.budget.serialized(expr) {
                        return unknown(reason);
                    }
                    let branch = replace_join_alternative(expr, &path, alternative);
                    this.match_effect_reach(query, &branch, true)
                },
            );
        }
        let (root, steps) = match self
            .bound_resource_text(expr, true)
            .and_then(|(value, steps)| self.bound_fs_path(value, steps))
        {
            Ok(root) => root,
            Err(reason) => return unknown(reason),
        };
        let result = match query {
            EffectQuery::Satisfies { concrete } => match &concrete.identity {
                ResourceIdentity::FsPath { path } => match self.bound_fs_path(path.clone(), vec![])
                {
                    Ok((path, proof)) => and(
                        truth(path_in_subtree(&root, &path)),
                        Match::Satisfied {
                            proof: Proof { steps: proof },
                        },
                    ),
                    Err(reason) => unknown(reason),
                },
                _ => Match::NotSatisfied,
            },
            EffectQuery::Contains { scope } | EffectQuery::Intersects { scope } => {
                let contains = matches!(query, EffectQuery::Contains { .. });
                match &scope.set {
                    ScopeSet::Exact { identity } => {
                        if contains {
                            Match::NotSatisfied
                        } else {
                            self.match_effect_reach(
                                &EffectQuery::Satisfies {
                                    concrete: QualifiedIdentity {
                                        realm: ExecutionRealm::Host,
                                        identity: identity.clone(),
                                    },
                                },
                                expr,
                                true,
                            )
                        }
                    }
                    ScopeSet::FsSubtree { root: expected } => {
                        let expected = crate::normalize_path(expected, self.bindings.platform);
                        truth(
                            path_in_subtree(&expected, &root)
                                || !contains && path_in_subtree(&root, &expected),
                        )
                    }
                    ScopeSet::Pattern {
                        pattern: ResourcePattern::FsPath { .. },
                    } => {
                        if let Err(reason) = self
                            .budget
                            .charge(root.len(), root.len().saturating_mul(128))
                        {
                            return unknown(reason);
                        }
                        let mut glob = String::new();
                        for c in root.trim_end_matches('/').chars() {
                            if matches!(c, '*' | '?' | '[' | ']' | '\\') {
                                glob.push('\\');
                            }
                            glob.push(c);
                        }
                        glob.push_str("/**");
                        let root_match = self.match_scope(
                            scope,
                            &ResourceExpr::Concrete {
                                identity: ResourceIdentity::FsPath { path: root },
                            },
                            contains,
                        );
                        if !contains && matches!(root_match, Match::Satisfied { .. }) {
                            root_match
                        } else {
                            let descendants = self.match_scope(
                                scope,
                                &ResourceExpr::Pattern {
                                    pattern: ResourcePattern::FsPath {
                                        glob,
                                        narrowing: Default::default(),
                                    },
                                },
                                contains,
                            );
                            if contains {
                                and(root_match, descendants)
                            } else {
                                match (root_match, descendants) {
                                    (_, yes @ Match::Satisfied { .. }) => yes,
                                    (unknown @ Match::Indeterminate { .. }, _)
                                    | (_, unknown @ Match::Indeterminate { .. }) => unknown,
                                    _ => Match::NotSatisfied,
                                }
                            }
                        }
                    }
                    _ => Match::NotSatisfied,
                }
            }
        };
        step(
            and(
                result,
                Match::Satisfied {
                    proof: Proof { steps },
                },
            ),
            ProofStep::RecursiveExtent,
        )
    }
}
