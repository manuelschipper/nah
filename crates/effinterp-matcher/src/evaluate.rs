//! Query evaluation: answers a validated query against one plan with a witness,
//! a disproof under the evaluation's absence mode, named unknowns, or a refusal.

mod byte_flow;
mod conditions;
mod effect_selection;
mod flow;
mod flow_endpoints;
mod plan_metadata;
mod resource_predicates;
mod transfer_destinations;

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;

use effinterp_proto::{Bindings, CausalEdge, ExecutionNodeRef, OccurrenceId, OccurrenceNode, Plan};
use effinterp_trace::{DetailUnavailable, Reachability};

use crate::query::{
    Absence, Assertion, Endpoint, LabelProvider, Outcome, Query, Refusal, SCHEMA_VERSION, Selector,
    Witness,
};
use crate::validate::{Budget, QueryLimits};

use byte_flow::ByteFlowReaches;
pub use conditions::success_path;
use effect_selection::{EffectBindingScope, EffectSelections};
use flow_endpoints::FlowEndpointCandidates;

/// Answers queries against one plan. `bindings` are the explicit context for
/// each owning execution; the evaluator never consults the host. Build it once
/// per plan: [`Evaluator::evaluate_in`] then answers each query against any
/// scope of that plan's effects without rebuilding its indexes.
pub struct Evaluator<'a> {
    plan: &'a Plan,
    bindings: BTreeMap<ExecutionNodeRef, Bindings>,
    label_provider: &'a dyn LabelProvider,
    limits: QueryLimits,
    /// What remains of `limits.shared_steps` for later evaluations.
    shared_steps: Cell<usize>,
    nodes: BTreeMap<&'a OccurrenceId, &'a OccurrenceNode>,
    /// Every causal node by id, in graph order; a repeated id lists each.
    nodes_by_id: BTreeMap<&'a OccurrenceId, Vec<&'a OccurrenceNode>>,
    /// The causality graph's edges by source occurrence, for byte-flow paths.
    edges_from: BTreeMap<&'a OccurrenceId, Vec<&'a CausalEdge>>,
    /// Each plan effect's own interaction, by plan index, as the plan names it.
    effect_occurrences: Vec<Option<&'a OccurrenceId>>,
    reachability: OnceCell<Result<Reachability, DetailUnavailable>>,
    /// Whether each resource-transition edge carries state, by the edge's
    /// address in the plan: the answer depends on the edge alone, and every
    /// byte-flow search of every query asks it again.
    state_transitions: RefCell<BTreeMap<*const CausalEdge, bool>>,
    /// What each byte-flow source reaches, by source and traversal. A
    /// traversal that avoids nothing depends on the plan alone, so every
    /// query shares it; one keyed by an `avoiding` selector's address in the
    /// query under evaluation is dropped with that query.
    byte_reaches: RefCell<ByteFlowReaches<'a>>,
    /// The candidates of each flow endpoint that names no binding, by the
    /// endpoint's address in the query under evaluation, which every binding
    /// of an enclosing effect would otherwise recompute.
    endpoint_candidates: RefCell<BTreeMap<*const Endpoint, FlowEndpointCandidates<'a>>>,
    /// The scoped effects each unrelated `BindEffect` selector does not rule
    /// out, by the selector's address in the query under evaluation: a
    /// selection depends on the effect alone, and every binding of an
    /// enclosing effect would otherwise scan the plan again.
    selections: RefCell<BTreeMap<*const Selector, std::rc::Rc<EffectSelections>>>,
    /// The version of the query under evaluation: a schema-3 label keeps its
    /// schema-3 meaning on a selection that is not concrete.
    schema_version: Cell<u32>,
    /// The plan effects, by ascending plan index, that `Effect` and
    /// `BindEffect` may select under the query being evaluated.
    /// Relationships, related bindings and flows still see every effect.
    scope: RefCell<Vec<usize>>,
    /// How the query under evaluation treats the absence of an effect.
    absence: Cell<Absence>,
}

impl<'a> Evaluator<'a> {
    /// Indexes `plan` for evaluation. The plan must already pass
    /// `effinterp_proto::validate_plan`: the constructor does not validate it,
    /// and answers over an invalid plan are unspecified. Each effect's
    /// occurrence is the interaction that names it; an effect without one has
    /// no occurrence for flows.
    pub fn new(
        plan: &'a Plan,
        bindings: BTreeMap<ExecutionNodeRef, Bindings>,
        label_provider: &'a dyn LabelProvider,
        limits: QueryLimits,
    ) -> Self {
        let mut nodes = BTreeMap::new();
        let mut nodes_by_id: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for node in plan.causality.graph.iter().flat_map(|graph| &graph.nodes) {
            nodes.entry(&node.id).or_insert(node);
            nodes_by_id.entry(&node.id).or_default().push(node);
        }
        let mut edges_from: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for edge in plan.causality.graph.iter().flat_map(|graph| &graph.edges) {
            edges_from.entry(&edge.from).or_default().push(edge);
        }
        let interactions = effinterp_proto::EffectInteractions::of_plan(plan);
        let effect_occurrences = (0..plan.effects.len())
            .map(|effect| interactions.node(effect).map(|node| &node.id))
            .collect();
        Self {
            plan,
            bindings,
            label_provider,
            limits,
            shared_steps: Cell::new(limits.shared_steps),
            nodes,
            nodes_by_id,
            edges_from,
            effect_occurrences,
            reachability: OnceCell::new(),
            state_transitions: RefCell::new(BTreeMap::new()),
            byte_reaches: RefCell::new(BTreeMap::new()),
            endpoint_candidates: RefCell::new(BTreeMap::new()),
            selections: RefCell::new(BTreeMap::new()),
            schema_version: Cell::new(SCHEMA_VERSION),
            scope: RefCell::new(Vec::new()),
            absence: Cell::new(Absence::Closure),
        }
    }

    /// Answers `query` over the whole plan, with each effect assertion's own
    /// closure deciding when absence is conclusive.
    pub fn evaluate(&self, query: &Query) -> Outcome {
        let scope = (0..self.plan.effects.len()).collect::<Vec<_>>();
        self.evaluate_in(query, &scope, Absence::Closure)
    }

    /// Answers `query` with only the plan effects at `scope`, ascending plan
    /// indices, selectable by `Effect` and `BindEffect`. An effect outside the
    /// scope can still be the related effect of a binding or lie on a flow,
    /// and keeps its plan index and occurrence, but is never selected or bound
    /// itself. `absence` says when finding no selected effect is conclusive.
    ///
    /// The evaluation may spend its own steps and what earlier evaluations
    /// left of the evaluator's shared steps, never more than `max_steps`, and
    /// is refused with [`Refusal::WorkLimit`] when it needs more.
    ///
    /// The query is validated on every call and refused when invalid; the
    /// scope is not. Scope entries must be strictly ascending plan-effect
    /// positions below `plan.effects.len()`, as [`Self::candidate_effects`]
    /// returns them.
    ///
    /// # Panics
    ///
    /// Debug builds panic on an unsorted, duplicated or out-of-range scope.
    /// Release builds panic on an out-of-range scope entry once an `Effect` or
    /// `BindEffect` assertion reads it.
    pub fn evaluate_in(&self, query: &Query, scope: &[usize], absence: Absence) -> Outcome {
        debug_assert!(scope.is_sorted_by(|a, b| a < b));
        debug_assert!(
            scope
                .last()
                .is_none_or(|last| *last < self.plan.effects.len())
        );
        let allowance = self.limits.max_steps.min(
            self.limits
                .own_steps
                .saturating_add(self.shared_steps.get()),
        );
        let mut budget = Budget(allowance);
        self.schema_version.set(query.schema_version);
        self.absence.set(absence);
        let mut current = self.scope.borrow_mut();
        current.clear();
        current.extend_from_slice(scope);
        drop(current);
        self.endpoint_candidates.borrow_mut().clear();
        self.selections.borrow_mut().clear();
        self.byte_reaches
            .borrow_mut()
            .retain(|(_, _, _, avoiding), _| avoiding.is_none());
        let outcome = query.validate_with(self.limits, absence).and_then(|()| {
            self.evaluate_assertion(&query.assertion, &BTreeMap::new(), 0, &mut budget)
        });
        let drawn = (allowance - budget.0).saturating_sub(self.limits.own_steps);
        self.shared_steps.set(self.shared_steps.get() - drawn);
        outcome.unwrap_or_else(Outcome::Refused)
    }

    /// The plan indices, ascending, of the effects whose operation some
    /// selector of `query` names: the candidates a query that binds no
    /// effect is evaluated against, one scope each, so each match stays
    /// independent of the other effects. Only selector operations are read:
    /// the query is not validated here, so an invalid query still yields
    /// candidates that [`Self::evaluate_in`] then refuses.
    pub fn candidate_effects(&self, query: &Query) -> Vec<usize> {
        let selectors = query.effect_selectors();
        self.plan
            .effects
            .iter()
            .enumerate()
            .filter(|(_, effect)| {
                selectors
                    .iter()
                    .any(|selector| selector.operation.matches(effect.operation.as_str()))
            })
            .map(|(index, _)| index)
            .collect()
    }

    fn evaluate_assertion(
        &self,
        assertion: &Assertion,
        effect_bindings: &BTreeMap<String, usize>,
        depth: usize,
        budget: &mut Budget,
    ) -> Result<Outcome, Refusal> {
        if depth > self.limits.max_assertion_depth {
            return Err(Refusal::WorkLimit);
        }
        match assertion {
            Assertion::All { assertions } => {
                let mut witnesses = Vec::new();
                let mut unknowns = Vec::new();
                for assertion in assertions {
                    match self.evaluate_assertion(assertion, effect_bindings, depth + 1, budget)? {
                        Outcome::Match(witness) => witnesses.push(witness),
                        Outcome::NoMatch => return Ok(Outcome::NoMatch),
                        Outcome::Indeterminate(reasons) => unknowns.extend(reasons),
                        Outcome::Refused(refusal) => return Err(refusal),
                    }
                }
                Ok(if unknowns.is_empty() {
                    Outcome::Match(Witness::All { witnesses })
                } else {
                    Outcome::Indeterminate(unknowns)
                })
            }
            Assertion::Any { assertions } => {
                let mut unknowns = Vec::new();
                for (index, assertion) in assertions.iter().enumerate() {
                    match self.evaluate_assertion(assertion, effect_bindings, depth + 1, budget)? {
                        Outcome::Match(witness) => {
                            return Ok(Outcome::Match(Witness::Any {
                                index,
                                witness: Box::new(witness),
                            }));
                        }
                        Outcome::NoMatch => {}
                        Outcome::Indeterminate(reasons) => unknowns.extend(reasons),
                        Outcome::Refused(refusal) => return Err(refusal),
                    }
                }
                Ok(if unknowns.is_empty() {
                    Outcome::NoMatch
                } else {
                    Outcome::Indeterminate(unknowns)
                })
            }
            Assertion::Not { assertion } => Ok(
                match self.evaluate_assertion(assertion, effect_bindings, depth + 1, budget)? {
                    Outcome::Match(_) => Outcome::NoMatch,
                    Outcome::NoMatch => Outcome::Match(Witness::Not),
                    Outcome::Indeterminate(unknowns) => Outcome::Indeterminate(unknowns),
                    Outcome::Refused(refusal) => return Err(refusal),
                },
            ),
            Assertion::Effect { selector, closure } => {
                self.match_effect(selector, closure.as_ref(), budget)
            }
            Assertion::BindEffect {
                name,
                selector,
                closure,
                assertion,
                related,
            } => self.bind_effect(
                name,
                selector,
                closure.as_ref(),
                assertion,
                EffectBindingScope {
                    related: related.as_ref(),
                    effect_bindings,
                    depth,
                },
                budget,
            ),
            Assertion::RelatedEffect {
                binding,
                relationship,
                selector,
                closure,
            } => self.match_related_effect(
                binding,
                *relationship,
                selector,
                closure.as_ref(),
                effect_bindings,
                budget,
            ),
            Assertion::Flow {
                source,
                destination,
                traversal,
                provenance,
                absence,
            } => self
                .match_flow(
                    source,
                    destination,
                    traversal,
                    *provenance,
                    effect_bindings,
                    budget,
                )
                .map(|outcome| flow::apply_flow_absence(*absence, outcome)),
            Assertion::SubjectKind { kinds } => Ok(self.match_subject_kind(kinds)),
            Assertion::Coverage { domain, of } => Ok(self.match_domain_coverage(
                domain,
                of.as_ref().map(|binding| effect_bindings[binding]),
            )),
            Assertion::TransferDestinations {
                binding,
                count,
                destination,
            } => self.transfer_destinations(effect_bindings[binding], *count, destination, budget),
            Assertion::Boundary {
                reason,
                class,
                domains,
                detail,
                provenance,
            } => self.match_boundary(
                reason,
                *class,
                domains.as_ref(),
                detail.as_ref(),
                *provenance,
                budget,
            ),
        }
    }
}
