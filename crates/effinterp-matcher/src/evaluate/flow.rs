use std::collections::BTreeMap;

use effinterp_proto::{CoverageLevel, OccurrenceId};
use effinterp_trace::{causal_path_in_graph, reachable_pairs};

use crate::query::{
    Endpoint, Outcome, Refusal, RouteProvenance, Traversal, Truth, Unknown, Witness,
};
use crate::validate::Budget;

use super::Evaluator;

impl Evaluator<'_> {
    /// A flow assertion disproves a route only under full causal coverage
    /// and a traversal complete from every matching source, the proof an
    /// excuse built on there being no route needs; one whose route would
    /// itself be the excuse reads an unfound route as none
    /// (`FlowAbsence::Conclusive`, applied by the caller).
    pub(super) fn match_flow(
        &self,
        source: &Endpoint,
        destination: &Endpoint,
        traversal: Traversal,
        provenance: RouteProvenance,
        effect_bindings: &BTreeMap<String, usize>,
        budget: &mut Budget,
    ) -> Result<Outcome, Refusal> {
        let Some(graph) = &self.plan.causality.graph else {
            return Ok(Outcome::Indeterminate(vec![
                Unknown::CausalDetailUnavailable,
            ]));
        };
        let unavailable = [source, destination]
            .into_iter()
            .filter_map(|endpoint| match endpoint {
                Endpoint::EffectBinding { name } => {
                    let index = effect_bindings[name];
                    self.effect_occurrences[index].is_none().then(|| {
                        Unknown::EffectOccurrenceUnavailable {
                            effect: self.plan.effects[index].id.clone(),
                        }
                    })
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        if !unavailable.is_empty() {
            return Ok(Outcome::Indeterminate(unavailable));
        }
        let mut unknowns = Vec::new();
        let mut incomplete = Vec::new();
        match traversal {
            Traversal::ResourcePairs => {
                let Ok(reachability) = self.reachability.get_or_init(|| reachable_pairs(self.plan))
                else {
                    return Ok(Outcome::Indeterminate(vec![
                        Unknown::CausalDetailUnavailable,
                    ]));
                };
                for reach in reachability.pairs() {
                    budget.charge()?;
                    let from = &reach.from.occurrence_id;
                    let to = &reach.to.occurrence_id;
                    let truth = self
                        .match_flow_endpoint(source, from, effect_bindings)?
                        .and(|| self.match_flow_endpoint(destination, to, effect_bindings))?
                        .and(|| Ok(self.route(provenance, &reach.path)))?;
                    match truth {
                        Truth::True => {
                            return Ok(Outcome::Match(Witness::Flow {
                                source: from.clone(),
                                destination: to.clone(),
                                route: reach.path.clone(),
                            }));
                        }
                        Truth::False => {}
                        Truth::Unknown(reasons) => unknowns.extend(reasons),
                    }
                }
                for (id, _) in self.flow_endpoint_candidates(source, effect_bindings, budget)? {
                    if !reachability.is_complete_from(id) {
                        incomplete.push(id.clone());
                    }
                }
            }
            Traversal::OccurrencePath => {
                let sources = self.flow_endpoint_candidates(source, effect_bindings, budget)?;
                let destinations =
                    self.flow_endpoint_candidates(destination, effect_bindings, budget)?;
                for (from, from_truth) in &sources {
                    for (to, to_truth) in &destinations {
                        budget.charge()?;
                        let Some(route) = causal_path_in_graph(graph, from, to) else {
                            continue;
                        };
                        let truth = from_truth
                            .clone()
                            .and(|| Ok(to_truth.clone()))?
                            .and(|| Ok(self.route(provenance, &route)))?;
                        match truth {
                            Truth::True => {
                                return Ok(Outcome::Match(Witness::Flow {
                                    source: (*from).clone(),
                                    destination: (*to).clone(),
                                    route,
                                }));
                            }
                            Truth::False => {}
                            Truth::Unknown(reasons) => unknowns.extend(reasons),
                        }
                    }
                }
            }
            Traversal::ByteFlow { assurance, edges } => {
                let destinations =
                    self.flow_endpoint_candidates(destination, effect_bindings, budget)?;
                // With nothing to reach, no source is searched.
                let sources = if destinations.is_empty() {
                    Vec::new()
                } else {
                    self.flow_endpoint_candidates(source, effect_bindings, budget)?
                };
                for (from, from_truth) in &sources {
                    let reached = self.byte_flow_reach(from, assurance, &edges);
                    for (to, to_truth) in &destinations {
                        if !reached.contains(*to) {
                            continue;
                        }
                        budget.charge()?;
                        let Some((route, route_truth)) =
                            self.byte_flow_path(from, to, assurance, &edges)?
                        else {
                            continue;
                        };
                        let truth = from_truth
                            .clone()
                            .and(|| Ok(to_truth.clone()))?
                            .and(|| Ok(route_truth))?
                            .and(|| Ok(self.route(provenance, &route)))?;
                        match truth {
                            Truth::True => {
                                return Ok(Outcome::Match(Witness::Flow {
                                    source: (*from).clone(),
                                    destination: (*to).clone(),
                                    route,
                                }));
                            }
                            Truth::False => {}
                            Truth::Unknown(reasons) => unknowns.extend(reasons),
                        }
                    }
                }
            }
        }
        if self.plan.causality.coverage.level != CoverageLevel::Full {
            unknowns.push(Unknown::CausalCoverageNotFull);
        }
        if !incomplete.is_empty() {
            unknowns.push(Unknown::TraversalIncomplete {
                sources: incomplete,
            });
        }
        Ok(if unknowns.is_empty() {
            Outcome::NoMatch
        } else {
            Outcome::Indeterminate(unknowns)
        })
    }

    fn route(&self, provenance: RouteProvenance, route: &[OccurrenceId]) -> Truth {
        match provenance {
            RouteProvenance::Any => Truth::True,
            RouteProvenance::NonemptyOnEveryOccurrence => route
                .iter()
                .all(|id| {
                    self.nodes
                        .get(id)
                        .is_some_and(|node| !node.provenance.is_empty())
                })
                .into(),
        }
    }
}
