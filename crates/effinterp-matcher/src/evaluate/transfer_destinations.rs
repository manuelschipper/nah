use std::collections::BTreeSet;

use effinterp_proto::{CausalReason, OccurrenceKind};

use crate::query::{Outcome, Refusal, ResourcePredicate, Truth, Unknown, Witness};
use crate::validate::Budget;

use super::Evaluator;

impl Evaluator<'_> {
    /// Transfer destinations can come from any carrier on the bound effect's
    /// resource with the same execution, realm, condition, modality and provenance.
    pub(super) fn transfer_destinations(
        &self,
        bound: usize,
        count: u32,
        destination: &ResourcePredicate,
        budget: &mut Budget,
    ) -> Result<Outcome, Refusal> {
        let Some(graph) = &self.plan.causality.graph else {
            return Ok(Outcome::Indeterminate(vec![
                Unknown::CausalDetailUnavailable,
            ]));
        };
        let effect = &self.plan.effects[bound];
        let carriers = graph
            .nodes
            .iter()
            .filter(|node| {
                node.execution == Some(effect.execution)
                    && node.realm == effect.realm
                    && node.condition == effect.condition
                    && node.modality == effect.modality
                    && node.provenance == effect.provenance
                    && matches!(&node.occurrence, OccurrenceKind::ResourceInteraction {
                        resource, ..
                    } if *resource == effect.resource)
            })
            .map(|node| &node.id)
            .collect::<BTreeSet<_>>();
        let mut destinations = Vec::new();
        for edge in &graph.edges {
            budget.charge()?;
            if edge.reason != CausalReason::ResourceTransfer
                || edge.condition != effect.condition
                || !carriers.contains(&edge.from)
            {
                continue;
            }
            if let Some(node) = self.nodes.get(&edge.to)
                && node.condition == effect.condition
                && matches!(node.occurrence, OccurrenceKind::ResourceInteraction { .. })
            {
                destinations.push(*node);
            }
        }
        if destinations.len() != count as usize {
            return Ok(Outcome::NoMatch);
        }
        let mut truth = Truth::True;
        for node in &destinations {
            let OccurrenceKind::ResourceInteraction {
                operation,
                resource,
                attributes,
                ..
            } = &node.occurrence
            else {
                unreachable!("destinations are resource interactions");
            };
            truth = truth.and(|| {
                self.match_resource_predicate(
                    destination,
                    self.occurrence_target(node, operation, resource, attributes),
                    node.execution,
                    node.execution
                        .and_then(|execution| self.bindings.get(&execution)),
                    self.interaction_effect_id(node),
                    0,
                )
            })?;
        }
        Ok(match truth {
            Truth::True => Outcome::Match(Witness::TransferDestinations {
                destinations: destinations.iter().map(|node| node.id.clone()).collect(),
            }),
            Truth::False => Outcome::NoMatch,
            Truth::Unknown(unknowns) => Outcome::Indeterminate(unknowns),
        })
    }
}
