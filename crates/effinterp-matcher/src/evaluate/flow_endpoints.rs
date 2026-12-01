use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, EffectId, EffectTarget, OccurrenceId, OccurrenceKind, OccurrenceNode, Plan, Port,
    ResourceExpr,
};

use crate::query::{
    AttributePredicate, AttributeTest, Endpoint, PortKind, PortScope, Refusal, Truth, Unknown,
};
use crate::render;
use crate::validate::Budget;

use super::Evaluator;

/// Flow endpoint candidates: occurrences with what the endpoint leaves of them.
pub(super) type FlowEndpointCandidates<'a> = Vec<(&'a OccurrenceId, Truth)>;

impl<'a> Evaluator<'a> {
    /// The plan effect whose occurrence this is.
    pub(super) fn occurrence_effect(&self, occurrence: &OccurrenceId) -> Option<&'a EffectId> {
        self.effect_occurrences
            .iter()
            .position(|owned| *owned == Some(occurrence))
            .map(|index| &self.plan.effects[index].id)
    }

    /// An occurrence supplies its own modality and condition. Request assurance
    /// is available only from a plan effect.
    pub(super) fn occurrence_target<'t>(
        &self,
        node: &'t OccurrenceNode,
        operation: &'t effinterp_proto::Operation,
        resource: &'t ResourceExpr,
        attributes: &'t BTreeMap<String, AttrValue>,
    ) -> EffectTarget<'t> {
        EffectTarget {
            operation,
            resource,
            attributes,
            realm: &node.realm,
            modality: Some(node.modality),
            request_assurance: None,
            condition: Some(&node.condition),
            execution_assurance: node.execution.and_then(|execution| {
                self.plan
                    .execution_graph
                    .nodes
                    .get(execution.0 as usize)
                    .map(|execution| execution.assurance)
            }),
        }
    }

    fn occurrence(
        &self,
        endpoint: &Endpoint,
        node: &OccurrenceNode,
        effect_bindings: &BTreeMap<String, usize>,
    ) -> Result<Truth, Refusal> {
        match (endpoint, &node.occurrence) {
            (
                Endpoint::Interaction(selector),
                OccurrenceKind::ResourceInteraction {
                    operation,
                    resource,
                    attributes,
                },
            ) => self.match_selector(
                selector,
                self.occurrence_target(node, operation, resource, attributes),
                node.execution,
                node.execution
                    .and_then(|execution| self.bindings.get(&execution)),
                self.occurrence_effect(&node.id),
            ),
            (Endpoint::Value(text), OccurrenceKind::Value { value }) => {
                Ok(text.matches(&render::rendered_resource(value)).into())
            }
            (Endpoint::EffectBinding { name }, OccurrenceKind::ResourceInteraction { .. }) => {
                Ok(self.effect_occurrences[effect_bindings[name]]
                    .is_some_and(|id| *id == node.id)
                    .into())
            }
            (Endpoint::Port { kind, scope }, OccurrenceKind::Port { port }) => {
                self.port(*kind, scope, node, port, effect_bindings)
            }
            _ => Ok(Truth::False),
        }
    }

    fn port(
        &self,
        kind: PortKind,
        scope: &PortScope,
        node: &OccurrenceNode,
        port: &Port,
        effect_bindings: &BTreeMap<String, usize>,
    ) -> Result<Truth, Refusal> {
        let typed = matches!(
            (kind, port),
            (PortKind::Stdout, Port::Stdout)
                | (PortKind::Code, Port::Code)
                | (PortKind::NetworkRequest, Port::HttpRequestBody)
                | (PortKind::NetworkResponse, Port::HttpResponseBody)
                | (PortKind::ConsumedStdin, Port::Stdin)
        );
        if !typed {
            return Ok(Truth::False);
        }
        let Some(execution) = node.execution else {
            return Ok(Truth::Unknown(vec![Unknown::PortExecutionUnavailable {
                occurrence: node.id.clone(),
            }]));
        };
        if let PortScope::SameExecution { binding } = scope
            && self.plan.effects[effect_bindings[binding]].execution != execution
        {
            return Ok(Truth::False);
        }
        if kind != PortKind::ConsumedStdin {
            return Ok(Truth::True);
        }
        let mut consumed = Truth::False;
        for effect in &self.plan.effects {
            if effect.execution == execution
                && effect.operation.as_str() == "process.code_execution"
            {
                let source = AttributePredicate {
                    name: "source".into(),
                    test: AttributeTest::Equals(AttrValue::String("stdin".into())),
                }
                .test(&effect.attributes);
                consumed = consumed.or(|| Ok(source))?;
            }
        }
        Ok(consumed)
    }

    /// Tests a flow endpoint against the first occurrence with this ID in graph order.
    pub(super) fn match_flow_endpoint(
        &self,
        endpoint: &Endpoint,
        id: &OccurrenceId,
        effect_bindings: &BTreeMap<String, usize>,
    ) -> Result<Truth, Refusal> {
        self.nodes.get(id).map_or(Ok(Truth::False), |node| {
            self.occurrence(endpoint, node, effect_bindings)
        })
    }

    /// Occurrences the endpoint does not disprove, in graph order. A bound
    /// effect's endpoint is its own occurrence, found without a scan; any
    /// other endpoint that names no binding is scanned once per query.
    pub(super) fn flow_endpoint_candidates(
        &self,
        endpoint: &Endpoint,
        effect_bindings: &BTreeMap<String, usize>,
        budget: &mut Budget,
    ) -> Result<FlowEndpointCandidates<'a>, Refusal> {
        let bound = match endpoint {
            Endpoint::EffectBinding { name } => {
                budget.charge()?;
                return Ok(self.effect_occurrences[effect_bindings[name]]
                    .and_then(|id| self.nodes_by_id.get(id))
                    .into_iter()
                    .flatten()
                    .filter(|node| {
                        matches!(node.occurrence, OccurrenceKind::ResourceInteraction { .. })
                    })
                    .map(|node| (&node.id, Truth::True))
                    .collect());
            }
            Endpoint::Port {
                scope: PortScope::SameExecution { .. },
                ..
            } => true,
            Endpoint::Interaction(_) | Endpoint::Value(_) | Endpoint::Port { .. } => false,
        };
        let key = std::ptr::from_ref(endpoint);
        if !bound && let Some(candidates) = self.endpoint_candidates.borrow().get(&key) {
            return Ok(candidates.clone());
        }
        let mut out = Vec::new();
        for node in self
            .plan
            .causality
            .graph
            .iter()
            .flat_map(|graph| &graph.nodes)
        {
            budget.charge()?;
            match self.occurrence(endpoint, node, effect_bindings)? {
                Truth::False => {}
                truth => out.push((&node.id, truth)),
            }
        }
        if !bound {
            self.endpoint_candidates
                .borrow_mut()
                .insert(key, out.clone());
        }
        Ok(out)
    }
}

/// Pairs each effect with its first matching, unclaimed occurrence in graph order.
pub(super) fn pair_effect_occurrences(plan: &Plan) -> Vec<Option<&OccurrenceId>> {
    // Interactions by execution and operation, in graph order, so each
    // effect searches only the occurrences that could own it: each one
    // unclaimed, and where it starts, past the claimed ones before the first
    // unclaimed. Effects usually come in their occurrences' order, so a
    // command that deletes thousands of listed files searches past none.
    let mut interactions: BTreeMap<_, (usize, Vec<(&OccurrenceNode, bool)>)> = BTreeMap::new();
    for node in plan.causality.graph.iter().flat_map(|graph| &graph.nodes) {
        if let (Some(execution), OccurrenceKind::ResourceInteraction { operation, .. }) =
            (node.execution, &node.occurrence)
        {
            interactions
                .entry((execution, operation.0.as_str()))
                .or_default()
                .1
                .push((node, false));
        }
    }
    plan.effects
        .iter()
        .map(|effect| {
            let (unclaimed, nodes) =
                interactions.get_mut(&(effect.execution, effect.operation.0.as_str()))?;
            let index = (*unclaimed..nodes.len()).find(|index| {
                let (node, claimed) = nodes[*index];
                !claimed && occurrence_owns_effect(node, effect)
            })?;
            let (node, claimed) = &mut nodes[index];
            *claimed = true;
            let node: &OccurrenceNode = node;
            while nodes.get(*unclaimed).is_some_and(|(_, claimed)| *claimed) {
                *unclaimed += 1;
            }
            Some(&node.id)
        })
        .collect()
}

fn occurrence_owns_effect(node: &OccurrenceNode, effect: &effinterp_proto::Effect) -> bool {
    node.execution == Some(effect.execution)
        && node.realm == effect.realm
        && node.modality == effect.modality
        && node.condition == effect.condition
        && node.provenance == effect.provenance
        && matches!(
            &node.occurrence,
            OccurrenceKind::ResourceInteraction {
                operation,
                resource,
                attributes,
            } if operation == &effect.operation
                && resource == &effect.resource
                && attributes == &effect.attributes
        )
}
