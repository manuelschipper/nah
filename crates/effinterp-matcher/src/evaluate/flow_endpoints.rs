use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, EffectId, EffectTarget, OccurrenceId, OccurrenceKind, OccurrenceNode, Port,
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
    /// The ID of the plan effect this interaction names as its own.
    pub(super) fn interaction_effect_id(&self, node: &OccurrenceNode) -> Option<&'a EffectId> {
        node.occurrence
            .interaction_effect()
            .and_then(|effect| self.plan.effects.get(effect.index()))
            .map(|effect| &effect.id)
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
        let execution = node
            .execution
            .and_then(|execution| self.plan.execution_graph.nodes.get(execution.0 as usize));
        EffectTarget {
            operation,
            resource,
            attributes,
            realm: &node.realm,
            modality: Some(node.modality),
            request_assurance: None,
            condition: Some(&node.condition),
            execution_assurance: execution.map(|execution| execution.assurance),
            process_table: execution.map(|execution| execution.process_table),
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
                    ..
                },
            ) => self.match_selector(
                selector,
                self.occurrence_target(node, operation, resource, attributes),
                node.execution,
                node.execution
                    .and_then(|execution| self.bindings.get(&execution)),
                self.interaction_effect_id(node),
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
