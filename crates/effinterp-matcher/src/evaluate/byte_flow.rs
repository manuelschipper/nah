mod state_transitions;

use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    AttrValue, CausalAssurance, CausalEdge, CausalReason, OccurrenceId, OccurrenceKind,
    OccurrenceNode, Port,
};
use effinterp_trace::causal_path_in_graph_with;

use crate::query::{ByteFlowAssurance, ByteFlowEdgeKind, Refusal, Selector, Truth};

use super::Evaluator;

/// Byte-flow reach by source occurrence and traversal. An avoided selector
/// is keyed by its address in the query under evaluation, so
/// `Evaluator::evaluate_in` drops those entries before the next query.
pub(super) type ByteFlowReaches<'a> = BTreeMap<
    (
        &'a OccurrenceId,
        ByteFlowAssurance,
        Vec<ByteFlowEdgeKind>,
        Option<*const Selector>,
    ),
    std::rc::Rc<BTreeSet<&'a OccurrenceId>>,
>;

impl<'a> Evaluator<'a> {
    /// A byte-flow path prefers a proved route to any route with unknown
    /// evidence. Neither passes through an interaction `avoiding` matches
    /// between its endpoints; one it may match leaves the route unknown.
    pub(super) fn byte_flow_path(
        &self,
        from: &OccurrenceId,
        to: &OccurrenceId,
        assurance: ByteFlowAssurance,
        edges: &[ByteFlowEdgeKind],
        avoiding: Option<&Selector>,
    ) -> Result<Option<(Vec<OccurrenceId>, Truth)>, Refusal> {
        let (Some(source), Some(destination)) = (self.nodes.get(from), self.nodes.get(to)) else {
            return Ok(None);
        };
        let open = |node: &OccurrenceNode| -> Result<Truth, Refusal> {
            if node.id == source.id || node.id == destination.id {
                return Ok(Truth::True);
            }
            avoiding.map_or(Ok(Truth::True), |avoiding| {
                Ok(self.avoided_occurrence(node, avoiding)?.not())
            })
        };
        if let Some(route) = causal_path_in_graph_with(
            &self.nodes,
            &self.edges_from,
            from,
            to,
            |node| {
                matches!(
                    self.byte_occurrence(node, source, destination),
                    Ok(Truth::True)
                ) && matches!(open(node), Ok(Truth::True))
            },
            |edge| {
                matches!(
                    self.byte_edge(edge, source, destination, assurance, edges),
                    Ok(Truth::True)
                )
            },
        ) {
            return Ok(Some((route, Truth::True)));
        }
        let possible = causal_path_in_graph_with(
            &self.nodes,
            &self.edges_from,
            from,
            to,
            |node| {
                !matches!(
                    self.byte_occurrence(node, source, destination),
                    Ok(Truth::False)
                ) && !matches!(open(node), Ok(Truth::False))
            },
            |edge| {
                !matches!(
                    self.byte_edge(edge, source, destination, assurance, edges),
                    Ok(Truth::False)
                )
            },
        );
        let Some(route) = possible else {
            return Ok(None);
        };
        let mut truth = Truth::True;
        for id in &route {
            let Some(node) = self.nodes.get(id) else {
                return Ok(None);
            };
            truth = truth.and(|| self.byte_occurrence(node, source, destination))?;
            truth = truth.and(|| open(node))?;
        }
        for pair in route.windows(2) {
            truth = truth.and(|| {
                self.byte_link(&pair[0], &pair[1], source, destination, assurance, edges)
            })?;
        }
        Ok(Some((route, truth)))
    }

    /// The occurrences in `from`'s realm that some chain of byte edges of
    /// the traversal's kinds reaches from it, `from` included, whatever their
    /// conditions, and the code a launch argument or the launcher's stdin
    /// among them hands another realm (see [`Self::launch_argument_edge`] and
    /// [`Self::launch_stdin_edge`]). A byte route needs such a chain, so a destination outside
    /// this set is never searched; one search per source then serves every
    /// destination. Like the route search it narrows, it costs no steps: a
    /// step is charged for each destination it reaches instead. An
    /// interaction `avoiding` surely matches is reached but never passed.
    pub(super) fn byte_flow_reach(
        &self,
        from: &'a OccurrenceId,
        assurance: ByteFlowAssurance,
        edges: &[ByteFlowEdgeKind],
        avoiding: Option<&Selector>,
    ) -> std::rc::Rc<BTreeSet<&'a OccurrenceId>> {
        let key = (
            from,
            assurance,
            edges.to_vec(),
            avoiding.map(std::ptr::from_ref),
        );
        if let Some(reached) = self.byte_reaches.borrow().get(&key) {
            return reached.clone();
        }
        let mut reached = BTreeSet::new();
        let Some(source) = self.nodes.get(from) else {
            return std::rc::Rc::new(reached);
        };
        let mut pending = vec![from];
        reached.insert(from);
        while let Some(id) = pending.pop() {
            for edge in self.edges_from.get(id).into_iter().flatten() {
                let Some(node) = self.nodes.get(&edge.to) else {
                    continue;
                };
                if self.byte_edge_kind(edge, assurance, edges) == Truth::False {
                    continue;
                }
                // From the other realm only the launched command's stdin is
                // followed onward, to the code it runs from it.
                let onward = (node.realm == source.realm || stdin_code_occurrence(node))
                    && avoiding.is_none_or(|avoiding| {
                        !matches!(self.avoided_occurrence(node, avoiding), Ok(Truth::True))
                    });
                if reached.insert(&edge.to) && onward {
                    pending.push(&edge.to);
                }
            }
        }
        let reached = std::rc::Rc::new(reached);
        self.byte_reaches.borrow_mut().insert(key, reached.clone());
        reached
    }

    /// Whether a route's occurrence is an interaction the traversal avoids.
    fn avoided_occurrence(
        &self,
        node: &OccurrenceNode,
        avoiding: &Selector,
    ) -> Result<Truth, Refusal> {
        let OccurrenceKind::ResourceInteraction {
            operation,
            resource,
            attributes,
            ..
        } = &node.occurrence
        else {
            return Ok(Truth::False);
        };
        self.match_selector(
            avoiding,
            self.occurrence_target(node, operation, resource, attributes),
            node.execution,
            node.execution
                .and_then(|execution| self.bindings.get(&execution)),
            self.interaction_effect_id(node),
        )
    }

    fn byte_occurrence(
        &self,
        node: &OccurrenceNode,
        source: &OccurrenceNode,
        destination: &OccurrenceNode,
    ) -> Result<Truth, Refusal> {
        // Only the destination may lie in another realm, with the stdin
        // that carries code to it, and only a launch argument or launch
        // stdin edge leads there (`byte_edge_kind`).
        if !byte_occurrence_realm_allowed(
            node.realm == source.realm,
            node.id == destination.id,
            node.realm == destination.realm,
            stdin_code_occurrence(node),
            stdin_code_occurrence(destination),
        ) {
            return Ok(Truth::False);
        }
        self.byte_flow_route_condition(
            node.condition.as_ref(),
            source.condition.as_ref(),
            destination.condition.as_ref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn byte_link(
        &self,
        from: &OccurrenceId,
        to: &OccurrenceId,
        source: &OccurrenceNode,
        destination: &OccurrenceNode,
        assurance: ByteFlowAssurance,
        edges: &[ByteFlowEdgeKind],
    ) -> Result<Truth, Refusal> {
        let mut truth = Truth::False;
        for edge in self.edges_from.get(from).into_iter().flatten() {
            if edge.to == *to {
                truth = truth.or(|| self.byte_edge(edge, source, destination, assurance, edges))?;
            }
        }
        Ok(truth)
    }

    fn byte_edge(
        &self,
        edge: &CausalEdge,
        source: &OccurrenceNode,
        destination: &OccurrenceNode,
        assurance: ByteFlowAssurance,
        edges: &[ByteFlowEdgeKind],
    ) -> Result<Truth, Refusal> {
        self.byte_edge_kind(edge, assurance, edges).and(|| {
            self.byte_flow_route_condition(
                edge.condition.as_ref(),
                source.condition.as_ref(),
                destination.condition.as_ref(),
            )
        })
    }

    /// Whether `edge` is of a kind the traversal follows, before conditions.
    fn byte_edge_kind(
        &self,
        edge: &CausalEdge,
        assurance: ByteFlowAssurance,
        edges: &[ByteFlowEdgeKind],
    ) -> Truth {
        let realm = |id| self.nodes.get(id).map(|node| &node.realm);
        let same_realm = realm(&edge.from) == realm(&edge.to);
        let launch_argument = !same_realm && self.launch_argument_edge(edge);
        let launch_stdin = !same_realm && !launch_argument && self.launch_stdin_edge(edge);
        let transition_carries_state = edge.reason == CausalReason::ResourceTransition
            && edges.contains(&ByteFlowEdgeKind::StateTransition)
            && self.resource_transition_carries_state(edge);
        byte_edge_kind_core(
            same_realm,
            launch_argument,
            launch_stdin,
            edge.reason,
            edge.assurance,
            assurance,
            edges,
            transition_carries_state,
        )
        .into()
    }

    /// A launcher's own argument that the command it starts in another realm
    /// runs as code, as `docker exec box sh -c "$SCRIPT"` hands the script to
    /// the container's shell. Realms keep their resources apart, so a byte
    /// route otherwise stays in its source's realm; these bytes are the one
    /// thing the launch itself carries across, and the plan states both the
    /// launch and the argument the launched command executes.
    fn launch_argument_edge(&self, edge: &CausalEdge) -> bool {
        let (Some(from), Some(to)) = (self.nodes.get(&edge.from), self.nodes.get(&edge.to)) else {
            return false;
        };
        matches!(from.occurrence, OccurrenceKind::Port { port: Port::Arg(_) })
            && occurrence_operation(to) == Some("process.code_execution")
            && occurrence_attribute(to, "source") == Some(&AttrValue::String("argument".into()))
            && self.execution_launches(from, to)
    }

    /// A launcher's stdin handed to the command it starts in another realm,
    /// as `docker exec -i box sh` and `ssh host sh` hand theirs to a shell
    /// that runs it. The route
    /// continues there only along that stdin to code run from it
    /// (`stdin_code_occurrence`), so bytes the launched command merely reads
    /// (`ssh host 'cat > f'`) reach nothing.
    fn launch_stdin_edge(&self, edge: &CausalEdge) -> bool {
        let (Some(from), Some(to)) = (self.nodes.get(&edge.from), self.nodes.get(&edge.to)) else {
            return false;
        };
        let stdin = |node: &OccurrenceNode| {
            matches!(node.occurrence, OccurrenceKind::Port { port: Port::Stdin })
        };
        stdin(from) && stdin(to) && self.execution_launches(from, to)
    }

    /// Whether the plan states that `from`'s execution starts `to`'s.
    fn execution_launches(&self, from: &OccurrenceNode, to: &OccurrenceNode) -> bool {
        from.execution
            .zip(to.execution)
            .is_some_and(|(launcher, launched)| {
                self.plan
                    .execution_graph
                    .edges
                    .iter()
                    .any(|launch| launch.from == launcher && launch.to == launched && !launch.cycle)
            })
    }
}

fn occurrence_operation(node: &OccurrenceNode) -> Option<&str> {
    match &node.occurrence {
        OccurrenceKind::ResourceInteraction { operation, .. } => Some(operation.as_str()),
        _ => None,
    }
}

/// An occurrence on the way from a command's stdin to the code it runs from
/// it: its stdin, its code port, or that code execution. A launched shell
/// that inherits its stdin is stated `interactive`, since its own analysis
/// cannot see what the launcher was given; a byte route that arrives through
/// that stdin shows the code is what the stdin carries.
fn stdin_code_occurrence(node: &OccurrenceNode) -> bool {
    matches!(
        node.occurrence,
        OccurrenceKind::Port {
            port: Port::Stdin | Port::Code
        }
    ) || occurrence_operation(node) == Some("process.code_execution")
        && matches!(
            occurrence_attribute(node, "source"),
            Some(AttrValue::String(source)) if source == "stdin" || source == "interactive"
        )
}

fn occurrence_attribute<'a>(node: &'a OccurrenceNode, name: &str) -> Option<&'a AttrValue> {
    match &node.occurrence {
        OccurrenceKind::ResourceInteraction { attributes, .. } => attributes.get(name),
        _ => None,
    }
}

/// Pure realm boundary rule for occurrences along a byte-flow route.
const fn byte_occurrence_realm_allowed(
    same_as_source_realm: bool,
    is_destination: bool,
    same_as_destination_realm: bool,
    node_is_stdin_code: bool,
    dest_is_stdin_code: bool,
) -> bool {
    same_as_source_realm
        || is_destination
        || (same_as_destination_realm && node_is_stdin_code && dest_is_stdin_code)
}

/// Pure edge-kind, realm-crossing, and assurance gating rule for byte-flow
/// traversal.
#[allow(clippy::too_many_arguments)]
fn byte_edge_kind_core(
    same_realm: bool,
    launch_argument: bool,
    launch_stdin: bool,
    reason: CausalReason,
    edge_assurance: CausalAssurance,
    requested_assurance: ByteFlowAssurance,
    edges: &[ByteFlowEdgeKind],
    transition_carries_state: bool,
) -> bool {
    if !same_realm && !launch_argument && !launch_stdin {
        return false;
    }
    match reason {
        CausalReason::ValueDependency if edges.contains(&ByteFlowEdgeKind::ValueDependency) => {
            match requested_assurance {
                ByteFlowAssurance::Exact => edge_assurance == CausalAssurance::Exact,
                ByteFlowAssurance::Conservative => true,
            }
        }
        CausalReason::ResourceTransfer
            if edges.contains(&ByteFlowEdgeKind::ContentPreservingTransfer) =>
        {
            true
        }
        CausalReason::Alias if edges.contains(&ByteFlowEdgeKind::Alias) => {
            edge_assurance == CausalAssurance::Exact
        }
        CausalReason::ResourceTransition if edges.contains(&ByteFlowEdgeKind::StateTransition) => {
            transition_carries_state
        }
        CausalReason::ValueDependency
        | CausalReason::ResourceTransfer
        | CausalReason::Alias
        | CausalReason::ResourceTransition
        | CausalReason::ControlDependency
        | CausalReason::Launch
        | CausalReason::Containment => false,
    }
}

#[cfg(kani)]
mod kani_proofs;
