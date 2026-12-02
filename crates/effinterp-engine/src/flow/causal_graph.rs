use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    ByteSpan, CausalAssurance, CausalCardinality, CausalEdge, CausalReason, ExecutionNodeRef,
    ExecutionRealm, Modality, OccurrenceDescriptor, OccurrenceId, OccurrenceKind, OccurrenceNode,
    Port, ProvenanceRef,
};

/// Causal graph insertion order assigns occurrence IDs and determines what survives the limits.
pub(super) struct CausalGraphBuilder<'a> {
    input_digest: String,
    provenance: &'a [effinterp_proto::ProvenanceNode],
    pub(super) nodes: Vec<OccurrenceNode>,
    node_conditions: BTreeMap<OccurrenceId, effinterp_proto::Condition>,
    pub(super) edges: Vec<CausalEdge>,
    pub(super) max_nodes: usize,
    pub(super) max_edges: usize,
    pub(super) saturated_nodes: bool,
    pub(super) saturated_edges: bool,
    pub(super) saturated_conditions: bool,
}

impl<'a> CausalGraphBuilder<'a> {
    pub(super) fn new(
        subject: &effinterp_proto::Subject,
        provenance: &'a [effinterp_proto::ProvenanceNode],
        max_nodes: usize,
        max_edges: usize,
    ) -> Self {
        let input_digest = effinterp_proto::canonical_hash(subject)
            .strip_prefix("blake3:")
            .expect("canonical hashes carry the blake3 prefix")
            .to_string();
        Self {
            input_digest,
            provenance,
            nodes: Vec::new(),
            node_conditions: BTreeMap::new(),
            edges: Vec::new(),
            max_nodes,
            max_edges,
            saturated_nodes: false,
            saturated_edges: false,
            saturated_conditions: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn add_occurrence(
        &mut self,
        origin: String,
        span: ByteSpan,
        semantic_kind: String,
        occurrence: OccurrenceKind,
        execution: Option<ExecutionNodeRef>,
        realm: ExecutionRealm,
        mut modality: Modality,
        condition: Option<effinterp_proto::Condition>,
        provenance: Vec<ProvenanceRef>,
    ) -> Option<OccurrenceId> {
        if condition
            .as_ref()
            .is_some_and(|condition| condition.is_widened())
        {
            self.saturated_conditions = true;
            modality = Modality::May;
        }
        if self.nodes.len() >= self.max_nodes {
            self.saturated_nodes = true;
            return None;
        }
        let id = OccurrenceId::derive(&OccurrenceDescriptor {
            input_digest: self.input_digest.clone(),
            origin,
            span,
            semantic_kind: match &condition {
                Some(c) => format!(
                    "{semantic_kind}:{}",
                    effinterp_proto::stable_hash("effinterp/condition/v1", &c.identity())
                ),
                None => semantic_kind,
            },
            local_ordinal: self.nodes.len() as u32,
        });
        let order = self.nodes.len() as u32;
        if let Some(condition) = &condition {
            self.node_conditions.insert(id.clone(), condition.clone());
        }
        self.nodes.push(OccurrenceNode {
            id: id.clone(),
            occurrence,
            execution,
            realm,
            modality,
            condition,
            order,
            cardinality: CausalCardinality::from_modality(modality),
            provenance,
        });
        Some(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn add_causal_edge(
        &mut self,
        from: Option<&OccurrenceId>,
        to: Option<&OccurrenceId>,
        reason: CausalReason,
        mut assurance: CausalAssurance,
        mut modality: Modality,
        condition: Option<effinterp_proto::Condition>,
        provenance: Vec<ProvenanceRef>,
    ) {
        let (Some(from), Some(to)) = (from, to) else {
            return;
        };
        let condition = effinterp_proto::Condition::compose(
            condition
                .iter()
                .chain(self.node_conditions.get(from))
                .chain(self.node_conditions.get(to)),
        );
        if condition
            .as_ref()
            .is_some_and(|condition| condition.is_widened())
        {
            self.saturated_conditions = true;
            modality = Modality::May;
            assurance = CausalAssurance::Conservative;
        }

        if self.edges.len() >= self.max_edges {
            self.saturated_edges = true;
            return;
        }
        self.edges.push(CausalEdge {
            from: from.clone(),
            to: to.clone(),
            reason,
            assurance,
            modality,
            condition,
            order: self.edges.len() as u32,
            cardinality: CausalCardinality::from_modality(modality),
            provenance,
        });
    }

    pub(super) fn provenance_span(&self, roots: &[ProvenanceRef]) -> ByteSpan {
        let mut pending = roots.to_vec();
        let mut seen = BTreeSet::new();
        while let Some(reference) = pending.pop() {
            if !seen.insert(reference) {
                continue;
            }
            let Some(node) = self.provenance.get(reference.0 as usize) else {
                continue;
            };
            if let effinterp_proto::ProvenanceKind::SourceSpan { start, end } = node.kind {
                return ByteSpan { start, end };
            }
            pending.extend(node.antecedents.iter().copied());
        }
        ByteSpan { start: 0, end: 0 }
    }
}

pub(super) fn causal_edge_modality(a: Modality, b: Modality) -> Modality {
    if a == Modality::MustOnSuccess && b == Modality::MustOnSuccess {
        Modality::MustOnSuccess
    } else {
        Modality::May
    }
}

pub(super) fn causal_edge_condition(
    a: Option<&effinterp_proto::Condition>,
    b: Option<&effinterp_proto::Condition>,
) -> Option<effinterp_proto::Condition> {
    effinterp_proto::Condition::compose(a.into_iter().chain(b))
}

pub(super) fn occurrence_origin(
    subject: &effinterp_proto::Subject,
    execution_graph: &effinterp_proto::ExecutionGraph,
    execution: Option<ExecutionNodeRef>,
) -> String {
    execution
        .and_then(|reference| execution_graph.nodes.get(reference.0 as usize))
        .and_then(|node| node.selected_source_path().map(str::to_string))
        .unwrap_or_else(|| match subject {
            effinterp_proto::Subject::Exec { .. } => "exec".to_string(),
            effinterp_proto::Subject::Shell { .. } => "shell".to_string(),
            effinterp_proto::Subject::Sql { .. } => "sql".to_string(),
            effinterp_proto::Subject::Source { language, .. } => language.clone(),
            effinterp_proto::Subject::ToolCall { call, .. } => call.name().to_string(),
        })
}

pub(super) fn occurrence_port_key(port: &Port) -> String {
    match &port {
        Port::Stdin => "stdin".to_string(),
        Port::Stdout => "stdout".to_string(),
        Port::Stderr => "stderr".to_string(),
        Port::Code => "code".to_string(),
        Port::Arg(index) => format!("arg:{index}"),
        Port::Value => "value".to_string(),
        Port::Property(name) => format!("property:{name}"),
        Port::Element(index) => format!("element:{index}"),
        Port::HttpRequestBody => "http_request_body".to_string(),
        Port::HttpResponseBody => "http_response_body".to_string(),
        Port::SqlInput => "sql_input".to_string(),
        Port::SqlResult => "sql_result".to_string(),
        Port::ArchiveInput => "archive_input".to_string(),
        Port::ArchiveOutput => "archive_output".to_string(),
    }
}

/// Assign canonical edge order after merging duplicates with the weakest assurance.
pub(super) fn normalize_causal_edges(mut edges: Vec<CausalEdge>) -> Vec<CausalEdge> {
    // Edges sort by (from, to, reason) and then by the serialized modality
    // and condition. Endpoints and reason almost always decide, so only the
    // edges that tie on them are serialized, each once: conditions grow with
    // a short-circuit chain, and serializing them per comparison, or for every
    // edge, made this sort dominate analysis time.
    edges.sort_by(|a, b| (&a.from, &a.to, a.reason).cmp(&(&b.from, &b.to, b.reason)));
    for tied in edges.chunk_by_mut(|a, b| a.from == b.from && a.to == b.to && a.reason == b.reason)
    {
        if tied.len() > 1 {
            tied.sort_by_cached_key(|edge| {
                (
                    effinterp_proto::canonical_json(&edge.modality),
                    effinterp_proto::canonical_json(&edge.condition),
                    edge.cardinality.min,
                    edge.cardinality.max,
                    edge.assurance,
                )
            });
        }
    }
    let mut merged: Vec<CausalEdge> = Vec::with_capacity(edges.len());
    for mut edge in edges {
        if let Some(previous) = merged.last_mut()
            && previous.from == edge.from
            && previous.to == edge.to
            && previous.reason == edge.reason
            && previous.modality == edge.modality
            && previous.condition == edge.condition
            && previous.cardinality == edge.cardinality
        {
            previous.assurance = previous.assurance.min(edge.assurance);
            previous.provenance.append(&mut edge.provenance);
            previous.provenance.sort_unstable();
            previous.provenance.dedup();
        } else {
            merged.push(edge);
        }
    }
    for (order, edge) in merged.iter_mut().enumerate() {
        edge.order = order as u32;
    }
    merged
}

/// Check depth and distinct reachable resource pairs on the canonical graph.
pub(super) fn causal_budget_saturation(
    nodes: &[effinterp_proto::OccurrenceNode],
    edges: &[effinterp_proto::CausalEdge],
    max_depth: usize,
    max_pairs: usize,
) -> (bool, bool) {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};

    let resources: Vec<_> = nodes
        .iter()
        .filter(|node| {
            matches!(
                node.occurrence,
                effinterp_proto::OccurrenceKind::ResourceInteraction { .. }
            )
        })
        .map(|node| node.id.clone())
        .collect();
    let resource_set: BTreeSet<_> = resources.iter().cloned().collect();
    let mut adjacency: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for edge in edges {
        adjacency
            .entry(edge.from.clone())
            .or_default()
            .push(edge.to.clone());
    }
    for successors in adjacency.values_mut() {
        successors.sort();
        successors.dedup();
    }

    let mut depth_saturated = false;
    let mut pairs_saturated = false;
    let mut pairs = 0usize;
    for start in resources {
        let mut visited = BTreeSet::from([start.clone()]);
        let mut pending = VecDeque::from([(start.clone(), 0usize)]);
        while let Some((node, depth)) = pending.pop_front() {
            let Some(successors) = adjacency.get(&node) else {
                continue;
            };
            if depth >= max_depth {
                depth_saturated |= successors
                    .iter()
                    .any(|successor| !visited.contains(successor));
                continue;
            }
            for successor in successors {
                if !visited.insert(successor.clone()) {
                    continue;
                }
                if successor != &start && resource_set.contains(successor) {
                    if pairs >= max_pairs {
                        pairs_saturated = true;
                    } else {
                        pairs += 1;
                    }
                }
                pending.push_back((successor.clone(), depth + 1));
            }
        }
        // Nothing further can change the answer.
        if depth_saturated && pairs_saturated {
            break;
        }
    }
    (depth_saturated, pairs_saturated)
}
