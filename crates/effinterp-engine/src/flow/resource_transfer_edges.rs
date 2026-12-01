use std::collections::BTreeSet;

use effinterp_proto::{AttrValue, CausalAssurance, CausalReason, Effect, Modality, OccurrenceId};

use crate::resource_transfer::TransferBinding;

use super::causal_graph::{CausalGraphBuilder, causal_edge_condition, causal_edge_modality};
use super::{effect_fs_path, fs_path_contains};

/// Project recorded transfer bindings once per surviving effect pair, then infer
/// stored content transfers using the exact edges already in the graph.
pub(super) fn add_resource_transfer_edges(
    graph: &mut CausalGraphBuilder<'_>,
    effects: &[Effect],
    effect_nodes: &[Option<OccurrenceId>],
    transfer_bindings: &[TransferBinding],
) {
    // Source-to-destination transfers, from the pairings the models and
    // language APIs recorded while lowering. Only an identical edge between
    // identical occurrence endpoints is dropped, so two identical calls keep
    // their own pairing; a pairing whose endpoint occurrence was refused by a
    // graph limit contributes nothing rather than a fabricated edge.
    let mut transfer_edges = BTreeSet::new();
    for binding in transfer_bindings {
        let (Some(source), Some(destination)) = (
            effects.get(binding.source as usize),
            effects.get(binding.destination as usize),
        ) else {
            continue;
        };
        let from = effect_nodes
            .get(binding.source as usize)
            .and_then(Option::as_ref);
        let to = effect_nodes
            .get(binding.destination as usize)
            .and_then(Option::as_ref);
        let (Some(from), Some(to)) = (from, to) else {
            continue;
        };
        if !transfer_edges.insert((from.clone(), to.clone())) {
            continue;
        }
        let mut provenance = source.provenance.clone();
        provenance.extend(destination.provenance.iter().copied());
        provenance.sort();
        provenance.dedup();
        graph.add_causal_edge(
            Some(from),
            Some(to),
            CausalReason::ResourceTransfer,
            binding.assurance,
            causal_edge_modality(source.modality, destination.modality),
            causal_edge_condition(source.condition.as_ref(), destination.condition.as_ref()),
            provenance,
        );
    }

    // A later unconditional directory read can consume the exact content
    // written inside it. Only a concrete exact write with an exact input
    // binding qualifies, and an intervening replacement leaves the conservative
    // state edge as the only claim.
    for (writer, source) in effects.iter().enumerate().filter(|(_, effect)| {
        effect.operation.as_str() == "filesystem.write"
            && effect.request_assurance == effinterp_proto::RequestAssurance::Exact
            && effect.condition.is_none()
            && effect_fs_path(effect).is_some()
    }) {
        let Some(writer_path) = effect_fs_path(source) else {
            continue;
        };
        let Some(writer_node) = effect_nodes.get(writer).and_then(Option::as_ref) else {
            continue;
        };
        let audited = graph.edges.iter().any(|edge| {
            edge.to == *writer_node
                && edge.assurance == CausalAssurance::Exact
                && matches!(
                    edge.reason,
                    CausalReason::ValueDependency | CausalReason::ResourceTransfer
                )
        });
        if !audited {
            continue;
        }
        for (reader, destination) in
            effects
                .iter()
                .enumerate()
                .skip(writer + 1)
                .filter(|(_, effect)| {
                    effect.operation.as_str() == "filesystem.read"
                        && effect.realm == source.realm
                        && effect.condition.is_none()
                        && effect_fs_path(effect)
                            .is_some_and(|path| fs_path_contains(path, writer_path))
                })
        {
            let replaced = effects[writer + 1..reader].iter().any(|effect| {
                let Some(path) = effect_fs_path(effect) else {
                    return false;
                };
                let overlaps =
                    fs_path_contains(path, writer_path) || fs_path_contains(writer_path, path);
                overlaps
                    && (matches!(
                        effect.operation.as_str(),
                        "filesystem.delete" | "filesystem.move" | "filesystem.create"
                    ) || effect.operation.as_str() == "filesystem.write"
                        && effect.attributes.get("append") != Some(&AttrValue::Bool(true)))
            });
            if replaced || graph.edges.len() >= graph.max_edges {
                if graph.edges.len() >= graph.max_edges {
                    graph.saturated_edges = true;
                }
                continue;
            }
            let Some(reader_node) = effect_nodes.get(reader).and_then(Option::as_ref) else {
                continue;
            };
            let mut provenance = source.provenance.clone();
            provenance.extend(destination.provenance.iter().copied());
            provenance.sort();
            provenance.dedup();
            graph.add_causal_edge(
                Some(writer_node),
                Some(reader_node),
                CausalReason::ResourceTransfer,
                CausalAssurance::Exact,
                Modality::May,
                None,
                provenance,
            );
        }
    }
}
