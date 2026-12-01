use std::collections::BTreeMap;
use std::sync::Arc;

use effinterp_proto::{AffectedScope, AnalysisGraph, AnalysisStatus, PartialReason};

use super::launch_composition::LAUNCH_COMPOSITION_PREFIX;
use super::{AnalyzedEntrypoint, EntrypointOutcome, SkipCategory, SkippedPath};
use crate::compose::Composition;
use crate::discover::LaunchEdge;

/// Derive repository snapshot completeness, scoping a launched composition's
/// limits to its wrapper entrypoints.
pub(super) fn snapshot_state(
    entrypoints: &[AnalyzedEntrypoint],
    skipped: &[SkippedPath],
    skips_truncated: bool,
    composed: &BTreeMap<String, Arc<Composition>>,
    launch_edges: &[LaunchEdge],
) -> AnalysisStatus {
    let scope = || {
        AffectedScope::all(vec![
            AnalysisGraph::Effects,
            AnalysisGraph::Execution,
            AnalysisGraph::Occurrences,
            AnalysisGraph::ResourceState,
            AnalysisGraph::Causality,
            AnalysisGraph::Provenance,
        ])
    };
    let mut reasons: Vec<PartialReason> = skipped
        .iter()
        .filter_map(|skip| match skip.category {
            SkipCategory::Ignored => None,
            SkipCategory::Limit => Some(PartialReason::LimitReached {
                limit: skip.reason.clone(),
                scope: scope(),
            }),
            SkipCategory::Failure => Some(PartialReason::UnanalyzedInput {
                path: skip.path.clone(),
                scope: scope(),
            }),
        })
        .collect();
    if skips_truncated {
        reasons.push(PartialReason::LimitReached {
            limit: "crawl.max_skips".to_string(),
            scope: scope(),
        });
    }
    reasons.extend(
        entrypoints
            .iter()
            .filter_map(|entrypoint| match &entrypoint.outcome {
                EntrypointOutcome::Analyzed { .. } => None,
                EntrypointOutcome::Failed { .. } => Some(PartialReason::AnalysisFailure {
                    entrypoint: entrypoint.entrypoint.id.clone(),
                    scope: AffectedScope::entrypoint(
                        entrypoint.entrypoint.id.clone(),
                        scope().graphs,
                    ),
                }),
                EntrypointOutcome::LimitReached { limit } => Some(PartialReason::LimitReached {
                    limit: limit.clone(),
                    scope: AffectedScope::entrypoint(
                        entrypoint.entrypoint.id.clone(),
                        scope().graphs,
                    ),
                }),
            }),
    );
    for entrypoint in entrypoints {
        if let Some(plan) = entrypoint.plan() {
            for limit in plan
                .boundaries
                .iter()
                .filter_map(|boundary| boundary.limit.as_ref())
            {
                reasons.push(PartialReason::LimitReached {
                    limit: limit.clone(),
                    scope: AffectedScope::entrypoint(
                        entrypoint.entrypoint.id.clone(),
                        scope().graphs,
                    ),
                });
            }
        }
    }
    for (id, composition) in composed {
        let mut entrypoints = match id.strip_prefix(LAUNCH_COMPOSITION_PREFIX) {
            Some(file) => launch_edges
                .iter()
                .filter(|edge| edge.launched == file)
                .map(|edge| edge.wrapper.clone())
                .collect(),
            None => vec![id.clone()],
        };
        entrypoints.sort();
        entrypoints.dedup();
        for limit in composition
            .boundaries
            .iter()
            .filter_map(|boundary| boundary.limit.as_ref())
        {
            reasons.push(PartialReason::LimitReached {
                limit: limit.clone(),
                scope: AffectedScope {
                    all_entrypoints: false,
                    entrypoints: entrypoints.clone(),
                    graphs: scope().graphs,
                },
            });
        }
    }
    reasons.sort_by_key(|reason| serde_json::to_string(reason).expect("partial reason serializes"));
    reasons.dedup();
    if reasons.is_empty() {
        AnalysisStatus::Complete
    } else {
        AnalysisStatus::Partial { reasons }
    }
}
