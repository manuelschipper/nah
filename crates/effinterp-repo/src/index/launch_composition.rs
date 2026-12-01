use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::{AnalyzedEntrypoint, EntrypointOutcome, IndexBudget, RepositoryLimits};
use crate::compose::{Composition, compose_callable};
use crate::discover::LaunchEdge;
use crate::module::ModuleRegistry;

pub(super) const LAUNCH_COMPOSITION_PREFIX: &str = "\0launch:";

/// Keep launched-source compositions distinct from entrypoint id keys.
pub(super) fn launch_composition_key(file: &str) -> String {
    format!("{LAUNCH_COMPOSITION_PREFIX}{file}")
}

/// Compose each distinct launched source once, attributing budget exhaustion
/// to the entrypoints that launch it.
pub(super) fn compose_launched_sources(
    entrypoints: &mut [AnalyzedEntrypoint],
    launch_edges: &[LaunchEdge],
    registry: &ModuleRegistry,
    limits: RepositoryLimits,
    budget: &mut IndexBudget,
    composed: &mut BTreeMap<String, Arc<Composition>>,
) {
    let selected_sources: BTreeSet<&str> = launch_edges
        .iter()
        .map(|edge| edge.launched.as_str())
        .collect();
    for file in selected_sources {
        if let Err(limit) = budget.charge(0, 0) {
            limit_launch_wrappers(entrypoints, launch_edges, composed, file, limit);
            continue;
        }
        if let Some(module) = registry.files.get(file) {
            let composition = compose_callable(registry, module, limits);
            let retain = !composition.effects.is_empty()
                || !composition.boundaries.is_empty()
                || !composition.resolved_calls.is_empty();
            let retained_bytes = if retain {
                composition.retained_bytes()
            } else {
                0
            };
            match budget.charge(composition.budget.steps, retained_bytes) {
                Ok(()) => {
                    if retain {
                        composed.insert(launch_composition_key(file), Arc::new(composition));
                    }
                }
                Err(limit) => {
                    limit_launch_wrappers(entrypoints, launch_edges, composed, file, limit);
                }
            }
        }
    }
}

/// Mark every wrapper of this source as limited and discard its composition.
pub(super) fn limit_launch_wrappers(
    entrypoints: &mut [AnalyzedEntrypoint],
    launch_edges: &[LaunchEdge],
    composed: &mut BTreeMap<String, Arc<Composition>>,
    file: &str,
    limit: &str,
) {
    for wrapper in launch_edges
        .iter()
        .filter(|edge| edge.launched == file)
        .map(|edge| edge.wrapper.as_str())
    {
        if let Some(analyzed) = entrypoints
            .iter_mut()
            .find(|entry| entry.entrypoint.id == wrapper)
        {
            analyzed.outcome = EntrypointOutcome::LimitReached {
                limit: limit.to_string(),
            };
            composed.remove(wrapper);
        }
    }
}
