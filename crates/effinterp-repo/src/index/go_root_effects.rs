use std::collections::BTreeMap;
use std::sync::Arc;

use effinterp_proto::Effect;
use serde::{Deserialize, Serialize};

use super::{AnalyzedEntrypoint, EntrypointOutcome, IndexBudget};
use crate::compose::{Composition, go_root_effects};
use crate::module::ModuleRegistry;

/// One effect of a Go entrypoint's root function under the package view: the
/// effect its own file's plan produced, and the effect the package's other
/// files resolve it to by substituting the values they declare.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoRootEffect {
    pub plan: Effect,
    pub resolved: Effect,
}

/// The package view of every Go entrypoint's root function, keyed by source
/// file. Derived here rather than read from the registry at query time,
/// because the registry is an analysis cache that no saved snapshot carries:
/// a loaded index must answer exactly as the live one does.
pub(super) fn go_root_effects_all(
    entrypoints: &mut [AnalyzedEntrypoint],
    registry: &ModuleRegistry,
    composed: &mut BTreeMap<String, Arc<Composition>>,
    budget: &mut IndexBudget,
) -> BTreeMap<String, Vec<GoRootEffect>> {
    let mut out: BTreeMap<String, Vec<GoRootEffect>> = BTreeMap::new();
    for analyzed in entrypoints {
        let file = &analyzed.entrypoint.source_file;
        if analyzed.entrypoint.registration.is_some()
            || analyzed.plan().is_none()
            || out.contains_key(file)
        {
            continue;
        }
        let Some(module) = registry.files.get(file) else {
            continue;
        };
        if !registry.go_packages.contains_key(file) {
            continue;
        }
        let effects = if budget.charge(0, 0).is_ok() {
            let Some(composition) = composed.get_mut(&analyzed.entrypoint.id) else {
                continue;
            };
            go_root_effects(registry, module, "main", Arc::make_mut(composition))
                .into_iter()
                .map(|(plan, resolved)| GoRootEffect { plan, resolved })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        match budget.charge(1, effinterp_proto::canonical_json(&effects).len() as u64) {
            Ok(()) => {
                out.insert(file.clone(), effects);
            }
            Err(limit) => {
                analyzed.outcome = EntrypointOutcome::LimitReached {
                    limit: limit.to_string(),
                };
                composed.remove(&analyzed.entrypoint.id);
            }
        }
    }
    out
}
