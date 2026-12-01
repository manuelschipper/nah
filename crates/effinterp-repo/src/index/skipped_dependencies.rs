use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::AnalyzedEntrypoint;
use crate::compose::Composition;
use crate::discover::LaunchEdge;
use crate::module::ModuleRegistry;
use crate::snapshot::DependencyManifest;

/// Scope skipped source candidates to their reachable entrypoints. An empty
/// list records a known candidate with no identified dependents.
pub(super) fn skipped_dependencies(
    manifest: &DependencyManifest,
    registry: &ModuleRegistry,
    entrypoints: &[AnalyzedEntrypoint],
    composed: &BTreeMap<String, Arc<Composition>>,
    launch_edges: &[LaunchEdge],
    discovered: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, Vec<String>> {
    let skipped: BTreeSet<String> = manifest
        .skipped_source_paths()
        .map(str::to_string)
        .collect();
    let augmented = registry.with_source_candidates(skipped.iter().map(String::as_str));
    let mut dependencies: BTreeMap<String, BTreeSet<String>> = skipped
        .iter()
        .map(|path| (path.clone(), BTreeSet::new()))
        .collect();
    for (path, ids) in discovered {
        if let Some(dependents) = dependencies.get_mut(path) {
            dependents.extend(ids.iter().cloned());
        }
    }

    for analyzed in entrypoints {
        let id = &analyzed.entrypoint.id;
        if let Some(plan) = analyzed.plan() {
            for path in plan.boundaries.iter().filter_map(|boundary| {
                (boundary.reason.as_str() == "unresolved_source")
                    .then_some(boundary.detail.as_deref())
                    .flatten()
                    .and_then(|detail| detail.strip_prefix("sourced file "))
                    .map(|path| match path.rsplit_once(": ") {
                        Some((
                            path,
                            "missing" | "escapes" | "not_a_file" | "dependency_denied"
                            | "namespace_denied",
                        )) => path,
                        _ => path,
                    })
            }) {
                if let Some(dependents) = dependencies.get_mut(path) {
                    dependents.insert(id.clone());
                }
            }
        }
        let mut pending = vec![analyzed.entrypoint.source_file.clone()];
        if let Some(composition) = composed.get(id) {
            pending.extend(composition.deps.iter().cloned());
        }
        pending.extend(
            launch_edges
                .iter()
                .filter(|edge| edge.wrapper == *id)
                .map(|edge| edge.launched.clone()),
        );
        let mut visited = BTreeSet::new();
        while let Some(path) = pending.pop() {
            if !visited.insert(path.clone()) {
                continue;
            }
            let Some(importer) = augmented.files.get(&path) else {
                continue;
            };
            let targets: Vec<String> = importer
                .summary
                .imports
                .iter()
                .chain(&importer.summary.scoped_imports)
                .chain(&importer.summary.exports)
                .filter_map(|binding| augmented.resolve_import(importer, binding))
                .map(|target| target.path.clone())
                .collect();
            for target in targets {
                if let Some(dependents) = dependencies.get_mut(&target) {
                    dependents.insert(id.clone());
                } else {
                    pending.push(target);
                }
            }
        }
    }

    dependencies
        .into_iter()
        .map(|(path, entrypoints)| (path, entrypoints.into_iter().collect()))
        .collect()
}
