use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use effinterp_proto::{PathPlatform, Plan, ResourceExpr, ResourceIdentity};

use super::AnalyzedEntrypoint;
use super::launch_composition::LAUNCH_COMPOSITION_PREFIX;
use crate::compose::Composition;
use crate::discover::{Entrypoint, LaunchEdge, subject_cwd};
use crate::snapshot::{DependencyKind, DependencyManifest, dependency_keys};

fn frontend_key(path: &str) -> Option<String> {
    let extension = Path::new(path).extension().and_then(|value| value.to_str());
    let language = match extension {
        Some("go") => "go",
        Some("java") => "java",
        Some("js" | "jsx" | "mjs" | "cjs") => "javascript",
        Some("php") => "php",
        Some("py") => "python",
        Some("rb") => "ruby",
        Some("rs") => "rust",
        Some("sh") => "shell",
        Some("ts" | "tsx" | "mts" | "cts") => "typescript",
        _ => return None,
    };
    Some(format!("frontend:{language}"))
}

fn module_dependencies(manifest: &DependencyManifest, path: &str) -> Vec<String> {
    let mut keys = vec![format!("source:{path}")];
    if let Some(frontend) = frontend_key(path) {
        keys.push(frontend);
    }
    keys.extend(dependency_keys(manifest, &[DependencyKind::Limit]));
    keys.extend(dependency_keys(manifest, &[DependencyKind::ResolverConfig]));
    keys.sort();
    keys.dedup();
    keys
}

/// Include engine-selected sources whose observed digest matches the manifest.
pub(super) fn entrypoint_dependencies(
    manifest: &DependencyManifest,
    entrypoint: &Entrypoint,
    plan: Option<&Plan>,
    launch_edges: &[LaunchEdge],
) -> Vec<String> {
    let mut keys = dependency_keys(
        manifest,
        &[
            DependencyKind::Analyzer,
            DependencyKind::ModelSet,
            DependencyKind::Limit,
        ],
    );
    keys.push(format!("source:{}", entrypoint.source_file));
    keys.push(format!("discovery:{}", entrypoint.evidence.file));
    keys.extend(dependency_keys(manifest, &[DependencyKind::ResolverConfig]));
    if let Some(frontend) = frontend_key(&entrypoint.source_file) {
        keys.push(frontend);
    }
    if let Some(plan) = plan {
        // Root-file membership is an input to infrastructure discovery, including
        // empty roots. Content-only dependencies miss newly admitted .tf files.
        if plan.provenance.iter().any(|node| matches!(&node.kind,
            effinterp_proto::ProvenanceKind::ModelApplication { model }
                if model.starts_with("infrastructure/terraform@") || model.starts_with("infrastructure/tofu@"))) {
            keys.extend(manifest.source_paths().filter(|path| path.ends_with(".tf") || path.ends_with(".tf.json")).map(|path| format!("source:{path}")));
        }
        keys.extend(plan.execution_graph.nodes.iter().filter_map(|node| {
            let path = node.selected_source_path()?.trim_start_matches('/');
            let effinterp_proto::ExecutionContent::Observed { digest } =
                &node.input.as_ref()?.content
            else {
                return None;
            };
            (manifest.source_digest(path) == Some(digest.as_str()))
                .then(|| format!("source:{path}"))
        }));
        let cwd = subject_cwd(&entrypoint.subject);
        keys.extend(
            plan.effects
                .iter()
                .filter(|effect| effect.operation.0 == "filesystem.read")
                .flat_map(|effect| resource_repo_paths(&effect.resource, cwd))
                .filter(|path| manifest.source_digest(path).is_some())
                .map(|path| format!("source:{path}")),
        );
    }
    for edge in launch_edges {
        if edge.wrapper == entrypoint.id || edge.launch_entrypoint == entrypoint.id {
            keys.push(format!("source:{}", edge.launched));
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

fn concrete_repo_path(expr: &ResourceExpr, cwd: Option<&str>) -> Option<String> {
    match expr {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if !path.starts_with('/') => Some(path.clone()),
        ResourceExpr::Parameter { name } if name == "cwd" => Some(cwd.unwrap_or("").to_string()),
        ResourceExpr::Join { parts } => {
            let mut path = String::new();
            for part in parts {
                let value = concrete_repo_path(part, cwd)?;
                if !path.is_empty() && !value.is_empty() {
                    path.push('/');
                }
                path.push_str(&value);
            }
            Some(effinterp_proto::normalize_path(&path, PathPlatform::Posix))
        }
        _ => None,
    }
}

fn resource_repo_paths(expr: &ResourceExpr, cwd: Option<&str>) -> Vec<String> {
    match expr {
        ResourceExpr::Union { alternatives } => alternatives
            .iter()
            .flat_map(|alternative| resource_repo_paths(alternative, cwd))
            .collect(),
        _ => concrete_repo_path(expr, cwd).into_iter().collect(),
    }
}

fn composition_dependencies(
    manifest: &DependencyManifest,
    output: &str,
    composition: &Composition,
    entrypoints: &[AnalyzedEntrypoint],
    launch_edges: &[LaunchEdge],
    derived: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut keys = dependency_keys(
        manifest,
        &[
            DependencyKind::Analyzer,
            DependencyKind::ModelSet,
            DependencyKind::Limit,
            DependencyKind::ResolverConfig,
        ],
    );
    match output.strip_prefix("launch-composition:") {
        Some(file) => {
            keys.push(format!("source:{file}"));
            for edge in launch_edges.iter().filter(|edge| edge.launched == file) {
                if let Some(entrypoint_keys) =
                    derived.get(&format!("entrypoint:{}", edge.launch_entrypoint))
                {
                    keys.extend(entrypoint_keys.iter().cloned());
                }
            }
        }
        None => {
            let id = output.strip_prefix("composition:").unwrap_or(output);
            if let Some(entrypoint_keys) = derived.get(&format!("entrypoint:{id}")) {
                keys.extend(entrypoint_keys.iter().cloned());
            }
        }
    }
    for dependency in &composition.deps {
        if manifest.source_digest(dependency).is_some() {
            keys.push(format!("source:{dependency}"));
        }
    }
    for analyzed in entrypoints {
        if output == format!("launch-composition:{}", analyzed.entrypoint.source_file)
            && let Some(entrypoint_keys) =
                derived.get(&format!("entrypoint:{}", analyzed.entrypoint.id))
        {
            keys.extend(entrypoint_keys.iter().cloned());
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

/// Bind derived outputs to sorted manifest keys for cache invalidation,
/// with separate records for entrypoint and launched-source compositions.
pub(super) fn derived_dependencies(
    manifest: &DependencyManifest,
    entrypoints: &[AnalyzedEntrypoint],
    module_paths: &[String],
    composed: &BTreeMap<String, Arc<Composition>>,
    launch_edges: &[LaunchEdge],
) -> BTreeMap<String, Vec<String>> {
    let mut derived = BTreeMap::new();
    for path in module_paths {
        derived.insert(
            format!("module:{path}"),
            module_dependencies(manifest, path),
        );
    }
    for analyzed in entrypoints {
        derived.insert(
            format!("entrypoint:{}", analyzed.entrypoint.id),
            entrypoint_dependencies(
                manifest,
                &analyzed.entrypoint,
                analyzed.plan(),
                launch_edges,
            ),
        );
    }
    for (id, composition) in composed {
        let output = match id.strip_prefix(LAUNCH_COMPOSITION_PREFIX) {
            Some(file) => format!("launch-composition:{file}"),
            None => format!("composition:{id}"),
        };
        let keys = composition_dependencies(
            manifest,
            &output,
            composition,
            entrypoints,
            launch_edges,
            &derived,
        );
        derived.insert(output, keys);
    }
    derived.insert(
        "query-snapshot".to_string(),
        manifest.keys().map(str::to_string).collect(),
    );
    derived
}
