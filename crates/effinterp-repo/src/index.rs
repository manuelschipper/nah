//! Building an entrypoint effect index: discover entrypoints, analyze each with
//! the engine, retain the plans, cross-file compositions, the analyzed-input
//! manifest, and what the crawl skipped. Reverse lookups are computed from this
//! index on demand by the query module. `incremental_update.rs` updates the
//! index in place, reusing unchanged extractions and plans while staying
//! byte-equivalent to a clean [`build_index`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use effinterp_proto::{AnalysisStatus, Plan, Subject};
use serde::{Deserialize, Serialize};

use crate::compose::Composition;
use crate::discover::{Entrypoint, LaunchEdge, discover};
use crate::module::ModuleRegistry;
use crate::snapshot::{
    DependencyManifest, analyzer_build_digest, dependency_manifest, snapshot_id,
};

mod derived_dependencies;
mod entrypoint_analysis;
mod go_root_effects;
pub(crate) mod incremental_update;
mod launch_composition;
mod skipped_dependencies;
mod snapshot_state;
pub(crate) mod source_resolver;

use derived_dependencies::derived_dependencies;
use entrypoint_analysis::{analyze_index_entrypoints, engine_identity, repo_engine};
use go_root_effects::go_root_effects_all;
use launch_composition::{compose_launched_sources, launch_composition_key};
use skipped_dependencies::skipped_dependencies;
use snapshot_state::snapshot_state;

pub use entrypoint_analysis::ANALYSIS_PANIC_ERROR;
pub use go_root_effects::GoRootEffect;

/// Repository entrypoints can add manifest and interpreter transitions before source execution.
pub(crate) fn repo_analysis_limits() -> effinterp_proto::Limits {
    let mut limits = effinterp_engine::default_limits();
    limits.insert("max_execution_depth".to_string(), 10);
    limits
}

/// Why a path was not analyzed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipCategory {
    /// Deliberately not analyzed (vendored/build dir, symlink, non-candidate).
    Ignored,
    /// A configured crawl limit stopped analysis here.
    Limit,
    /// The path could not be read or parsed.
    Failure,
}

/// Bounds on the repository crawl. Reaching a bound is reported as a skip, not
/// silently applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrawlLimits {
    pub max_files: u64,
    pub max_file_bytes: u64,
    pub max_total_source_bytes: u64,
    pub max_depth: u32,
    /// Cap on retained skip records, so an adversarial tree cannot make the
    /// report itself unbounded.
    pub max_skips: usize,
}

impl Default for CrawlLimits {
    fn default() -> Self {
        Self {
            max_files: 20_000,
            max_file_bytes: 1 << 20,
            max_total_source_bytes: 256 << 20,
            max_depth: 64,
            max_skips: 4_096,
        }
    }
}

/// Bounds on repository-wide composition and retained index work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryLimits {
    pub max_repo_work_units: u64,
    pub max_index_bytes: u64,
    pub max_compose_steps: u64,
    pub max_composed_effects: usize,
    pub max_composed_occurrences: usize,
    pub max_composed_boundaries: usize,
    pub max_composition_depth: usize,
    pub max_recursion_rounds: u32,
}

impl Default for RepositoryLimits {
    fn default() -> Self {
        Self {
            max_repo_work_units: 50_000_000,
            max_index_bytes: 512 << 20,
            max_compose_steps: 200_000,
            max_composed_effects: 2_048,
            max_composed_occurrences: 32_768,
            max_composed_boundaries: 8_192,
            max_composition_depth: 32,
            max_recursion_rounds: 3,
        }
    }
}

/// Every deterministic limit that can change a repository snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IndexLimits {
    pub crawl: CrawlLimits,
    pub engine: effinterp_proto::Limits,
    pub repository: RepositoryLimits,
}

impl<'de> Deserialize<'de> for IndexLimits {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StoredLimits {
            crawl: CrawlLimits,
            engine: effinterp_proto::Limits,
            repository: RepositoryLimits,
        }

        let stored = StoredLimits::deserialize(deserializer)?;
        let expected = repo_analysis_limits();
        if stored.engine.keys().ne(expected.keys()) {
            return Err(serde::de::Error::custom(
                "engine limits must contain exactly the supported fields",
            ));
        }
        Ok(Self {
            crawl: stored.crawl,
            engine: stored.engine,
            repository: stored.repository,
        })
    }
}

impl Default for IndexLimits {
    fn default() -> Self {
        Self {
            crawl: CrawlLimits::default(),
            engine: repo_analysis_limits(),
            repository: RepositoryLimits::default(),
        }
    }
}

impl IndexLimits {
    /// Apply one dotted repository-index limit name.
    pub fn set(&mut self, name: &str, value: u64) -> Result<(), String> {
        match name {
            "crawl.max_files" => self.crawl.max_files = value,
            "crawl.max_file_bytes" => self.crawl.max_file_bytes = value,
            "crawl.max_total_source_bytes" => self.crawl.max_total_source_bytes = value,
            "crawl.max_depth" => {
                self.crawl.max_depth = value
                    .try_into()
                    .map_err(|_| format!("limit {name} value is too large"))?
            }
            "crawl.max_skips" => {
                self.crawl.max_skips = value
                    .try_into()
                    .map_err(|_| format!("limit {name} value is too large"))?
            }
            "repository.max_repo_work_units" => self.repository.max_repo_work_units = value,
            "repository.max_index_bytes" => self.repository.max_index_bytes = value,
            "repository.max_compose_steps" => self.repository.max_compose_steps = value,
            "repository.max_composed_occurrences" => {
                self.repository.max_composed_occurrences = value
                    .try_into()
                    .map_err(|_| format!("limit {name} value is too large"))?
            }
            "repository.max_composed_boundaries" => {
                self.repository.max_composed_boundaries = value
                    .try_into()
                    .map_err(|_| format!("limit {name} value is too large"))?
            }
            "repository.max_composed_effects" => {
                self.repository.max_composed_effects = value
                    .try_into()
                    .map_err(|_| format!("limit {name} value is too large"))?
            }
            "repository.max_recursion_rounds" => {
                self.repository.max_recursion_rounds = value
                    .try_into()
                    .map_err(|_| format!("limit {name} value is too large"))?
            }
            "repository.max_composition_depth" => {
                self.repository.max_composition_depth = value
                    .try_into()
                    .map_err(|_| format!("limit {name} value is too large"))?
            }
            _ => {
                let Some(engine_name) = name.strip_prefix("engine.") else {
                    return Err(format!("unknown limit {name}"));
                };
                let Some(engine_limit) = self.engine.get_mut(engine_name) else {
                    return Err(format!("unknown limit {name}"));
                };
                *engine_limit = value;
            }
        }
        Ok(())
    }
}

/// A file or directory the crawl did not analyze, with the reason and category.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedPath {
    pub path: String,
    pub category: SkipCategory,
    pub reason: String,
}

/// The result of analyzing one entrypoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum EntrypointOutcome {
    /// Analyzed to a plan. Boxed to keep the enum small.
    Analyzed { plan: Box<Plan> },
    /// The engine returned a typed failure.
    Failed { error: String },
    /// The repository budget was spent before this entrypoint was processed.
    LimitReached { limit: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzedEntrypoint {
    pub entrypoint: Entrypoint,
    pub outcome: EntrypointOutcome,
}

pub(crate) struct IndexBudget {
    limits: RepositoryLimits,
    work_units: u64,
    bytes: u64,
    saturated: Option<&'static str>,
}

impl IndexBudget {
    pub(crate) fn new(limits: RepositoryLimits) -> Self {
        Self {
            limits,
            work_units: 0,
            bytes: 0,
            saturated: None,
        }
    }

    pub(crate) fn charge(&mut self, work_units: u64, bytes: u64) -> Result<(), &'static str> {
        if let Some(limit) = self.saturated {
            return Err(limit);
        }
        if self.work_units.saturating_add(work_units) > self.limits.max_repo_work_units {
            self.saturated = Some("repository.max_repo_work_units");
            return Err("repository.max_repo_work_units");
        }
        if self.bytes.saturating_add(bytes) > self.limits.max_index_bytes {
            self.saturated = Some("repository.max_index_bytes");
            return Err("repository.max_index_bytes");
        }
        self.work_units += work_units;
        self.bytes += bytes;
        Ok(())
    }
}

impl AnalyzedEntrypoint {
    pub fn plan(&self) -> Option<&Plan> {
        match &self.outcome {
            EntrypointOutcome::Analyzed { plan } => Some(plan.as_ref()),
            EntrypointOutcome::Failed { .. } | EntrypointOutcome::LimitReached { .. } => None,
        }
    }
}

/// An entrypoint effect index over a repository. Every query against it is bound
/// to `fingerprint`; a result carries that id so a caller can tell whether it
/// still reflects the analyzed inputs and the same analyzer/model set.
#[derive(Debug, Clone, Serialize)]
pub struct RepoIndex {
    pub root: String,
    /// Fingerprint of the analyzed inputs plus analyzer and model-set identity.
    pub fingerprint: String,
    pub analyzer: String,
    pub model_set: String,
    /// Limits that bounded this snapshot and must accompany query
    /// envelopes produced from a saved index.
    pub limits: IndexLimits,
    /// Every source, discovery/config input, tool identity, and limit that can
    /// affect this immutable snapshot.
    pub dependency_manifest: DependencyManifest,
    /// Canonical source-module ids used to validate persisted module
    /// dependency records without trusting those records to identify themselves.
    #[serde(skip)]
    pub(crate) module_paths: Vec<String>,
    /// Dependency keys for each cached or persisted derived value.
    pub derived_dependencies: BTreeMap<String, Vec<String>>,
    /// Skipped source candidates and the entrypoints whose semantic closure
    /// can reach them. An empty list means no known entrypoint depends on the
    /// candidate; absence means the skip could not be scoped.
    pub skipped_dependencies: BTreeMap<String, Vec<String>>,
    /// Skipped candidates named directly by entrypoint metadata.
    pub skipped_roots: BTreeSet<String>,
    /// Explicit evidence for the snapshot's exact-tree completeness claim.
    pub snapshot_state: AnalysisStatus,
    pub entrypoints: Vec<AnalyzedEntrypoint>,
    pub skipped: Vec<SkippedPath>,
    /// Whether relevant skip evidence exceeded `limits.max_skips`.
    pub skips_truncated: bool,
    /// Wrapper → launched-program edges for bounded repository source targets.
    /// The wrapper's effective surface unions the launched program's surface.
    pub launch_edges: Vec<LaunchEdge>,
    /// Go package-value resolution for each entrypoint source file that is part
    /// of a selected Go build package. A file present with no effects still
    /// says the file's package resolves; an absent file is not Go.
    pub go_root_effects: BTreeMap<String, Vec<GoRootEffect>>,
    /// The source-module registry, retained for cross-file recomposition on an
    /// incremental update. Not serialized (it is an internal analysis cache).
    #[serde(skip)]
    pub registry: ModuleRegistry,
    /// Cross-file composed effects per entrypoint id: effects reached by
    /// following an entrypoint file's calls into functions in other files.
    #[serde(skip)]
    pub composed: BTreeMap<String, Arc<Composition>>,
}

impl RepoIndex {
    pub fn find(&self, id: &str) -> Option<&AnalyzedEntrypoint> {
        self.entrypoints.iter().find(|e| e.entrypoint.id == id)
    }

    /// Cross-file composition for an entrypoint, if it is an analyzable source
    /// file with functions reaching other files.
    pub fn composition(&self, id: &str) -> Option<&Composition> {
        self.composed.get(id).map(Arc::as_ref)
    }

    pub(crate) fn launch_composition(&self, file: &str) -> Option<&Composition> {
        self.composed
            .get(&launch_composition_key(file))
            .map(Arc::as_ref)
    }
}

fn registry_roots(
    entrypoints: impl IntoIterator<Item = String>,
    launch_edges: &[LaunchEdge],
) -> BTreeSet<String> {
    entrypoints
        .into_iter()
        .chain(launch_edges.iter().map(|edge| edge.launched.clone()))
        .collect()
}

/// Discover and analyze every entrypoint under `root`, and build the source
/// registry for cross-file composition.
pub fn build_index(root: &Path, limits: IndexLimits) -> RepoIndex {
    let mut budget = IndexBudget::new(limits.repository);
    let mut discovery = discover(root, &limits.crawl, &mut budget, &limits.engine);
    discovery
        .entrypoints
        .sort_by(|left, right| left.id.cmp(&right.id));

    let admitted = discovery
        .manifest
        .iter()
        .map(|input| input.path.clone())
        .collect();
    let roots = registry_roots(
        discovery.entrypoints.iter().flat_map(|entrypoint| {
            std::iter::once(entrypoint.source_file.clone())
                .chain(entrypoint.package_inits.iter().cloned())
        }),
        &discovery.launch_edges,
    );
    let script_roots = discovery
        .entrypoints
        .iter()
        .filter(|entry| matches!(&entry.subject, Subject::Source { language, .. } if language == "python"))
        .map(|entry| entry.source_file.clone())
        .collect();
    let (mut registry, extraction_skips, _) = ModuleRegistry::build_reachable(
        root,
        &limits.crawl,
        &roots,
        &script_roots,
        &mut budget,
        &limits.engine,
        Some(&admitted),
    );
    let remaining = limits
        .crawl
        .max_skips
        .saturating_sub(discovery.skipped.len());
    discovery.skips_truncated |= extraction_skips.len() > remaining;
    discovery
        .skipped
        .extend(extraction_skips.into_iter().take(remaining));
    registry.retain_admitted(&admitted);
    registry.reindex_ruby_inputs(
        root,
        &discovery.manifest,
        &discovery.launch_edges,
        &mut budget,
    );
    let inputs = discovery.manifest.clone();

    let engine = repo_engine(root, &limits.crawl, &inputs, limits.engine.clone());
    let (analyzer, model_set) = engine_identity(&engine);

    let (mut entrypoints, mut composed) = analyze_index_entrypoints(
        discovery.entrypoints,
        &engine,
        &registry,
        limits.repository,
        &mut budget,
    );
    compose_launched_sources(
        &mut entrypoints,
        &discovery.launch_edges,
        &registry,
        limits.repository,
        &mut budget,
        &mut composed,
    );
    let go_root = go_root_effects_all(&mut entrypoints, &registry, &mut composed, &mut budget);
    let dependency_manifest = dependency_manifest(
        &inputs,
        &discovery.skipped_sources,
        analyzer_build_digest(),
        &model_set,
        &limits,
    );
    let module_paths = registry.files.keys().cloned().collect::<Vec<_>>();
    let derived_dependencies = derived_dependencies(
        &dependency_manifest,
        &entrypoints,
        &module_paths,
        &composed,
        &discovery.launch_edges,
    );
    let skipped_dependencies = skipped_dependencies(
        &dependency_manifest,
        &registry,
        &entrypoints,
        &composed,
        &discovery.launch_edges,
        &discovery.skipped_dependencies,
    );
    let snapshot_state = snapshot_state(
        &entrypoints,
        &discovery.skipped,
        discovery.skips_truncated,
        &composed,
        &discovery.launch_edges,
    );

    // Discovery owns the single bounded crawl. The resolver and registry use
    // exactly that manifest so no second scan can admit an over-cap source.
    let fingerprint = snapshot_id(&dependency_manifest);
    RepoIndex {
        root: root.to_string_lossy().replace('\\', "/"),
        fingerprint,
        analyzer,
        model_set,
        limits,
        dependency_manifest,
        module_paths,
        derived_dependencies,
        skipped_dependencies,
        skipped_roots: discovery.skipped_roots,
        snapshot_state,
        entrypoints,
        skipped: discovery.skipped,
        skips_truncated: discovery.skips_truncated,
        launch_edges: discovery.launch_edges,
        go_root_effects: go_root,
        registry,
        composed,
    }
}
