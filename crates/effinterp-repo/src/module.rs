//! A registry of the repository's source modules and their callable surfaces.
//!
//! The registry reads source and never executes it. A [`ModuleSummary`] records
//! parameterized effects, outgoing call edges, and imports. Summaries are keyed
//! by module path so cross-file composition ([`crate::compose`]) can resolve an
//! import to a file and a call to its callee's summary.
//!
//! The child modules own source admission, summary scopes, and language-specific
//! import resolution and package layout.

mod go_build;
mod go_modules;
mod go_package_types;
mod java_imports;
mod js_imports;
pub(crate) mod js_packages;
mod php_includes;
mod php_psr4;
mod python_import_closure;
mod python_imports;
mod python_layout;
mod relative_import_path;
mod ruby;
mod rust_crates;
mod rust_imports;
mod source_admission;
mod source_update;
mod summary_scopes;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use effinterp_engine::{FunctionEntry, ImportBinding, Lang, ModuleSummary};

use crate::index::{CrawlLimits, IndexBudget, RepositoryLimits, SkipCategory, SkippedPath};
use crate::linker::{
    GO_LINKER, JAVA_LINKER, JS_LINKER, Linker, PHP_LINKER, PYTHON_LINKER, RUBY_LINKER, RUST_LINKER,
};
use crate::snapshot::InputRecord;
use crate::walked_repo_path;

use go_modules::collect_go_modules;
use js_packages::{JsPackage, named_js_packages};
use php_psr4::collect_php_psr4;
use rust_crates::{RustCrate, collect_rust_crates};
use source_admission::{module_source_language, scan_module_sources};

// Ordinary package re-exports execute exactly; only registry-sized import hubs
// widen instead of materializing every provider.
const MAX_EAGER_PYTHON_REGISTRATIONS: usize = 128;

pub(crate) fn invalidation_for_path(
    path: &str,
) -> Option<crate::index::incremental_update::InvalidationAction> {
    module_source_language(Path::new(path))
        .is_some()
        .then_some(crate::index::incremental_update::InvalidationAction::Reextract)
}

/// One analyzed source file: its module key, language, extracted surface, and
/// content digest (for incremental invalidation).
#[derive(Debug, Clone)]
pub struct ModuleFile {
    /// Repo-relative path, e.g. `pkg/util.py`.
    pub path: String,
    /// Directory of the file, for resolving relative imports.
    pub dir: String,
    pub lang: Lang,
    pub summary: ModuleSummary,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PythonSource {
    dir: String,
    digest: String,
    #[serde(skip)]
    content: Option<Arc<str>>,
}

impl ModuleFile {
    pub fn function(&self, name: &str) -> Option<&FunctionEntry> {
        self.summary.functions.iter().find(|f| f.name == name)
    }
}

// Keep unchanged summaries shared when package reindexing visits every file.
fn update_summary(file: &mut Arc<ModuleFile>, update: impl FnOnce(&mut ModuleSummary)) {
    if let Some(file) = Arc::get_mut(file) {
        update(&mut file.summary);
        return;
    }
    let mut summary = file.summary.clone();
    update(&mut summary);
    if summary != file.summary {
        *file = Arc::new(ModuleFile {
            path: file.path.clone(),
            dir: file.dir.clone(),
            lang: file.lang,
            digest: file.digest.clone(),
            summary,
        });
    }
}

/// The repository's modules, indexed for import resolution.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ModuleRegistry {
    #[serde(skip)]
    engine_limits: effinterp_proto::Limits,
    #[serde(skip)]
    source_root: std::path::PathBuf,
    #[serde(skip)]
    source_limit: u64,
    #[serde(skip)]
    pending_changes: Arc<std::sync::Mutex<BTreeSet<String>>>,
    /// Re-export nodes the linker's export chases have entered, shared with
    /// clones. Counted, not a limit.
    #[serde(skip)]
    export_visits: Arc<std::sync::atomic::AtomicU64>,
    /// Keyed by repo-relative path.
    #[serde(skip)]
    pub files: BTreeMap<String, Arc<ModuleFile>>,
    /// Python dotted module path (e.g. `pkg.util`) -> file path.
    python_modules: BTreeMap<String, String>,
    /// Python execution roots eligible for script-directory absolute imports.
    script_roots: BTreeSet<String>,
    /// Admitted Python digests; source text is released after reachable extraction.
    python_sources: BTreeMap<String, PythonSource>,
    /// Large pure re-export roots whose provider expansion is represented by
    /// an explicit composition boundary.
    deferred_python_registrations: BTreeSet<String>,
    /// Go module directory -> declared module path. The empty directory is a
    /// repository-root `go.mod`; nested entries represent multi-module repos.
    go_modules: BTreeMap<String, String>,
    /// Evidence-backed Ruby roots; file/closure roots outrank this repository-wide set.
    pub(crate) ruby_load_paths: BTreeSet<String>,
    ruby_metadata_load_paths: BTreeSet<String>,
    ruby_conventional_load_paths: BTreeSet<String>,
    ruby_launch_load_paths: BTreeMap<String, BTreeSet<String>>,
    ruby_file_load_paths: BTreeMap<String, BTreeSet<String>>,
    ruby_closure_load_paths: BTreeMap<String, BTreeSet<String>>,
    /// Final import candidates, including ambiguity and misses, shared by composition walks.
    ruby_import_candidates: BTreeMap<String, BTreeMap<String, Vec<(String, String)>>>,
    ruby_loader_incomplete: bool,
    /// Gem identities, with lockfile versions preferred over dependency declarations.
    pub(crate) ruby_gems: BTreeMap<String, String>,
    ruby_gem_sources: BTreeMap<String, String>,
    /// Repo-relative Go file -> declared package name.
    pub(crate) go_packages: BTreeMap<String, String>,
    /// Rust package names from the repo's `Cargo.toml`s (hyphens mapped to
    /// underscores, as `use` paths spell them) -> the crate's source layout,
    /// so a binary's `use bat::...` / `use git_cliff_core::...` resolves into
    /// the sibling workspace crate's source tree. `[lib] path` is kept so a
    /// crate whose library is not `src/lib.rs` still resolves at the root.
    rust_crates: BTreeMap<String, RustCrate>,
    /// JS/TS workspace packages keyed by the `name` they declare in
    /// package.json. A bare specifier `@pkg/cli` resolves to that member's
    /// export entry (mapped back to source when the artifact is built output).
    js_packages: BTreeMap<String, JsPackage>,
    /// Composer PSR-4 namespace prefixes mapped to repository-relative roots.
    php_psr4: Vec<(String, String)>,
    /// Exact PHP class names whose declared file agrees with Composer or a
    /// conventional root/src/lib layout.
    php_classes: BTreeMap<String, String>,
}

impl Default for ModuleRegistry {
    fn default() -> Self {
        Self {
            engine_limits: effinterp_engine::default_limits(),
            source_root: Default::default(),
            source_limit: CrawlLimits::default().max_file_bytes,
            pending_changes: Default::default(),
            export_visits: Default::default(),
            files: Default::default(),
            python_modules: Default::default(),
            script_roots: Default::default(),
            python_sources: Default::default(),
            deferred_python_registrations: Default::default(),
            go_modules: Default::default(),
            ruby_load_paths: Default::default(),
            ruby_metadata_load_paths: Default::default(),
            ruby_conventional_load_paths: Default::default(),
            ruby_launch_load_paths: Default::default(),
            ruby_file_load_paths: Default::default(),
            ruby_closure_load_paths: Default::default(),
            ruby_import_candidates: Default::default(),
            ruby_loader_incomplete: false,
            ruby_gems: Default::default(),
            ruby_gem_sources: Default::default(),
            go_packages: Default::default(),
            rust_crates: Default::default(),
            js_packages: Default::default(),
            php_psr4: Default::default(),
            php_classes: Default::default(),
        }
    }
}

impl ModuleRegistry {
    pub(crate) fn value_limits(&self) -> effinterp_engine::ValueLimits {
        effinterp_engine::AnalysisLimits::from_map(&self.engine_limits)
            .expect("validated registry limits")
            .value_limits()
    }

    /// Bind deferred source reads to the configured working tree and engine limits.
    pub fn bind_source_root(&mut self, root: &Path, limits: &crate::IndexLimits) {
        self.source_root = root.to_path_buf();
        self.source_limit = limits.crawl.max_file_bytes;
        self.engine_limits = limits.engine.clone();
    }

    pub(crate) fn note_export_visit(&self) {
        self.export_visits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Re-export nodes entered while resolving exported functions and classes.
    pub fn export_visits(&self) -> u64 {
        self.export_visits
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Digest mismatches discovered by demand materialization become update events.
    pub fn pending_changes(&self) -> Vec<crate::RepoChange> {
        self.pending_changes
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .map(crate::RepoChange::Modified)
            .collect()
    }

    pub(crate) fn linker(&self, lang: Lang) -> &'static dyn Linker {
        match lang {
            Lang::Python => &PYTHON_LINKER,
            Lang::Js(_) => &JS_LINKER,
            Lang::Ruby => &RUBY_LINKER,
            Lang::Rust => &RUST_LINKER,
            Lang::Go => &GO_LINKER,
            Lang::Java => &JAVA_LINKER,
            Lang::Php => &PHP_LINKER,
        }
    }

    /// Build the registry by scanning source files under `root`.
    pub fn build(
        root: &Path,
        limits: &CrawlLimits,
    ) -> (ModuleRegistry, Vec<SkippedPath>, Vec<InputRecord>) {
        Self::build_inner(
            root,
            limits,
            None,
            &BTreeSet::new(),
            &mut IndexBudget::new(RepositoryLimits::default()),
            &effinterp_engine::default_limits(),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_reachable(
        root: &Path,
        limits: &CrawlLimits,
        roots: &BTreeSet<String>,
        script_roots: &BTreeSet<String>,
        budget: &mut IndexBudget,
        engine_limits: &effinterp_proto::Limits,
        admitted: Option<&BTreeSet<String>>,
    ) -> (ModuleRegistry, Vec<SkippedPath>, Vec<InputRecord>) {
        Self::build_inner(
            root,
            limits,
            Some(roots),
            script_roots,
            budget,
            engine_limits,
            admitted,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_inner(
        root: &Path,
        limits: &CrawlLimits,
        python_roots: Option<&BTreeSet<String>>,
        script_roots: &BTreeSet<String>,
        budget: &mut IndexBudget,
        engine_limits: &effinterp_proto::Limits,
        admitted: Option<&BTreeSet<String>>,
    ) -> (ModuleRegistry, Vec<SkippedPath>, Vec<InputRecord>) {
        let mut skips = Vec::new();
        let mut admit_metadata = |path: &Path| {
            let relative = walked_repo_path(root, path);
            if admitted.is_some_and(|admitted| !admitted.contains(&relative)) {
                return false;
            }
            let Ok(metadata) = std::fs::symlink_metadata(path) else {
                return false;
            };
            if !metadata.is_file() || metadata.len() > limits.max_file_bytes {
                return false;
            }
            if let Err(limit) = budget.charge(1, metadata.len()) {
                if skips.len() < limits.max_skips {
                    skips.push(SkippedPath {
                        path: relative,
                        category: SkipCategory::Limit,
                        reason: limit.into(),
                    });
                }
                return false;
            }
            true
        };
        // Full indexing supplies the admitted manifest and launch edges after extraction.
        let ruby_inputs = if python_roots.is_none() {
            ruby::collect_ruby_metadata(root, admitted, limits, &mut admit_metadata)
        } else {
            Vec::new()
        };
        let mut reg = ModuleRegistry {
            engine_limits: engine_limits.clone(),
            source_root: root.to_path_buf(),
            source_limit: limits.max_file_bytes,
            script_roots: script_roots.clone(),
            go_modules: collect_go_modules(root, &mut admit_metadata),
            rust_crates: collect_rust_crates(root, &mut admit_metadata),
            js_packages: named_js_packages(root, &mut admit_metadata),
            php_psr4: collect_php_psr4(root, &mut admit_metadata),
            ..ModuleRegistry::default()
        };
        let mut manifest = Vec::new();
        let mut seen: u64 = 0;
        scan_module_sources(
            root,
            root,
            0,
            limits,
            &mut seen,
            &mut reg,
            &mut skips,
            &mut manifest,
            python_roots.is_none(),
            budget,
            admitted,
        );
        manifest.extend(ruby_inputs);
        if python_roots.is_none() {
            reg.reindex_ruby_inputs(root, &manifest, &[], budget);
        }
        reg.reindex_python_modules();
        if let Some(roots) = python_roots {
            reg.retain_python_import_closure(roots, budget, &mut skips, limits.max_skips);
        }
        reg.reindex_go_package_types();
        reg.reindex_php_classes();
        reg.drop_python_content();
        (reg, skips, manifest)
    }

    fn insert(&mut self, file: ModuleFile) {
        self.files.insert(file.path.clone(), Arc::new(file));
    }

    /// Add or replace a source file from its content (extracting its surface),
    /// or remove it when `content` is None. A non-source file is ignored on
    /// add and simply absent on remove. Returns whether the registry changed.
    pub fn apply_change(&mut self, relpath: &str, content: Option<&str>) -> bool {
        let changed = self.apply_source_change(relpath, content);
        if changed {
            self.reindex_ruby_sources(&mut IndexBudget::new(RepositoryLimits::default()));
        }
        changed
    }

    /// Resolve an import binding used in `importer` (a [`ModuleFile`]) to the
    /// target file. Returns None (an external/unresolvable import) rather than
    /// guessing.
    pub fn resolve_import(
        &self,
        importer: &ModuleFile,
        import: &ImportBinding,
    ) -> Option<&ModuleFile> {
        let file_path = match importer.lang {
            Lang::Python => {
                self.resolve_python_import(&importer.path, &importer.dir, &import.module)
            }
            Lang::Js(_) => self.resolve_js_import(importer, import),
            Lang::Ruby => self.resolve_ruby_import(importer, &import.module),
            Lang::Rust => self.resolve_rust_import(importer, import),
            Lang::Go => self.resolve_go_import(&importer.dir, &import.module),
            Lang::Java => self.resolve_java_import(&import.module),
            Lang::Php => self.resolve_php_include(&importer.dir, &import.module),
        };
        file_path.and_then(|p| self.files.get(&p)).map(Arc::as_ref)
    }
}
