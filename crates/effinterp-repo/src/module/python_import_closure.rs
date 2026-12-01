use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use effinterp_engine::{ImportBinding, Lang, ScopeKey, module_summaries};
use effinterp_proto::content_digest;

use super::source_admission::module_source_language;
use super::summary_scopes::provisional_python_key;
use super::{MAX_EAGER_PYTHON_REGISTRATIONS, ModuleFile, ModuleRegistry, PythonSource};
use crate::index::{IndexBudget, SkipCategory, SkippedPath};
use crate::snapshot::InputRecord;

impl ModuleRegistry {
    /// Release cached Python bytes while retaining the digests of admitted sources.
    pub(super) fn drop_python_content(&mut self) {
        for source in self.python_sources.values_mut() {
            source.content = None;
        }
    }

    fn python_content(&self, path: &str, source: &PythonSource) -> Option<Arc<str>> {
        if let Some(content) = &source.content {
            return Some(content.clone());
        }
        let resolver = crate::index::source_resolver::RepoResolver {
            root: self.source_root.clone(),
            max_file_bytes: self.source_limit,
            admitted: BTreeSet::from([path.to_string()]),
        };
        use effinterp_engine::SourceResolver;
        let effinterp_engine::SourceResponse::Source(bytes) =
            resolver.resolve(effinterp_engine::SourceRequest {
                path,
                namespace: effinterp_engine::SourceNamespace::Repository,
                purpose: effinterp_engine::SourcePurpose::InvocationInput,
                requester_language: None,
            })
        else {
            self.pending_changes
                .lock()
                .unwrap()
                .insert(path.to_string());
            return None;
        };
        if content_digest(&bytes) != source.digest {
            self.pending_changes
                .lock()
                .unwrap()
                .insert(path.to_string());
            return None;
        }
        String::from_utf8(bytes).ok().map(Arc::from)
    }

    /// Materialize the Python import closure from admitted sources under the shared budget.
    pub(super) fn retain_python_import_closure(
        &mut self,
        roots: &BTreeSet<String>,
        budget: &mut IndexBudget,
        skips: &mut Vec<SkippedPath>,
        max_skips: usize,
    ) -> Vec<String> {
        let mut pending: Vec<String> = roots.iter().cloned().collect();
        pending.sort();
        pending.reverse();
        let mut reachable = BTreeSet::new();
        let mut materialized = Vec::new();

        while let Some(path) = pending.pop() {
            if !self.python_sources.contains_key(&path) || !reachable.insert(path.clone()) {
                continue;
            }
            if !self.files.contains_key(&path) {
                let Some(source) = self.python_sources.get(&path).cloned() else {
                    continue;
                };
                if let Err(limit) = budget.charge(1, 0) {
                    if skips.len() < max_skips {
                        skips.push(SkippedPath {
                            path,
                            category: SkipCategory::Limit,
                            reason: limit.into(),
                        });
                    }
                    continue;
                }
                let Some(content) = self.python_content(&path, &source) else {
                    continue;
                };
                let PythonSource { dir, digest, .. } = source;
                let file = ModuleFile {
                    path: path.clone(),
                    dir,
                    lang: Lang::Python,
                    summary: module_summaries(
                        &content,
                        Lang::Python,
                        &path,
                        ScopeKey::Module {
                            key: self
                                .python_modules
                                .iter()
                                .find_map(|(key, candidate)| {
                                    (candidate == &path).then(|| key.clone())
                                })
                                .unwrap_or_else(|| provisional_python_key(&path)),
                        },
                        &effinterp_engine::SummaryBudget::for_lang(
                            &self.engine_limits,
                            Lang::Python,
                        ),
                    ),
                    digest,
                };
                if let Err(limit) = budget.charge(0, file.summary.retained_bytes()) {
                    if skips.len() < max_skips {
                        skips.push(SkippedPath {
                            path,
                            category: SkipCategory::Limit,
                            reason: limit.into(),
                        });
                    }
                    continue;
                }
                self.insert(file);
                materialized.push(path.clone());
            }

            let Some(file) = self.files.get(&path) else {
                continue;
            };
            let registration_modules = file
                .summary
                .imports
                .iter()
                .map(|import| import.module.as_str())
                .collect::<BTreeSet<_>>();
            let defer_registrations = registration_modules.len() > MAX_EAGER_PYTHON_REGISTRATIONS
                && file.summary.functions.is_empty()
                && file.summary.classes.is_empty()
                && file.summary.module_calls.is_empty()
                && file.summary.module_effects.is_empty()
                && file.summary.main_calls.is_empty();
            if defer_registrations {
                self.deferred_python_registrations.insert(path);
                continue;
            }
            self.deferred_python_registrations.remove(&path);
            let dir = file.dir.clone();
            let imports = file
                .summary
                .imports
                .iter()
                .chain(&file.summary.scoped_imports)
                .cloned()
                .collect::<Vec<_>>();
            let callees = file
                .summary
                .module_calls
                .iter()
                .chain(&file.summary.main_calls)
                .chain(
                    file.summary
                        .functions
                        .iter()
                        .flat_map(|function| &function.calls),
                )
                .map(|edge| edge.callee.clone())
                .collect::<Vec<_>>();
            let mut discovered = Vec::new();
            for import in &imports {
                self.push_python_import_paths(&path, &dir, import, &mut discovered);
            }
            for callee in callees {
                let Some((head, members)) = callee.split_once('.') else {
                    continue;
                };
                let Some(import) = imports
                    .iter()
                    .find(|import| import.local == head && import.imported.is_none())
                else {
                    continue;
                };
                let mut module = import.module.clone();
                let parts = members.split('.').collect::<Vec<_>>();
                for member in parts.iter().take(parts.len().saturating_sub(1)) {
                    module.push('.');
                    module.push_str(member);
                    if let Some(path) = self.resolve_python_import(&path, &dir, &module) {
                        self.push_python_package_initializers(&path, &mut discovered);
                        discovered.push(path);
                    }
                }
            }
            discovered.sort();
            discovered.dedup();
            for dependency in discovered.into_iter().rev() {
                if !reachable.contains(&dependency) {
                    pending.push(dependency);
                }
            }
        }

        self.files
            .retain(|path, file| file.lang != Lang::Python || reachable.contains(path));
        self.deferred_python_registrations
            .retain(|path| reachable.contains(path));
        self.reindex_python_modules();
        materialized
    }

    /// Identify a pure re-export hub whose provider expansion is deferred.
    pub(crate) fn defers_python_registrations(&self, path: &str) -> bool {
        self.deferred_python_registrations.contains(path)
    }

    fn push_python_import_paths(
        &self,
        importer_path: &str,
        importer_dir: &str,
        import: &ImportBinding,
        out: &mut Vec<String>,
    ) {
        if let Some(path) = self.resolve_python_import(importer_path, importer_dir, &import.module)
        {
            self.push_python_package_initializers(&path, out);
            out.push(path);
        }
        if let Some(imported) = import.imported.as_deref().filter(|name| *name != "*") {
            let module = if import.module.chars().all(|c| c == '.') {
                format!("{}{imported}", import.module)
            } else {
                format!("{}.{imported}", import.module)
            };
            if let Some(path) = self.resolve_python_import(importer_path, importer_dir, &module) {
                self.push_python_package_initializers(&path, out);
                out.push(path);
            }
        }
    }

    fn push_python_package_initializers(&self, path: &str, out: &mut Vec<String>) {
        let mut dir = path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
        let mut initializers = Vec::new();
        while !dir.is_empty() {
            let init = format!("{dir}/__init__.py");
            if self.python_sources.contains_key(&init) {
                initializers.push(init);
            }
            dir = dir.rsplit_once('/').map(|(parent, _)| parent).unwrap_or("");
        }
        initializers.reverse();
        out.extend(initializers);
    }

    /// Refresh the Python import closure using only source bytes that match the manifest.
    pub(crate) fn refresh_python_import_closure(
        &mut self,
        root: &Path,
        manifest: &[InputRecord],
        roots: &BTreeSet<String>,
        budget: &mut IndexBudget,
        max_skips: usize,
    ) -> (Vec<String>, Vec<SkippedPath>) {
        let mut skipped = Vec::new();
        for input in manifest {
            if module_source_language(Path::new(&input.path)) == Some(Lang::Python) {
                if self
                    .python_sources
                    .get(&input.path)
                    .is_some_and(|source| source.digest == input.digest)
                {
                    continue;
                }
                let dir = input
                    .path
                    .rsplit_once('/')
                    .map(|(dir, _)| dir.to_string())
                    .unwrap_or_default();
                let source_bytes =
                    std::fs::metadata(root.join(&input.path)).map_or(0, |metadata| metadata.len());
                if let Err(limit) = budget.charge(0, source_bytes) {
                    self.python_sources.remove(&input.path);
                    self.files.remove(&input.path);
                    if skipped.len() < max_skips {
                        skipped.push(SkippedPath {
                            path: input.path.clone(),
                            category: SkipCategory::Limit,
                            reason: limit.into(),
                        });
                    }
                    continue;
                }
                let content = match std::fs::read_to_string(root.join(&input.path)) {
                    Ok(content) if content_digest(content.as_bytes()) == input.digest => content,
                    Ok(_) => {
                        self.python_sources.remove(&input.path);
                        self.files.remove(&input.path);
                        skipped.push(SkippedPath {
                            path: input.path.clone(),
                            category: SkipCategory::Failure,
                            reason: "changed during Python materialization".to_string(),
                        });
                        continue;
                    }
                    Err(error) => {
                        self.python_sources.remove(&input.path);
                        self.files.remove(&input.path);
                        skipped.push(SkippedPath {
                            path: input.path.clone(),
                            category: SkipCategory::Failure,
                            reason: format!("unreadable during Python materialization: {error}"),
                        });
                        continue;
                    }
                };
                self.python_sources.insert(
                    input.path.clone(),
                    PythonSource {
                        dir,
                        digest: input.digest.clone(),
                        content: Some(Arc::from(content)),
                    },
                );
            }
        }
        self.reindex_python_modules();
        {
            let materialized =
                self.retain_python_import_closure(roots, budget, &mut skipped, max_skips);
            self.drop_python_content();
            (materialized, skipped)
        }
    }
}
