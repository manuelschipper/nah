use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use effinterp_engine::{Lang, module_summaries};
use effinterp_proto::content_digest;

use super::go_build::go_source_selected;
use super::go_modules::{go_module_source, go_package_name};
use super::source_admission::{module_source_language, php_shebang, ruby_shebang};
use super::summary_scopes::module_summary_scope;
use super::{ModuleFile, ModuleRegistry, PythonSource};
use crate::index::{IndexBudget, RepositoryLimits};

impl ModuleRegistry {
    /// Prune excluded sources and refresh the indexes derived from their membership.
    pub(crate) fn retain_admitted(&mut self, admitted: &BTreeSet<String>) {
        self.files.retain(|path, _| admitted.contains(path));
        self.python_sources
            .retain(|path, _| admitted.contains(path));
        self.go_packages.retain(|path, _| admitted.contains(path));
        self.go_modules.retain(|dir, _| {
            let path = if dir.is_empty() {
                "go.mod".to_string()
            } else {
                format!("{dir}/go.mod")
            };
            admitted.contains(&path)
        });
        self.reindex_python_modules();
        self.reindex_go_scopes();
        self.reindex_go_package_types();
        self.reindex_php_classes();
    }

    /// Add empty summaries to a clone so skipped-source imports can be traced.
    pub(crate) fn with_source_candidates<'a>(&self, paths: impl Iterator<Item = &'a str>) -> Self {
        let mut registry = self.clone();
        let mut changed = false;
        let mut ruby_changed = false;
        for path in paths {
            let source = "";
            let Some(lang) = module_source_language(Path::new(path)) else {
                continue;
            };
            let dir = path
                .rsplit_once('/')
                .map(|(dir, _)| dir.to_string())
                .unwrap_or_default();
            registry.insert(ModuleFile {
                path: path.to_string(),
                dir: dir.clone(),
                lang,
                summary: module_summaries(
                    source,
                    lang,
                    path,
                    module_summary_scope(
                        lang,
                        path,
                        &dir,
                        &registry.go_modules,
                        &registry.rust_crates,
                    ),
                    &effinterp_engine::SummaryBudget::for_lang(&self.engine_limits, lang),
                ),
                digest: content_digest(source.as_bytes()),
            });
            changed = true;
            ruby_changed |= lang == Lang::Ruby;
        }
        if ruby_changed && !registry.ruby_loader_incomplete {
            registry
                .reindex_ruby_import_candidates(&mut IndexBudget::new(RepositoryLimits::default()));
        }
        if changed {
            registry.reindex_python_modules();
            registry.reindex_go_package_types();
        }
        registry
    }

    /// Index updates refresh Ruby loader evidence once, after all source changes.
    pub(crate) fn apply_source_change(&mut self, relpath: &str, content: Option<&str>) -> bool {
        if Path::new(relpath)
            .file_name()
            .is_some_and(|name| name == "go.mod")
        {
            let dir = relpath
                .rsplit_once('/')
                .map(|(dir, _)| dir.to_string())
                .unwrap_or_default();
            let module = content.and_then(go_module_source);
            let changed = self.go_modules.get(&dir) != module.as_ref();
            match module {
                Some(module) => {
                    self.go_modules.insert(dir, module);
                }
                None => {
                    self.go_modules.remove(&dir);
                }
            }
            if changed {
                self.reindex_go_scopes();
            }
            return changed;
        }
        let changed = match content {
            None => {
                let source_removed = self.python_sources.remove(relpath).is_some();
                self.files.remove(relpath).is_some() || source_removed
            }
            Some(source) => {
                let path = Path::new(relpath);
                let sniffed = (path.extension().is_none())
                    .then(|| {
                        ruby_shebang(source)
                            .then_some(Lang::Ruby)
                            .or_else(|| php_shebang(source).then_some(Lang::Php))
                    })
                    .flatten();
                let Some(lang) = module_source_language(path).or(sniffed) else {
                    return self.apply_source_change(relpath, None);
                };
                if lang == Lang::Go && !go_source_selected(relpath, source) {
                    self.go_packages.remove(relpath);
                    let changed = self.files.remove(relpath).is_some();
                    self.reindex_go_package_types();
                    return changed;
                }
                let digest = effinterp_proto::content_digest(source.as_bytes());
                let dir = relpath
                    .rsplit_once('/')
                    .map(|(d, _)| d.to_string())
                    .unwrap_or_default();
                if lang == Lang::Python {
                    self.python_sources.insert(
                        relpath.to_string(),
                        PythonSource {
                            dir: dir.clone(),
                            digest: digest.clone(),
                            content: Some(Arc::from(source)),
                        },
                    );
                }
                if lang == Lang::Go {
                    if let Some(package) = go_package_name(source) {
                        self.go_packages.insert(relpath.to_string(), package);
                    } else {
                        self.go_packages.remove(relpath);
                    }
                }
                self.insert(ModuleFile {
                    path: relpath.to_string(),
                    dir,
                    lang,
                    summary: module_summaries(
                        source,
                        lang,
                        relpath,
                        module_summary_scope(
                            lang,
                            relpath,
                            relpath.rsplit_once('/').map(|(d, _)| d).unwrap_or(""),
                            &self.go_modules,
                            &self.rust_crates,
                        ),
                        &effinterp_engine::SummaryBudget::for_lang(&self.engine_limits, lang),
                    ),
                    digest,
                });
                true
            }
        };
        if content.is_none() {
            self.go_packages.remove(relpath);
        }
        // Adding or removing a file (an `__init__.py` in particular) can change
        // which directories are packages, so re-derive the Python module keys
        // from the whole file set — the same keying `build` uses.
        self.reindex_python_modules();
        self.reindex_go_package_types();
        self.reindex_php_classes();
        changed
    }
}
