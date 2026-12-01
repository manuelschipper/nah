//! Go module paths from `go.mod`, package declarations, and import resolution.

use std::collections::BTreeMap;
use std::path::Path;

use super::ModuleRegistry;
use crate::{CRAWL_SKIP_DIRS, walked_repo_path};

pub(super) fn go_module_source(source: &str) -> Option<String> {
    source.lines().find_map(|line| {
        line.strip_prefix("module ")
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty())
    })
}

fn go_module_path(path: &Path) -> Option<String> {
    go_module_source(&std::fs::read_to_string(path).ok()?)
}

pub(super) fn collect_go_modules(
    root: &Path,
    admit: &mut dyn FnMut(&Path) -> bool,
) -> BTreeMap<String, String> {
    fn visit(
        root: &Path,
        dir: &Path,
        modules: &mut BTreeMap<String, String>,
        admit: &mut dyn FnMut(&Path) -> bool,
    ) {
        let mut entries: Vec<_> = match std::fs::read_dir(dir) {
            Ok(entries) => entries.filter_map(Result::ok).collect(),
            Err(_) => return,
        };
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let path = entry.path();
            if crate::canonical_repo_path(root, &path).is_none() {
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !CRAWL_SKIP_DIRS.contains(&name.as_str()) {
                    visit(root, &path, modules, admit);
                }
            } else if file_type.is_file()
                && entry.file_name() == "go.mod"
                && admit(&path)
                && let Some(module) = go_module_path(&path)
            {
                let dir = path
                    .parent()
                    .map(|parent| walked_repo_path(root, parent))
                    .unwrap_or_default();
                modules.insert(dir, module);
            }
        }
    }

    let mut modules = BTreeMap::new();
    visit(root, root, &mut modules, admit);
    modules
}

pub(super) fn go_package_name(source: &str) -> Option<String> {
    source.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("package ")?.trim_start();
        let name: String = rest
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .collect();
        (!name.is_empty()).then_some(name)
    })
}

pub(super) fn go_module_for_dir<'a>(
    dir: &str,
    go_modules: &'a BTreeMap<String, String>,
) -> Option<(&'a String, &'a String)> {
    let mut module_dir = dir;
    loop {
        if let Some(entry) = go_modules.get_key_value(module_dir) {
            return Some(entry);
        }
        if module_dir.is_empty() {
            return None;
        }
        module_dir = module_dir
            .rsplit_once('/')
            .map(|(parent, _)| parent)
            .unwrap_or("");
    }
}

impl ModuleRegistry {
    /// Resolve a Go import by stripping its discovered module prefix. For a
    /// module rooted at the repository root, `example.com/app/pkg/util` maps to
    /// `pkg/util`. The first indexed Go file in path order represents the
    /// package for the linker. Standard-library and external imports without a
    /// matching module prefix stay unresolved.
    pub(super) fn resolve_go_import(
        &self,
        importer_dir: &str,
        import_path: &str,
    ) -> Option<String> {
        let sub = self.go_dir_for_import(importer_dir, import_path)?;
        // Files in the package directory `sub` (BTreeMap keeps them sorted).
        self.files
            .keys()
            .find(|p| p.ends_with(".go") && p.rsplit_once('/').map(|(d, _)| d).unwrap_or("") == sub)
            .cloned()
    }

    fn go_dir_for_import(&self, importer_dir: &str, import_path: &str) -> Option<String> {
        let importer_module =
            go_module_for_dir(importer_dir, &self.go_modules).filter(|(_, module)| {
                import_path == module.as_str()
                    || import_path
                        .strip_prefix(module.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            });
        let fallback = || {
            let mut matches: Vec<_> = self
                .go_modules
                .iter()
                .filter(|(_, module)| {
                    import_path == module.as_str()
                        || import_path
                            .strip_prefix(module.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                })
                .collect();
            matches.sort_by(|(left_dir, left_module), (right_dir, right_module)| {
                right_module
                    .len()
                    .cmp(&left_module.len())
                    .then_with(|| left_dir.len().cmp(&right_dir.len()))
            });
            matches.into_iter().next()
        };
        let (module_dir, module) = importer_module.or_else(fallback)?;
        let sub = import_path
            .strip_prefix(module)
            .unwrap_or_default()
            .trim_start_matches('/');
        Some(match (module_dir.is_empty(), sub.is_empty()) {
            (true, _) => sub.to_string(),
            (_, true) => module_dir.clone(),
            _ => format!("{module_dir}/{sub}"),
        })
    }
}
