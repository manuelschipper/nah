use super::ModuleRegistry;
use super::relative_import_path::join_relative_import_path;

impl ModuleRegistry {
    /// Resolve a PHP `require` or `include` in the registry. Try the importer's
    /// directory, the repository root, then a sibling with the same basename.
    /// Dynamic or absolute paths with no indexed match stay unresolved.
    pub(super) fn resolve_php_include(&self, importer_dir: &str, module: &str) -> Option<String> {
        let stem = module.strip_suffix(".php").unwrap_or(module);
        let rel = join_relative_import_path(importer_dir, stem);
        let cand = format!("{rel}.php");
        if self.files.contains_key(&cand) {
            return Some(cand);
        }
        // `__DIR__ . '/php/wp-cli.php'` yields a leading-slash spec; treat it
        // as repo-relative after stripping the slash.
        let trimmed = stem.trim_start_matches('/').trim_start_matches("./");
        let root_rel = format!("{trimmed}.php");
        if self.files.contains_key(&root_rel) {
            return Some(root_rel);
        }
        if let Some(base) = trimmed.rsplit('/').next() {
            let sibling = if importer_dir.is_empty() {
                format!("{base}.php")
            } else {
                format!("{importer_dir}/{base}.php")
            };
            if self.files.contains_key(&sibling) {
                return Some(sibling);
            }
        }
        None
    }
}
