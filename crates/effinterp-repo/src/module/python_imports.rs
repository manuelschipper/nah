use super::ModuleRegistry;

impl ModuleRegistry {
    /// Python import resolution: relative (`.util`, `..pkg.util`) against the
    /// importer's directory, otherwise the dotted module map.
    pub(super) fn resolve_python_import(
        &self,
        importer_path: &str,
        importer_dir: &str,
        module: &str,
    ) -> Option<String> {
        if let Some(stripped) = module.strip_prefix('.') {
            let mut ups = 1;
            let mut rest = stripped;
            while let Some(r) = rest.strip_prefix('.') {
                ups += 1;
                rest = r;
            }
            let mut base: Vec<&str> = if importer_dir.is_empty() {
                Vec::new()
            } else {
                importer_dir.split('/').collect()
            };
            for _ in 1..ups {
                base.pop();
            }
            let tail = rest.replace('.', "/");
            let joined = if tail.is_empty() {
                base.join("/")
            } else if base.is_empty() {
                tail
            } else {
                format!("{}/{}", base.join("/"), tail)
            };
            return self.python_file_for_relpath(&joined);
        }
        let rel = module.replace('.', "/");
        // Absolute imports are tried against the repo root, then the
        // conventional `src/` layout root — the same root discovery uses for
        // console-script specs — then another discovered source root and the
        // script's directory.
        self.python_file_for_relpath(&rel)
            .or_else(|| self.python_file_for_relpath(&format!("src/{rel}")))
            .or_else(|| self.python_modules.get(module).cloned())
            .or_else(|| {
                if !self.script_roots.contains(importer_path) {
                    return None;
                }
                let candidate = if importer_dir.is_empty() {
                    rel.clone()
                } else {
                    format!("{importer_dir}/{rel}")
                };
                self.python_file_for_relpath(&candidate)
            })
    }

    fn python_file_for_relpath(&self, relpath: &str) -> Option<String> {
        let init = format!("{relpath}/__init__.py");
        if self.python_sources.contains_key(&init) || self.files.contains_key(&init) {
            return Some(init);
        }
        let direct = format!("{relpath}.py");
        if self.python_sources.contains_key(&direct) || self.files.contains_key(&direct) {
            return Some(direct);
        }
        None
    }
}
