use effinterp_engine::{ImportBinding, ModuleLoadKind};

use super::js_packages::{JS_BUILD_DIRS, js_package_artifact_for, split_npm_spec};
use super::relative_import_path::join_relative_import_path;
use super::{ModuleFile, ModuleRegistry};

impl ModuleRegistry {
    /// Resolve a relative JS import against the importer's directory. A bare
    /// workspace package import maps through `exports` or `main`/`module` to
    /// source, preferring CommonJS conditions when the binding matches a
    /// CommonJS load. External packages stay unresolved.
    pub(super) fn resolve_js_import(
        &self,
        importer: &ModuleFile,
        import: &ImportBinding,
    ) -> Option<String> {
        let commonjs = importer.summary.module_loads.iter().any(|load| {
            load.local == import.local
                && load.module == import.module
                && load.kind == ModuleLoadKind::CommonJs
        });
        let module = import.module.as_str();
        if !module.starts_with('.') {
            return self.resolve_js_package(module, commonjs);
        }
        let base = join_relative_import_path(&importer.dir, module);
        // An explicit extension in the specifier (`./util.js`) resolves directly.
        if self.files.contains_key(&base) {
            return Some(base);
        }
        for ext in ["js", "ts", "mjs", "cjs", "jsx", "tsx"] {
            let cand = format!("{base}.{ext}");
            if self.files.contains_key(&cand) {
                return Some(cand);
            }
        }
        for idx in ["index.js", "index.ts"] {
            let cand = format!("{base}/{idx}");
            if self.files.contains_key(&cand) {
                return Some(cand);
            }
        }
        None
    }

    /// A workspace package specifier (`@pkg/cli`, `@pkg/cli/changelog`)
    /// resolves through that member's declared export to a repo source file.
    fn resolve_js_package(&self, spec: &str, commonjs: bool) -> Option<String> {
        let (name, sub) = split_npm_spec(spec);
        let pkg = self.js_packages.get(name)?;
        let artifact = js_package_artifact_for(pkg, &sub, commonjs)?;
        self.map_js_artifact(&pkg.dir, &artifact)
    }

    /// Map a package-relative artifact (`dist/index.mjs`) to a registry file:
    /// the artifact itself when present, otherwise the unique source that
    /// produces it. Ambiguous stems stay unresolved.
    fn map_js_artifact(&self, pkg_dir: &str, artifact: &str) -> Option<String> {
        let artifact = artifact.trim_start_matches("./");
        let joined = if pkg_dir.is_empty() {
            artifact.to_string()
        } else {
            format!("{pkg_dir}/{artifact}")
        };
        if self.files.contains_key(&joined) {
            return Some(joined);
        }
        let (dir, name) = artifact.rsplit_once('/').unwrap_or(("", artifact));
        let (stem, ext) = name.rsplit_once('.')?;
        let source_exts: &[&str] = match ext {
            "js" => &["ts", "tsx", "js", "jsx"],
            "mjs" => &["mts", "ts", "mjs"],
            "cjs" => &["cts", "ts", "cjs"],
            _ => return None,
        };
        let rest = match dir.split_once('/') {
            Some((head, rest)) if JS_BUILD_DIRS.contains(&head) => Some(rest),
            None if JS_BUILD_DIRS.contains(&dir) => Some(""),
            _ => None,
        };
        if let Some(rest) = rest {
            for src_root in ["src", ""] {
                let base = [pkg_dir, src_root, rest]
                    .iter()
                    .copied()
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
                    .join("/");
                let prefix = if base.is_empty() {
                    stem.to_string()
                } else {
                    format!("{base}/{stem}")
                };
                for e in source_exts {
                    let cand = format!("{prefix}.{e}");
                    if self.files.contains_key(&cand) {
                        return Some(cand);
                    }
                }
            }
        }
        let src_prefix = if pkg_dir.is_empty() {
            "src/".to_string()
        } else {
            format!("{pkg_dir}/src/")
        };
        let mut found: Vec<String> = self
            .files
            .keys()
            .filter(|p| p.starts_with(&src_prefix))
            .filter(|p| {
                let fname = p.rsplit('/').next().unwrap_or("");
                source_exts.iter().any(|e| fname == format!("{stem}.{e}"))
            })
            .cloned()
            .collect();
        found.sort();
        found.dedup();
        match found.as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        }
    }
}
