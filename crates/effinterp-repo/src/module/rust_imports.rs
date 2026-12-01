use std::collections::HashSet;

use effinterp_engine::ImportBinding;

use super::rust_crates::RustCrate;
use super::{ModuleFile, ModuleRegistry};
use crate::linker::MAX_EXPORT_CHASE;

impl ModuleRegistry {
    /// Resolve a Rust import from its full `use` path by stripping the imported
    /// item. The remaining `crate::a::b` maps to `a/b.rs` or `a/b/mod.rs`.
    /// `self::` and `super::` are relative to the importer. Standard-library
    /// roots stay unresolved. Other leading names are tried as workspace crate
    /// names and then as sibling modules. Crate-root aliases are chased within
    /// the export budget.
    pub(super) fn resolve_rust_import(
        &self,
        importer: &ModuleFile,
        import: &ImportBinding,
    ) -> Option<String> {
        self.resolve_rust_import_inner(importer, import, &mut HashSet::new())
    }

    fn resolve_rust_import_inner(
        &self,
        importer: &ModuleFile,
        import: &ImportBinding,
        visited: &mut HashSet<(String, String)>,
    ) -> Option<String> {
        let mut segs: Vec<&str> = import.module.split("::").collect();
        // Drop the trailing item name (the imported symbol) to get the module.
        if let Some(item) = &import.imported
            && segs.last() == Some(&item.as_str())
        {
            segs.pop();
        }
        if segs.is_empty() {
            return None;
        }
        match segs[0] {
            "crate" => {
                let base = self.rust_crate_root(&importer.dir);
                if let Some(krate) = self
                    .rust_crates
                    .values()
                    .find(|krate| krate.src_dir == base)
                {
                    return self.rust_crate_file(
                        krate,
                        &segs[1..],
                        import.imported.as_deref(),
                        visited,
                    );
                }
                self.rust_mod_file(&base, &segs[1..]).or_else(|| {
                    self.rust_follow_module_alias(
                        &base,
                        None,
                        &segs[1..],
                        import.imported.as_deref(),
                        visited,
                    )
                })
            }
            "self" => self.rust_mod_file(&importer.dir, &segs[1..]),
            "super" => {
                // For `x/y.rs` the parent module lives in `x` itself; only a
                // module-root file (`lib.rs`/`main.rs`/`mod.rs`) has its parent
                // module in the directory above.
                let file_name = importer.path.rsplit('/').next().unwrap_or("");
                let dir = if matches!(file_name, "lib.rs" | "main.rs" | "mod.rs") {
                    importer.dir.rsplit_once('/').map(|(p, _)| p).unwrap_or("")
                } else {
                    importer.dir.as_str()
                };
                self.rust_mod_file(dir, &segs[1..])
            }
            // A std path: not a repo file.
            "std" | "core" | "alloc" => None,
            head => {
                // A workspace crate named by its package name, including a
                // `[lib] path` override so `uu_cat::uumain` lands in `cat.rs`.
                if let Some(krate) = self.rust_crates.get(head)
                    && let Some(p) =
                        self.rust_crate_file(krate, &segs[1..], import.imported.as_deref(), visited)
                {
                    return Some(p);
                }
                // A sibling module of the importer's directory (`mod assets;`
                // then `use assets::...` / a bare `util::wipe(...)` call).
                self.rust_mod_file(&importer.dir, &segs)
            }
        }
    }

    /// Resolve a path under a workspace crate: an empty remainder is the
    /// library root (`[lib] path` when declared, else `lib.rs`/`main.rs`/
    /// `mod.rs`); further segments are ordinary module files under `src/`.
    /// A missing first segment may be a crate-root module alias
    /// (`pub extern crate grep_cli as cli` / `pub use grep_cli as cli`).
    fn rust_crate_file(
        &self,
        krate: &RustCrate,
        rest: &[&str],
        imported: Option<&str>,
        visited: &mut HashSet<(String, String)>,
    ) -> Option<String> {
        let src_dir = krate.src_dir.clone();
        let lib_path = krate.lib_path.clone();
        if rest.is_empty() {
            if let Some(lib) = &lib_path
                && self.files.contains_key(lib)
            {
                return Some(lib.clone());
            }
            return self.rust_mod_file(&src_dir, &[]);
        }
        self.rust_mod_file(&src_dir, rest).or_else(|| {
            self.rust_follow_module_alias(&src_dir, lib_path.as_deref(), rest, imported, visited)
        })
    }

    /// When `rest[0]` is not a file under `base_dir`, follow a crate-root export
    /// of that name and restart resolution from the aliased path.
    fn rust_follow_module_alias(
        &self,
        base_dir: &str,
        lib_path: Option<&str>,
        rest: &[&str],
        imported: Option<&str>,
        visited: &mut HashSet<(String, String)>,
    ) -> Option<String> {
        let segment = rest.first().copied()?;
        if self.rust_mod_file(base_dir, &[segment]).is_some() {
            return None;
        }
        let root_path = self.rust_base_root_path(base_dir, lib_path)?;
        if visited.len() >= MAX_EXPORT_CHASE
            || !visited.insert((root_path.clone(), segment.to_string()))
        {
            return None;
        }
        let root = self.files.get(&root_path)?;
        let bindings: Vec<ImportBinding> = root
            .summary
            .exports
            .iter()
            .filter(|binding| binding.local == segment)
            .cloned()
            .collect();
        for binding in bindings {
            let mut module = binding.module;
            if rest.len() > 1 {
                module.push_str("::");
                module.push_str(&rest[1..].join("::"));
            }
            if let Some(item) = imported {
                let suffix = format!("::{item}");
                if module != item && !module.ends_with(&suffix) {
                    module.push_str(&suffix);
                }
            }
            let import = ImportBinding {
                local: imported.unwrap_or(segment).to_string(),
                module,
                imported: imported.map(str::to_string),
            };
            if let Some(path) = self.resolve_rust_import_inner(root, &import, visited) {
                return Some(path);
            }
        }
        None
    }

    fn rust_base_root_path(&self, base_dir: &str, lib_path: Option<&str>) -> Option<String> {
        if let Some(lib) = lib_path
            && self.files.contains_key(lib)
        {
            return Some(lib.to_string());
        }
        self.rust_mod_file(base_dir, &[])
    }

    /// Map module-path segments under a base directory to a repo file:
    /// `a/b.rs`, then `a/b/mod.rs`; an empty path is the module root itself
    /// (`lib.rs`/`main.rs`/`mod.rs` of the base directory).
    fn rust_mod_file(&self, base_dir: &str, rest: &[&str]) -> Option<String> {
        let join = |tail: &str| {
            if base_dir.is_empty() {
                tail.to_string()
            } else {
                format!("{base_dir}/{tail}")
            }
        };
        if rest.is_empty() {
            return ["lib.rs", "main.rs", "mod.rs"]
                .into_iter()
                .map(join)
                .find(|c| self.files.contains_key(c));
        }
        let joined = join(&rest.join("/"));
        let direct = format!("{joined}.rs");
        if self.files.contains_key(&direct) {
            return Some(direct);
        }
        let modrs = format!("{joined}/mod.rs");
        self.files.contains_key(&modrs).then_some(modrs)
    }

    /// The crate-root directory a Rust `crate::` path is relative to: the nearest
    /// ancestor of the importer (itself included) that holds a crate entry file
    /// (`main.rs`/`lib.rs`). In a workspace this is NOT the repo root — ripgrep's
    /// binary crate lives at `crates/core`, so `crate::flags` is
    /// `crates/core/flags`, not `flags`. Falls back to the repo root when no
    /// entry file is found.
    fn rust_crate_root(&self, importer_dir: &str) -> String {
        let mut dir = importer_dir.to_string();
        loop {
            let main = if dir.is_empty() {
                "main.rs".to_string()
            } else {
                format!("{dir}/main.rs")
            };
            let lib = if dir.is_empty() {
                "lib.rs".to_string()
            } else {
                format!("{dir}/lib.rs")
            };
            if self.files.contains_key(&main) || self.files.contains_key(&lib) {
                return dir;
            }
            if dir.is_empty() {
                return String::new();
            }
            dir = dir
                .rsplit_once('/')
                .map(|(p, _)| p.to_string())
                .unwrap_or_default();
        }
    }
}
