//! Go import bindings used for qualifier resolution and repository composition.

use std::collections::HashMap;

use gosyn::ast::File;

use crate::module_summary::ImportBinding;

use super::string_literals::unquote_go_string;

/// local package name -> import path (e.g. "exec" -> "os/exec").
pub(super) type GoImports = HashMap<String, String>;

/// Resolve Go import qualifiers from explicit aliases or the version-adjusted path suffix.
pub(super) fn collect_go_imports(file: &File) -> GoImports {
    let mut out = HashMap::new();
    for imp in &file.imports {
        let path = unquote_go_string(&imp.path.value);
        let local = match &imp.name {
            Some(id) => id.name.clone(),
            None => {
                let mut parts = path.rsplit('/');
                let last = parts.next().unwrap_or(&path);
                if path.starts_with("gopkg.in/")
                    && let Some((package, version)) = last.rsplit_once(".v")
                    && !package.is_empty()
                    && !version.is_empty()
                    && version.chars().all(|c| c.is_ascii_digit())
                {
                    package.to_string()
                } else if last.strip_prefix('v').is_some_and(|version| {
                    !version.is_empty() && version.chars().all(|c| c.is_ascii_digit())
                }) {
                    parts.next().unwrap_or(last).to_string()
                } else {
                    last.to_string()
                }
            }
        };
        // `_`/`.` imports do not bind a usable qualifier for our purposes.
        if local != "_" && local != "." {
            out.insert(local, path);
        }
    }
    out
}

/// Emit qualifier bindings for composition. The module summary sorts them by local name.
pub(super) fn go_import_bindings(imports: &GoImports) -> Vec<ImportBinding> {
    imports
        .iter()
        .map(|(local, path)| ImportBinding {
            local: local.clone(),
            module: path.clone(),
            imported: None,
        })
        .collect()
}
