use std::collections::BTreeMap;

use effinterp_engine::{
    CallEdge, Lang, ModuleSummary, ObjectIdentity, ScopeKey, SemanticValue, SemanticValueKind,
    ValueOrigin,
};

use super::go_modules::go_module_for_dir;
use super::rust_crates::{RustCrate, rust_scope};
use super::{ModuleRegistry, update_summary};

/// Choose the module summary scope before Python source layout is known.
pub(super) fn module_summary_scope(
    lang: Lang,
    path: &str,
    dir: &str,
    go_modules: &BTreeMap<String, String>,
    rust_crates: &BTreeMap<String, RustCrate>,
) -> ScopeKey {
    match lang {
        Lang::Go => {
            let key = match go_module_for_dir(dir, go_modules) {
                Some((module_dir, module)) => {
                    let package_dir = dir
                        .strip_prefix(module_dir)
                        .unwrap_or(dir)
                        .trim_start_matches('/');
                    if package_dir.is_empty() {
                        module.clone()
                    } else {
                        format!("{module}/{package_dir}")
                    }
                }
                None => dir.to_string(),
            };
            ScopeKey::GoPackage { key }
        }
        Lang::Rust => ScopeKey::RustModule {
            key: rust_scope(path, rust_crates),
        },
        Lang::Python => ScopeKey::Module {
            key: provisional_python_key(path),
        },
        _ => ScopeKey::Module {
            key: path.to_string(),
        },
    }
}

/// The Python module key used before the full source layout is known.
pub(super) fn provisional_python_key(path: &str) -> String {
    let path = path.strip_suffix(".py").unwrap_or(path);
    path.strip_suffix("/__init__")
        .unwrap_or(path)
        .replace('/', ".")
}

/// Rewrite provisional Python scope keys in linkage, calls, and module values.
pub(super) fn rewrite_summary_scopes(
    summary: &mut ModuleSummary,
    rekeys: &BTreeMap<String, String>,
) {
    if let Some(scope) = &mut summary.linkage.scope {
        rewrite_scope(scope, rekeys);
    }
    for edge in summary
        .module_calls
        .iter_mut()
        .chain(&mut summary.main_calls)
        .chain(summary.functions.iter_mut().flat_map(|f| &mut f.calls))
    {
        rewrite_edge_scopes(edge, rekeys);
    }
    for value in summary.module_values.values_mut() {
        rewrite_value_scope(value, rekeys);
    }
}

fn rewrite_edge_scopes(edge: &mut CallEdge, rekeys: &BTreeMap<String, String>) {
    for result in &mut edge.results {
        if let Some(origin) = &mut result.value.evidence.origin {
            rewrite_origin_scope(origin, rekeys);
        }
    }
    if let Some(receiver) = &mut edge.receiver {
        rewrite_value_scope(receiver, rekeys);
    }
    for argument in &mut edge.arguments {
        rewrite_value_scope(&mut argument.value, rekeys);
    }
}

fn rewrite_value_scope(value: &mut SemanticValue, rekeys: &BTreeMap<String, String>) {
    if let Some(origin) = &mut value.evidence.origin {
        rewrite_origin_scope(origin, rekeys);
    }
    if let SemanticValueKind::Object(object) = &mut value.kind {
        match &mut object.identity {
            ObjectIdentity::ModuleBinding { scope, .. } => rewrite_scope(scope, rekeys),
            ObjectIdentity::Class { constructor, .. } => {
                for argument in constructor {
                    rewrite_value_scope(&mut argument.value, rekeys);
                }
            }
            _ => {}
        }
        for property in object.properties.values_mut() {
            rewrite_value_scope(property, rekeys);
        }
    }
}

fn rewrite_origin_scope(origin: &mut ValueOrigin, rekeys: &BTreeMap<String, String>) {
    if let ValueOrigin::Module { scope, .. } = origin {
        rewrite_scope(scope, rekeys);
    }
}

fn rewrite_scope(scope: &mut ScopeKey, rekeys: &BTreeMap<String, String>) {
    if let ScopeKey::Module { key } = scope
        && let Some(final_key) = rekeys.get(key)
    {
        *key = final_key.clone();
    }
}

impl ModuleRegistry {
    /// Recompute Go package scopes after the active Go modules change.
    pub(super) fn reindex_go_scopes(&mut self) {
        let scopes: Vec<_> = self
            .files
            .values()
            .filter(|file| file.lang == Lang::Go)
            .map(|file| {
                (
                    file.path.clone(),
                    module_summary_scope(
                        Lang::Go,
                        &file.path,
                        &file.dir,
                        &self.go_modules,
                        &self.rust_crates,
                    ),
                )
            })
            .collect();
        for (path, scope) in scopes {
            update_summary(self.files.get_mut(&path).unwrap(), |summary| {
                set_summary_scope(summary, &scope)
            });
        }
    }
}

fn set_summary_scope(summary: &mut ModuleSummary, scope: &ScopeKey) {
    summary.linkage.scope = Some(scope.clone());
    for value in summary.module_values.values_mut() {
        set_value_scope(Some(value), scope);
    }
    for edge in summary
        .module_calls
        .iter_mut()
        .chain(&mut summary.main_calls)
        .chain(
            summary
                .functions
                .iter_mut()
                .flat_map(|function| &mut function.calls),
        )
    {
        for result in &mut edge.results {
            if let Some(ValueOrigin::Module {
                scope: origin_scope,
                ..
            }) = &mut result.value.evidence.origin
            {
                *origin_scope = scope.clone();
            }
        }
        set_value_scope(edge.receiver.as_mut(), scope);
        for argument in &mut edge.arguments {
            set_value_scope(Some(&mut argument.value), scope);
        }
    }
}

fn set_value_scope(value: Option<&mut SemanticValue>, scope: &ScopeKey) {
    let Some(value) = value else { return };
    if let Some(ValueOrigin::Module {
        scope: origin_scope,
        ..
    }) = &mut value.evidence.origin
    {
        *origin_scope = scope.clone();
    }
    if let SemanticValueKind::Object(object) = &mut value.kind {
        match &mut object.identity {
            ObjectIdentity::ModuleBinding {
                scope: instance_scope,
                ..
            } => *instance_scope = scope.clone(),
            ObjectIdentity::Class { constructor, .. } => {
                for argument in constructor {
                    set_value_scope(Some(&mut argument.value), scope);
                }
            }
            _ => {}
        }
        for property in object.properties.values_mut() {
            set_value_scope(Some(property), scope);
        }
    }
}
