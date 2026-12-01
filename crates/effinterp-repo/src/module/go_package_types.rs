use std::collections::BTreeMap;

use effinterp_engine::{
    CallEdge, CallResult, Lang, ObjectIdentity, ScopeKey, SemanticValue, SemanticValueKind,
    TypeRef, ValueOrigin,
};

use super::summary_scopes::module_summary_scope;
use super::{ModuleRegistry, update_summary};

type GoTypeKey = (String, String, String);

impl ModuleRegistry {
    /// Resolve Go package types across file summaries, using declarations from
    /// non-test files as evidence.
    pub(super) fn reindex_go_package_types(&mut self) {
        // Frontend extraction sees one file at a time. Resolve package-scoped
        // type names after every file in the package has been indexed.
        let mut declared: BTreeMap<GoTypeKey, String> = BTreeMap::new();
        let mut declared_identities: BTreeMap<String, (String, String)> = BTreeMap::new();
        for file in self
            .files
            .values()
            .filter(|file| file.lang == Lang::Go && !file.path.ends_with("_test.go"))
        {
            let Some(package) = self.go_packages.get(&file.path) else {
                continue;
            };
            for class in &file.summary.classes {
                declared.insert(
                    (file.dir.clone(), package.clone(), class.name.clone()),
                    file.path.clone(),
                );
                if let ScopeKey::GoPackage { key } = module_summary_scope(
                    Lang::Go,
                    &file.path,
                    &file.dir,
                    &self.go_modules,
                    &self.rust_crates,
                ) {
                    declared_identities.insert(
                        format!("{key}.{}", class.name),
                        (file.path.clone(), class.name.clone()),
                    );
                }
            }
        }
        for file in self.files.values_mut().filter(|file| file.lang == Lang::Go) {
            let dir = file.dir.clone();
            let Some(package) = self.go_packages.get(&file.path) else {
                continue;
            };
            update_summary(file, |summary| {
                for edge in summary
                    .module_calls
                    .iter_mut()
                    .chain(&mut summary.main_calls)
                    .chain(summary.functions.iter_mut().flat_map(|f| &mut f.calls))
                {
                    fill_go_edge_type(edge, &dir, package, &declared);
                }
                for function in &mut summary.functions {
                    for ty in &mut function.return_types {
                        resolve_go_type_ref(ty, &dir, package, &declared);
                        if let Some(TypeRef::External { path }) = ty
                            && let Some((target, name)) = declared_identities.get(path)
                        {
                            *ty = Some(TypeRef::Repo {
                                file: target.clone(),
                                name: name.clone(),
                            });
                        }
                    }
                }
            });
        }

        let mut types: BTreeMap<GoTypeKey, TypeRef> = BTreeMap::new();
        for file in self
            .files
            .values()
            .filter(|file| file.lang == Lang::Go && !file.path.ends_with("_test.go"))
        {
            let Some(package) = self.go_packages.get(&file.path) else {
                continue;
            };
            for edge in &file.summary.module_calls {
                if !matches!(
                    edge.origin_for_result(0),
                    Some(ValueOrigin::Site { ref function, .. }) if function.is_empty()
                ) {
                    continue;
                }
                let Some(ty) = edge.result_type() else {
                    continue;
                };
                for (_, name) in edge.result_bindings() {
                    types.insert(
                        (file.dir.clone(), package.clone(), name.to_string()),
                        ty.clone(),
                    );
                }
            }
        }
        for file in self.files.values_mut().filter(|file| file.lang == Lang::Go) {
            let dir = file.dir.clone();
            let Some(package) = self.go_packages.get(&file.path) else {
                continue;
            };
            update_summary(file, |summary| {
                for edge in summary
                    .module_calls
                    .iter_mut()
                    .chain(&mut summary.main_calls)
                    .chain(summary.functions.iter_mut().flat_map(|f| &mut f.calls))
                {
                    fill_go_instance_type(edge.receiver.as_mut(), &dir, package, &types, &declared);
                    for argument in &mut edge.arguments {
                        fill_go_instance_type(
                            Some(&mut argument.value),
                            &dir,
                            package,
                            &types,
                            &declared,
                        );
                    }
                }
            });
        }
    }
}

fn fill_go_edge_type(
    edge: &mut CallEdge,
    dir: &str,
    package: &str,
    declared: &BTreeMap<GoTypeKey, String>,
) {
    if edge.results.is_empty() {
        edge.results.push(CallResult::new(0, None, None, None));
    }
    let ty = &mut edge.results[0].value.evidence.ty;
    if ty.is_none()
        && let Some(file) =
            declared.get(&(dir.to_string(), package.to_string(), edge.callee.clone()))
    {
        *ty = Some(TypeRef::Repo {
            file: file.clone(),
            name: edge.callee.clone(),
        });
    }
    resolve_go_type_ref(ty, dir, package, declared);
}

fn resolve_go_type_ref(
    ty: &mut Option<TypeRef>,
    dir: &str,
    package: &str,
    declared: &BTreeMap<GoTypeKey, String>,
) {
    let Some(TypeRef::Repo { file, name }) = ty else {
        return;
    };
    if file.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("") == dir {
        *ty = declared
            .get(&(dir.to_string(), package.to_string(), name.clone()))
            .map(|file| TypeRef::Repo {
                file: file.clone(),
                name: name.clone(),
            });
    }
}

fn fill_go_instance_type(
    value: Option<&mut SemanticValue>,
    dir: &str,
    package: &str,
    types: &BTreeMap<GoTypeKey, TypeRef>,
    declared: &BTreeMap<GoTypeKey, String>,
) {
    let Some(value) = value else { return };
    let SemanticValueKind::Object(object) = &mut value.kind else {
        return;
    };
    match &mut object.identity {
        ObjectIdentity::ModuleBinding { name, .. } => {
            value.evidence.ty = types
                .get(&(dir.to_string(), package.to_string(), name.clone()))
                .cloned();
        }
        ObjectIdentity::Class { constructor, .. } => {
            resolve_go_type_ref(&mut value.evidence.ty, dir, package, declared);
            for argument in constructor {
                fill_go_instance_type(Some(&mut argument.value), dir, package, types, declared);
            }
        }
        _ => {}
    }
}
