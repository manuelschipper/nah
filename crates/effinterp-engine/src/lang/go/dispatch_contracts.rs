//! Go interface dispatch contracts and canonical method signatures.

use std::collections::HashMap;

use gosyn::ast::{Declaration, Expression, File};

use crate::TypeRef;
use crate::module_summary::{DispatchContract, DispatchSignature};

use super::declared_types::go_base_type_ident;
use super::imports::GoImports;

/// Collect Go interface dispatch contracts from explicitly named methods in this file.
pub(super) fn go_dispatch_contracts(
    file: &File,
    imports: &GoImports,
    package: &str,
) -> Vec<DispatchContract> {
    let mut contracts = Vec::new();
    for decl in &file.decl {
        let Declaration::Type(decl) = decl else {
            continue;
        };
        for spec in &decl.specs {
            let Expression::TypeInterface(interface) = &spec.typ else {
                continue;
            };
            let mut methods: Vec<_> = interface
                .methods
                .list
                .iter()
                .filter_map(|field| field.name.first().map(|name| name.name.clone()))
                .collect();
            let mut method_signatures: Vec<_> = interface
                .methods
                .list
                .iter()
                .filter_map(|field| {
                    let name = field.name.first()?.name.clone();
                    let Expression::TypeFunction(function) = &field.typ else {
                        return None;
                    };
                    go_dispatch_signature(function, imports, package)
                        .map(|signature| (name, signature))
                })
                .collect();
            methods.sort();
            methods.dedup();
            method_signatures.sort_by(|a, b| a.0.cmp(&b.0));
            method_signatures.dedup();
            if !methods.is_empty() {
                contracts.push(DispatchContract {
                    name: spec.name.name.clone(),
                    methods,
                    method_signatures,
                });
            }
        }
    }
    contracts.sort_by(|a, b| a.name.cmp(&b.name));
    contracts
}

/// Key canonical method signatures by the receiver base type and method name.
pub(super) fn go_dispatch_signatures(
    file: &File,
    imports: &GoImports,
    package: &str,
) -> HashMap<String, DispatchSignature> {
    let mut signatures = HashMap::new();
    for decl in &file.decl {
        let Declaration::Function(function) = decl else {
            continue;
        };
        let Some(receiver) = &function.recv else {
            continue;
        };
        let Some(receiver) = receiver
            .list
            .first()
            .and_then(|field| go_base_type_ident(&field.typ))
        else {
            continue;
        };
        if let Some(signature) = go_dispatch_signature(&function.typ, imports, package) {
            signatures
                .entry(format!("{receiver}.{}", function.name.name))
                .or_insert(signature);
        }
    }
    signatures
}

/// Project signature results to repository or imported type references in tuple order.
pub(super) fn go_return_types(
    file: &File,
    imports: &GoImports,
    package: &str,
    fact_file: &str,
) -> HashMap<String, Vec<Option<TypeRef>>> {
    let mut out = HashMap::new();
    let mut init_ordinal = 0;
    for declaration in &file.decl {
        let Declaration::Function(function) = declaration else {
            continue;
        };
        let key = match &function.recv {
            Some(receiver) => {
                let Some(receiver) = receiver
                    .list
                    .first()
                    .and_then(|field| go_base_type_ident(&field.typ))
                else {
                    continue;
                };
                format!("{receiver}.{}", function.name.name)
            }
            None if function.name.name == "init" => {
                let key = format!("init#{init_ordinal}");
                init_ordinal += 1;
                key
            }
            None => function.name.name.clone(),
        };
        let Some(types) = go_signature_fields(&function.typ.result, imports, package) else {
            continue;
        };
        out.insert(
            key,
            types
                .into_iter()
                .map(|typ| {
                    let typ = typ.trim_start_matches('*');
                    let (owner, name) = typ.rsplit_once('.')?;
                    if owner == package {
                        Some(TypeRef::Repo {
                            file: fact_file.to_string(),
                            name: name.to_string(),
                        })
                    } else if owner.contains('/') {
                        Some(TypeRef::External {
                            path: typ.to_string(),
                        })
                    } else {
                        None
                    }
                })
                .collect(),
        );
    }
    out
}

fn go_dispatch_signature(
    function: &gosyn::ast::FuncType,
    imports: &GoImports,
    package: &str,
) -> Option<DispatchSignature> {
    Some(DispatchSignature {
        params: go_signature_fields(&function.params, imports, package)?,
        results: go_signature_fields(&function.result, imports, package)?,
    })
}

fn go_signature_fields(
    fields: &gosyn::ast::FieldList,
    imports: &GoImports,
    package: &str,
) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for field in &fields.list {
        let typ = go_signature_type(&field.typ, imports, package)?;
        for _ in 0..field.name.len().max(1) {
            out.push(typ.clone());
        }
    }
    Some(out)
}

fn go_signature_type(expr: &Expression, imports: &GoImports, package: &str) -> Option<String> {
    match expr {
        Expression::Ident(ident) => Some(match ident.name.as_str() {
            "any" => "interface{}".to_string(),
            "byte" => "uint8".to_string(),
            "rune" => "int32".to_string(),
            "bool" | "complex64" | "complex128" | "error" | "float32" | "float64" | "int"
            | "int8" | "int16" | "int32" | "int64" | "string" | "uint" | "uint8" | "uint16"
            | "uint32" | "uint64" | "uintptr" => ident.name.clone(),
            _ => format!("{package}.{}", ident.name),
        }),
        Expression::Selector(selector) => {
            if let Expression::Ident(head) = &*selector.x
                && let Some(module) = imports.get(&head.name)
            {
                return Some(format!("{module}.{}", selector.sel.name));
            }
            Some(format!(
                "{}.{}",
                go_signature_type(&selector.x, imports, package)?,
                selector.sel.name
            ))
        }
        Expression::Star(star) => Some(format!(
            "*{}",
            go_signature_type(&star.right, imports, package)?
        )),
        Expression::TypePointer(pointer) => Some(format!(
            "*{}",
            go_signature_type(&pointer.typ, imports, package)?
        )),
        Expression::Paren(paren) => go_signature_type(&paren.expr, imports, package),
        Expression::Ellipsis(ellipsis) => Some(format!(
            "...{}",
            go_signature_type(ellipsis.elt.as_deref()?, imports, package)?
        )),
        Expression::TypeSlice(slice) => Some(format!(
            "[]{}",
            go_signature_type(&slice.typ, imports, package)?
        )),
        Expression::TypeArray(array) => Some(format!(
            "[{}]{}",
            go_signature_constant(&array.len, imports, package)?,
            go_signature_type(&array.typ, imports, package)?
        )),
        Expression::TypeMap(map) => Some(format!(
            "map[{}]{}",
            go_signature_type(&map.key, imports, package)?,
            go_signature_type(&map.val, imports, package)?
        )),
        Expression::TypeFunction(function) => {
            let signature = go_dispatch_signature(function, imports, package)?;
            Some(format!(
                "func({})({})",
                signature.params.join(","),
                signature.results.join(",")
            ))
        }
        Expression::TypeChannel(channel) => {
            let direction = match channel.dir {
                None => "chan ",
                Some(gosyn::ast::ChanMode::Recv) => "<-chan ",
                Some(gosyn::ast::ChanMode::Send) => "chan<- ",
            };
            Some(format!(
                "{direction}{}",
                go_signature_type(&channel.typ, imports, package)?
            ))
        }
        Expression::TypeInterface(interface) if interface.methods.list.is_empty() => {
            Some("interface{}".to_string())
        }
        Expression::Index(index) => Some(format!(
            "{}[{}]",
            go_signature_type(&index.left, imports, package)?,
            go_signature_type(&index.index, imports, package)?
        )),
        Expression::IndexList(index) => Some(format!(
            "{}[{}]",
            go_signature_type(&index.left, imports, package)?,
            index
                .indices
                .iter()
                .map(|item| go_signature_type(item, imports, package))
                .collect::<Option<Vec<_>>>()?
                .join(",")
        )),
        _ => None,
    }
}

/// Publish package-qualified type aliases with a canonical target and no type parameters.
pub(super) fn go_dispatch_type_aliases(
    file: &File,
    imports: &GoImports,
    package: &str,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for decl in &file.decl {
        let Declaration::Type(decl) = decl else {
            continue;
        };
        for spec in &decl.specs {
            if spec.alias
                && spec.params.list.is_empty()
                && let Some(target) = go_signature_type(&spec.typ, imports, package)
            {
                out.push((format!("{package}.{}", spec.name.name), target));
            }
        }
    }
    out.sort();
    out
}

fn go_signature_constant(expr: &Expression, imports: &GoImports, package: &str) -> Option<String> {
    match expr {
        Expression::BasicLit(literal) => Some(literal.value.clone()),
        Expression::Ident(_) | Expression::Selector(_) => go_signature_type(expr, imports, package),
        _ => None,
    }
}
