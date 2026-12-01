//! Go declared types as written and the class evidence they expose to dispatch.

use std::collections::{HashMap, HashSet};

use gosyn::ast::{Declaration, Expression, File};

use crate::TypeRef;
use crate::module_summary::{ClassEntry, StructField};

use super::imports::GoImports;
use super::string_literals::unquote_go_string;

/// The base identifier of a (possibly pointer/generic) type expression:
/// `*writeInPlaceHandlerImpl` -> `writeInPlaceHandlerImpl`.
pub(super) fn go_base_type_ident(expr: &Expression) -> Option<String> {
    match expr {
        Expression::Ident(id) => Some(id.name.clone()),
        Expression::Star(s) => go_base_type_ident(&s.right),
        Expression::TypePointer(p) => go_base_type_ident(&p.typ),
        Expression::Operation(op) if op.y.is_none() => go_base_type_ident(&op.x),
        Expression::Paren(p) => go_base_type_ident(&p.expr),
        Expression::Index(i) => go_base_type_ident(&i.left),
        Expression::IndexList(i) => go_base_type_ident(&i.left),
        _ => None,
    }
}

/// A named type as written, preserving a package qualifier:
/// `*global.Options` -> `global.Options`. Pointers unwrap; anything else is
/// unknown (slices, maps, function types).
pub(super) fn go_named_type(expr: &Expression) -> Option<String> {
    match expr {
        Expression::Ident(id) => Some(id.name.clone()),
        Expression::Selector(sel) => match &*sel.x {
            Expression::Ident(pkg) => Some(format!("{}.{}", pkg.name, sel.sel.name)),
            _ => None,
        },
        Expression::Star(s) => go_named_type(&s.right),
        Expression::TypePointer(p) => go_named_type(&p.typ),
        Expression::Operation(op) if op.y.is_none() => go_named_type(&op.x),
        Expression::Paren(p) => go_named_type(&p.expr),
        Expression::Index(index) => go_named_type(&index.left),
        Expression::IndexList(index) => go_named_type(&index.left),
        _ => None,
    }
}

/// Parameter / receiver names to their declared named types.
pub(super) fn go_field_types(fields: &gosyn::ast::FieldList) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for field in &fields.list {
        let Some(typ) = go_named_type(&field.typ) else {
            continue;
        };
        for id in &field.name {
            out.insert(id.name.clone(), typ.clone());
        }
    }
    out
}

/// Collect explicit field names in a declaration, excluding unnamed fields.
pub(super) fn go_field_names(fields: &gosyn::ast::FieldList) -> HashSet<String> {
    fields
        .list
        .iter()
        .flat_map(|field| field.name.iter().map(|id| id.name.clone()))
        .collect()
}

/// Function-local names declared in the signature, including named results.
pub(super) fn go_function_locals(typ: &gosyn::ast::FuncType) -> HashSet<String> {
    let mut locals = go_field_names(&typ.params);
    locals.extend(go_field_names(&typ.result));
    locals
}

/// Types declared in the file, exposed as classes so composition can dispatch
/// `Type.Method` through constructor-typed receivers.
pub(super) fn collect_go_classes(file: &File) -> Vec<ClassEntry> {
    let mut out = Vec::new();
    for decl in &file.decl {
        if let Declaration::Type(d) = decl {
            for spec in &d.specs {
                let structure = match &spec.typ {
                    Expression::TypeStruct(structure) => Some(structure),
                    _ => None,
                };
                let attr_params = structure
                    .into_iter()
                    .flat_map(|structure| &structure.fields)
                    .flat_map(|field| {
                        field
                            .name
                            .iter()
                            .map(|name| (name.name.clone(), name.name.clone()))
                    })
                    .collect();
                let struct_fields = structure
                    .into_iter()
                    .flat_map(|structure| &structure.fields)
                    .filter_map(|field| {
                        let typ = go_named_type(&field.typ)?;
                        let tags = field
                            .tag
                            .as_ref()
                            .map(|tag| struct_tag_keys(&tag.value))
                            .unwrap_or_default();
                        Some(field.name.iter().map(move |name| StructField {
                            name: name.name.clone(),
                            typ: typ.clone(),
                            tags: tags.clone(),
                        }))
                    })
                    .flatten()
                    .collect();
                out.push(ClassEntry {
                    name: spec.name.name.clone(),
                    is_struct: structure.is_some(),
                    struct_fields,
                    attr_params,
                    ..Default::default()
                });
            }
        }
    }
    out
}

fn struct_tag_keys(raw: &str) -> Vec<String> {
    let tag = unquote_go_string(raw);
    let bytes = tag.as_bytes();
    let mut keys = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let start = index;
        while index < bytes.len()
            && !bytes[index].is_ascii_whitespace()
            && bytes[index] != b':'
            && bytes[index] != b'"'
        {
            index += 1;
        }
        if start == index || bytes.get(index) != Some(&b':') || bytes.get(index + 1) != Some(&b'"')
        {
            break;
        }
        keys.push(tag[start..index].to_string());
        index += 2;
        while index < bytes.len() {
            match bytes[index] {
                b'\\' => index = (index + 2).min(bytes.len()),
                b'"' => {
                    index += 1;
                    break;
                }
                _ => index += 1,
            }
        }
    }
    keys
}

/// Use the same declared type names as the repository class entries.
pub(super) fn declared_go_type_names(file: &File) -> HashSet<String> {
    collect_go_classes(file)
        .into_iter()
        .map(|class| class.name)
        .collect()
}

/// Resolve a named type through its import qualifier or a declaration in this file.
pub(super) fn go_named_type_ref(
    imports: &GoImports,
    repo_types: &HashSet<String>,
    fact_file: &str,
    typ: &str,
) -> Option<TypeRef> {
    match typ.split_once('.') {
        Some((pkg, name)) => imports.get(pkg).map(|path| TypeRef::External {
            path: format!("{path}.{name}"),
        }),
        None if repo_types.contains(typ) => Some(TypeRef::Repo {
            file: fact_file.to_string(),
            name: typ.to_string(),
        }),
        None => None,
    }
}

/// Declared struct fields retain the imported receiver type behind `repo.db`.
pub(super) fn go_struct_field_types(file: &File) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for declaration in &file.decl {
        if let Declaration::Type(declaration) = declaration {
            for spec in &declaration.specs {
                if let Expression::TypeStruct(structure) = &spec.typ {
                    for field in &structure.fields {
                        if let Some(typ) = go_named_type(&field.typ) {
                            for name in &field.name {
                                out.insert(
                                    format!("{}.{}", spec.name.name, name.name),
                                    typ.clone(),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    out
}
