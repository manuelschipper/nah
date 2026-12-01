use std::collections::HashSet;

use oxc_ast::ast::{
    Class, ClassElement, Declaration, ExportDefaultDeclarationKind, Expression,
    MethodDefinitionKind, Program, PropertyKey, Statement,
};

use super::function_definitions::{JsFunctionDefinition, KnownBodies, parameter_type_narrowing};
use super::summary_walk::summarize_js_function;
use crate::js::bindings::Bindings;
use crate::js::collect::param_names;
use crate::js::expression_values::unparen;
use crate::js::identifier_references::function_process_scope;
use crate::js::resolve::JsResourceBindings;
use crate::module_summary::{ClassEntry, FunctionEntry};

/// Class declarations (including `export class` / `export default class`) and
/// their methods, registered as `Class.method` so composition can dispatch a
/// typed receiver. A default-exported class is also filed under `default`.
pub(super) fn summarize_js_classes(
    program: &Program,
    functions: &mut Vec<FunctionEntry>,
    bindings: &Bindings,
    consts: &JsResourceBindings,
    known_bodies: &KnownBodies<'_>,
    file: &str,
) -> Vec<ClassEntry> {
    let mut classes = Vec::new();
    for stmt in &program.body {
        let class = class_from_stmt(stmt);
        let default = matches!(stmt, Statement::ExportDefaultDeclaration(_));
        if let Some(class) = class {
            push_class(
                class,
                default,
                &mut classes,
                functions,
                bindings,
                consts,
                known_bodies,
                file,
            );
        }
    }
    classes
}

fn class_from_stmt<'a>(stmt: &'a Statement<'a>) -> Option<&'a Class<'a>> {
    if let Some(Declaration::ClassDeclaration(c)) = stmt.as_declaration() {
        return Some(c);
    }
    match stmt {
        Statement::ExportNamedDeclaration(e) => match &e.declaration {
            Some(Declaration::ClassDeclaration(c)) => Some(c),
            _ => None,
        },
        Statement::ExportDefaultDeclaration(e) => match &e.declaration {
            ExportDefaultDeclarationKind::ClassDeclaration(c) => Some(c),
            _ => None,
        },
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_class(
    class: &Class,
    default: bool,
    classes: &mut Vec<ClassEntry>,
    functions: &mut Vec<FunctionEntry>,
    bindings: &Bindings,
    consts: &JsResourceBindings,
    known_bodies: &KnownBodies<'_>,
    file: &str,
) {
    let Some(id) = &class.id else {
        if default {
            collect_class_methods(
                "default",
                class,
                functions,
                bindings,
                consts,
                known_bodies,
                file,
            );
            classes.push(ClassEntry {
                name: "default".to_string(),
                ..Default::default()
            });
        }
        return;
    };
    let name = id.name.as_str().to_string();
    let bases = class
        .super_class
        .as_ref()
        .and_then(|s| match unparen(s) {
            Expression::Identifier(b) => Some(vec![b.name.as_str().to_string()]),
            _ => None,
        })
        .unwrap_or_default();
    collect_class_methods(
        &name,
        class,
        functions,
        bindings,
        consts,
        known_bodies,
        file,
    );
    classes.push(ClassEntry {
        name: name.clone(),
        bases: bases.clone(),
        ..Default::default()
    });
    if default {
        classes.push(ClassEntry {
            name: "default".to_string(),
            bases: vec![name],
            ..Default::default()
        });
    }
}

fn collect_class_methods(
    class_name: &str,
    class: &Class,
    functions: &mut Vec<FunctionEntry>,
    bindings: &Bindings,
    consts: &JsResourceBindings,
    known_bodies: &KnownBodies<'_>,
    file: &str,
) {
    for el in &class.body.body {
        let ClassElement::MethodDefinition(m) = el else {
            continue;
        };
        if !matches!(
            m.kind,
            MethodDefinitionKind::Method | MethodDefinitionKind::Constructor
        ) {
            continue;
        }
        let Some(method) = property_key_name(&m.key) else {
            continue;
        };
        let Some(body) = &m.value.body else {
            continue;
        };
        let name = if m.kind == MethodDefinitionKind::Constructor {
            class_name.to_string()
        } else {
            format!("{class_name}.{method}")
        };
        functions.push(summarize_js_function(
            &JsFunctionDefinition {
                name,
                params: param_names(&m.value.params),
                is_async: m.value.r#async,
                formal_params: &m.value.params,
                parameter_type_narrowing: parameter_type_narrowing(&m.value.params),
                body,
                process_scope: function_process_scope(body, &m.value.params),
            },
            bindings,
            consts,
            known_bodies,
            &HashSet::new(),
            file,
        ));
    }
}

fn property_key_name(key: &PropertyKey) -> Option<String> {
    key.static_name().map(|s| s.to_string())
}
