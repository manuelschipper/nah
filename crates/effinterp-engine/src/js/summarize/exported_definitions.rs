use std::collections::HashSet;

use oxc_ast::ast::{Declaration, ExportDefaultDeclarationKind, Program, Statement};

use crate::module_summary::{CallEdge, ClassEntry, FunctionEntry};

/// A local export also exposes qualified members under the exported name.
pub(super) fn local_exported_definitions(
    program: &Program,
    aliases: &[(String, String)],
    declarations: &HashSet<String>,
    functions: &[FunctionEntry],
    classes: &[ClassEntry],
) -> Vec<(String, String)> {
    let definitions = |exported: &str, local: &str| {
        functions
            .iter()
            .filter_map(|function| {
                if function.name == local {
                    Some((exported.to_string(), function.name.clone()))
                } else {
                    function
                        .name
                        .strip_prefix(&format!("{local}."))
                        .map(|suffix| (format!("{exported}.{suffix}"), function.name.clone()))
                }
            })
            .chain(
                classes
                    .iter()
                    .filter(|class| class.name == local)
                    .map(|class| (exported.to_string(), class.name.clone())),
            )
            .collect::<Vec<_>>()
    };
    let mut out: Vec<(String, String)> = aliases
        .iter()
        .flat_map(|(exported, local)| definitions(exported, local))
        .collect();
    out.extend(declarations.iter().flat_map(|name| definitions(name, name)));
    for statement in &program.body {
        match statement {
            Statement::ExportNamedDeclaration(export) => match &export.declaration {
                Some(Declaration::FunctionDeclaration(function)) => {
                    if let Some(id) = &function.id {
                        let name = id.name.as_str().to_string();
                        out.extend(definitions(&name, &name));
                    }
                }
                Some(Declaration::ClassDeclaration(class)) => {
                    if let Some(id) = &class.id {
                        let name = id.name.as_str().to_string();
                        out.extend(definitions(&name, &name));
                    }
                }
                _ => {}
            },
            // `export default wipe` names the function itself, so a call keeps
            // its arguments rather than passing through the alias entry.
            Statement::ExportDefaultDeclaration(export) => match &export.declaration {
                ExportDefaultDeclarationKind::Identifier(id) => {
                    out.extend(definitions("default", id.name.as_str()));
                }
                _ => out.extend(definitions("default", "default")),
            },
            _ => {}
        }
    }
    out.sort();
    out.dedup();
    out
}

/// `export default runTasks` / `export default Shell`: the default export is
/// an alias of a same-file function or class, so a default-import call or
/// `new` resolves without inventing a second body.
pub(super) fn alias_default_export(
    program: &Program,
    functions: &mut Vec<FunctionEntry>,
    classes: &mut Vec<ClassEntry>,
) {
    if functions.iter().any(|f| f.name == "default") || classes.iter().any(|c| c.name == "default")
    {
        return;
    }
    for stmt in &program.body {
        let Statement::ExportDefaultDeclaration(e) = stmt else {
            continue;
        };
        let ExportDefaultDeclarationKind::Identifier(id) = &e.declaration else {
            continue;
        };
        let local = id.name.as_str();
        // Module-scope definitions sort first.
        if let Some(function) = functions.iter().find(|f| f.name == local) {
            let callee_span = function.lexical_span;
            functions.push(FunctionEntry {
                name: "default".to_string(),
                calls: vec![CallEdge {
                    callee: local.to_string(),
                    callee_span,
                    ..Default::default()
                }],
                ..Default::default()
            });
        } else if classes.iter().any(|c| c.name == local) {
            classes.push(ClassEntry {
                name: "default".to_string(),
                bases: vec![local.to_string()],
                ..Default::default()
            });
        }
        return;
    }
}
