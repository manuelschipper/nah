//! Callee identity for modeled APIs, repository call edges and dynamic code.

use oxc_ast::ast::{Expression, NewExpression};

use super::api_module_bindings::resolve_js_api_module;
use super::local_references::JsLocalReference;
use crate::js::bindings::Bindings;
use crate::js::expression_values::unwrap_awaited_expression;

/// A resolved module call, with a member path when used as a repository reference.
pub(in crate::js) struct JsModuleCall {
    pub(in crate::js) module: String,
    pub(in crate::js) function: String,
}

/// Resolve an effect API callee from module bindings or an unshadowed global fetch.
pub(in crate::js) fn resolve_js_api_callee(
    callee: &Expression,
    bindings: &Bindings,
) -> Option<JsModuleCall> {
    match callee {
        Expression::ComputedMemberExpression(_) => resolve_js_imported_callee(callee, bindings),
        // `fs.readFileSync(...)`, `require('fs').readFileSync(...)`,
        // `fs.promises.rm(...)`.
        Expression::StaticMemberExpression(m) => {
            let module = resolve_js_api_module(&m.object, bindings)?;
            Some(JsModuleCall {
                module,
                function: m.property.name.as_str().to_string(),
            })
        }
        // A named import/destructured binding: `rm(...)` where
        // `import { rm } from 'fs/promises'`.
        Expression::Identifier(id) => {
            if let Some(local) = bindings.local_reference(id) {
                return match local {
                    JsLocalReference::Member(module, function) => Some(JsModuleCall {
                        module: module.clone(),
                        function: function.clone(),
                    }),
                    JsLocalReference::Module(module)
                        if id.name.as_str() == "fetch"
                            && matches!(module.as_str(), "node-fetch" | "node-fetch-native") =>
                    {
                        Some(JsModuleCall {
                            module: module.clone(),
                            function: "fetch".to_string(),
                        })
                    }
                    JsLocalReference::Module(_) | JsLocalReference::Other => None,
                };
            }
            if let Some((module, function)) = bindings.named.get(id.name.as_str()) {
                Some(JsModuleCall {
                    module: module.clone(),
                    function: function.clone(),
                })
            } else if id.name.as_str() == "fetch"
                && bindings
                    .namespaces
                    .get(id.name.as_str())
                    .is_some_and(|module| {
                        matches!(module.as_str(), "node-fetch" | "node-fetch-native")
                    })
            {
                Some(JsModuleCall {
                    module: bindings.namespaces[id.name.as_str()].clone(),
                    function: "fetch".to_string(),
                })
            } else if id.name.as_str() == "fetch" && !bindings.declared.contains("fetch") {
                Some(JsModuleCall {
                    module: "__global__".to_string(),
                    function: "fetch".to_string(),
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Resolve an imported member call with its full symbol path so the
/// repository composer can retract the matching frontend boundary.
pub(in crate::js) fn resolve_js_imported_callee(
    callee: &Expression,
    bindings: &Bindings,
) -> Option<JsModuleCall> {
    fn member_path<'e, 'a>(
        expression: &'e Expression<'a>,
    ) -> Option<(&'e Expression<'a>, Vec<String>)> {
        match unwrap_awaited_expression(expression) {
            Expression::Identifier(_) | Expression::CallExpression(_) => {
                Some((expression, Vec::new()))
            }
            Expression::StaticMemberExpression(member) => {
                let (head, mut members) = member_path(&member.object)?;
                members.push(member.property.name.as_str().to_string());
                Some((head, members))
            }
            Expression::ComputedMemberExpression(member) => {
                let Expression::StringLiteral(property) =
                    unwrap_awaited_expression(&member.expression)
                else {
                    return None;
                };
                let (head, mut members) = member_path(&member.object)?;
                members.push(property.value.as_str().to_string());
                Some((head, members))
            }
            _ => None,
        }
    }

    fn imported_symbol(name: &str, bindings: &Bindings) -> Option<(String, String)> {
        if let Some((module, imported)) = bindings.named.get(name) {
            return Some((module.clone(), imported.clone()));
        }
        bindings.namespaces.get(name).map(|module| {
            (
                module.clone(),
                if bindings.default_imports.contains(name) {
                    "default".to_string()
                } else {
                    String::new()
                },
            )
        })
    }

    let (head, members) = member_path(callee)?;
    if members.is_empty() {
        return resolve_js_api_callee(callee, bindings);
    }
    let (module, imported) = match unwrap_awaited_expression(head) {
        Expression::Identifier(identifier) => {
            let name = identifier.name.as_str();
            if bindings.member_was_reassigned(&format!("{name}.{}", members.join("."))) {
                return None;
            }
            match bindings.local_reference(identifier) {
                Some(JsLocalReference::Module(module)) => (module.clone(), String::new()),
                Some(JsLocalReference::Member(module, member)) => (module.clone(), member.clone()),
                Some(JsLocalReference::Other) => return None,
                None => imported_symbol(name, bindings).or_else(|| {
                    let producer = bindings.member_producers.get(name)?;
                    imported_symbol(producer, bindings)
                })?,
            }
        }
        Expression::CallExpression(call) => {
            let module = bindings
                .loaded_literals
                .get(&(call.span.start, call.span.end))
                .cloned()
                .or_else(|| bindings.runtime_require_module(head))?;
            (module, String::new())
        }
        _ => return None,
    };
    let function = if imported.is_empty() {
        members.join(".")
    } else {
        format!("{imported}.{}", members.join("."))
    };
    Some(JsModuleCall { module, function })
}

/// Classify unrecoverable dynamic code execution.
pub(in crate::js) fn js_dynamic_exec_kind(callee: &Expression) -> Option<&'static str> {
    match callee {
        Expression::Identifier(id) => match id.name.as_str() {
            "eval" => Some("eval"),
            "Function" => Some("Function"),
            "require" => None, // handled as a binding, not an effect
            _ => None,
        },
        _ => None,
    }
}

/// Match the bare Function constructor spelling before checking import-wrapper evidence.
pub(in crate::js) fn is_js_function_constructor(new_expr: &NewExpression<'_>) -> bool {
    matches!(unwrap_awaited_expression(&new_expr.callee), Expression::Identifier(id) if id.name.as_str() == "Function")
}
