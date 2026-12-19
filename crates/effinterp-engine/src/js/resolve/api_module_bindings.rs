//! Module identities carried by JavaScript API bindings and receivers.

use oxc_ast::ast::Expression;

use super::local_references::JsLocalReference;
use crate::js::bindings::Bindings;
use crate::js::expression_values::unwrap_awaited_expression;

/// Canonicalize a module specifier: drop the `node:` prefix so `node:fs` and
/// `fs` resolve the same, and keep known subpaths like `fs/promises`.
/// `fs-extra` and `graceful-fs` are drop-in `fs` supersets, so their modeled
/// methods canonicalize to `fs`.
pub(in crate::js) fn canonical_js_module(spec: &str) -> String {
    let spec = spec.strip_prefix("node:").unwrap_or(spec);
    match spec {
        "fs-extra" | "graceful-fs" => "fs".to_string(),
        _ => spec.to_string(),
    }
}

/// If `expr` is `require('module')`, return the canonical module name.
pub(in crate::js) fn require_module(expr: &Expression) -> Option<String> {
    let Expression::CallExpression(call) = unwrap_awaited_expression(expr) else {
        return None;
    };
    let Expression::Identifier(id) = &call.callee else {
        return None;
    };
    if id.name.as_str() != "require" {
        return None;
    }
    match call.arguments.first().and_then(|a| a.as_expression()) {
        Some(Expression::StringLiteral(s)) => Some(canonical_js_module(s.value.as_str())),
        _ => None,
    }
}

/// Where the `require` identifier of a `require_module` call starts.
pub(in crate::js) fn require_callee(expr: &Expression) -> Option<u32> {
    let Expression::CallExpression(call) = unwrap_awaited_expression(expr) else {
        return None;
    };
    match &call.callee {
        Expression::Identifier(id) if id.name.as_str() == "require" => Some(id.span.start),
        _ => None,
    }
}

/// Whether a callee is `getBuiltinModule` / `process.getBuiltinModule` —
/// Node's builtin-module loader, a binding like `require`, not an effect.
pub(in crate::js) fn is_get_builtin_module(callee: &Expression) -> bool {
    match unwrap_awaited_expression(callee) {
        Expression::Identifier(id) => id.name.as_str() == "getBuiltinModule",
        Expression::StaticMemberExpression(m) => m.property.name.as_str() == "getBuiltinModule",
        _ => false,
    }
}

/// If `expr` is `process.getBuiltinModule('node:module')` (or the same
/// call through `globalThis.process`), return the canonical module name.
pub(in crate::js) fn get_builtin_module(expr: &Expression) -> Option<String> {
    let Expression::CallExpression(call) = unwrap_awaited_expression(expr) else {
        return None;
    };
    if !is_get_builtin_module(&call.callee) {
        return None;
    }
    match call.arguments.first().and_then(|a| a.as_expression()) {
        Some(Expression::StringLiteral(s)) => Some(canonical_js_module(s.value.as_str())),
        _ => None,
    }
}

/// If `expr` is `import('module')` / `await import('module')`, return the
/// canonical specifier. A non-literal specifier stays unresolved.
pub(in crate::js) fn dynamic_import_module(expr: &Expression) -> Option<String> {
    let Expression::ImportExpression(imp) = unwrap_awaited_expression(expr) else {
        return None;
    };
    match &imp.source {
        Expression::StringLiteral(s) => Some(canonical_js_module(s.value.as_str())),
        _ => None,
    }
}

/// The module a binding initializer names: `require`, `getBuiltinModule`, or
/// `import()`, after stripping `await` / grouping.
pub(in crate::js) fn js_initializer_module(expr: &Expression) -> Option<String> {
    require_module(expr)
        .or_else(|| get_builtin_module(expr))
        .or_else(|| dynamic_import_module(expr))
}

/// The module an expression denotes, following import aliases, `require`, and
/// the `fs.promises` submodule, also where a named import or destructured
/// binding takes `promises` from `fs`.
pub(in crate::js) fn resolve_js_api_module(
    expr: &Expression,
    bindings: &Bindings,
) -> Option<String> {
    match expr {
        Expression::Identifier(id) => {
            if let Some(local) = bindings.local_reference(id) {
                return match local {
                    JsLocalReference::Module(module) => Some(module.clone()),
                    JsLocalReference::Member(module, member)
                        if module == "fs" && member == "promises" =>
                    {
                        Some("fs/promises".to_string())
                    }
                    JsLocalReference::Member(..) | JsLocalReference::Other => None,
                };
            }
            let name = id.name.as_str();
            bindings.namespaces.get(name).cloned().or_else(|| {
                bindings
                    .named
                    .get(name)
                    .filter(|(module, function)| module == "fs" && function == "promises")
                    .map(|_| "fs/promises".to_string())
            })
        }
        Expression::CallExpression(call) => bindings
            .loaded_literals
            .get(&(call.span.start, call.span.end))
            .cloned()
            .or_else(|| bindings.runtime_require_module(expr)),
        Expression::ParenthesizedExpression(p) => resolve_js_api_module(&p.expression, bindings),
        // `(await import('fs')).writeFileSync(...)`: only the awaited import
        // is the module namespace; a bare `import()` is its promise. Other
        // awaited receivers stay unresolved, since the caller's local-shadow
        // check does not look through `await`.
        Expression::AwaitExpression(a) => dynamic_import_module(&a.argument),
        Expression::StaticMemberExpression(m) => {
            let base = resolve_js_api_module(&m.object, bindings)?;
            match (base.as_str(), m.property.name.as_str()) {
                ("fs", "promises") => Some("fs/promises".to_string()),
                ("path", "posix") => Some("path/posix".to_string()),
                _ => None,
            }
        }
        _ => None,
    }
}
