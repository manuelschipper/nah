//! Calls that need no unresolved-call boundary once their runtime binding is known.

use oxc_ast::ast::{CallExpression, Expression};

use super::MAX_KNOWN_PROMISE_DEPTH;
use super::runtime_bindings::js_callee_base_name;
use crate::js::expression_values::unparen;
use crate::js::resolve;
use crate::js::source_string::is_home_directory_call;
use crate::js::walker::JsWalker;

/// Callee bases whose calls are known to have no external effect, so an
/// unresolved-call boundary would be noise. `require` is a binding, not an
/// effect; the rest are pure language/runtime built-ins.
const INERT_CALLEES: [&str; 22] = [
    "require",
    "console",
    "Math",
    "JSON",
    "Object",
    "Array",
    "String",
    "Number",
    "Boolean",
    "Symbol",
    "Buffer",
    "Promise",
    "Date",
    "RegExp",
    "Map",
    "Set",
    "WeakMap",
    "WeakSet",
    "parseInt",
    "parseFloat",
    "isNaN",
    "isFinite",
];

/// These path operations reject non-string values without invoking conversion hooks.
pub(in crate::js) fn is_inert_module_call(
    module: &str,
    function: &str,
    _call: &CallExpression<'_>,
) -> bool {
    // `Bun.file(path)` only names the file; its methods act on it.
    (module == "bun" && function == "file")
        || module == "path"
            && matches!(
                function,
                "join"
                    | "resolve"
                    | "dirname"
                    | "basename"
                    | "extname"
                    | "normalize"
                    | "isAbsolute"
                    | "relative"
            )
}

/// Whether a callee's base is a known-inert built-in (see `INERT_CALLEES`).
pub(in crate::js) fn is_inert_callee(callee: &Expression) -> bool {
    match callee {
        Expression::Identifier(id) => INERT_CALLEES.contains(&id.name.as_str()),
        Expression::StaticMemberExpression(m) => is_inert_base(&m.object),
        Expression::ComputedMemberExpression(_) => false,
        _ => false,
    }
}

fn is_inert_base(obj: &Expression) -> bool {
    match unparen(obj) {
        Expression::Identifier(id) => INERT_CALLEES.contains(&id.name.as_str()),
        Expression::StaticMemberExpression(m) => is_inert_base(&m.object),
        Expression::ComputedMemberExpression(_) => false,
        // `Promise.resolve().then(...)` — chain off an inert base.
        Expression::CallExpression(c) => {
            !matches!(unparen(&c.callee), Expression::Identifier(id) if id.name == "require")
                && is_inert_base(&c.callee)
        }
        _ => false,
    }
}

impl<'a> JsWalker<'_, 'a> {
    /// Quiet calls require a runtime binding or an exact inert member contract.
    pub(in crate::js) fn is_quiet_callee(&self, call: &CallExpression<'a>) -> bool {
        // A recognized loader call is the load itself. Quieting it while the
        // walk follows modules keeps a resolved load fully covered, and a
        // gap is that load's only boundary. Alias calls stay unresolved when
        // this walk is not following modules, so repository indexing does
        // not gain a silent call.
        let span = (call.span.start, call.span.end);
        if (self.module_loads.loader_call_specifier(span).is_some()
            || self.module_loads.recorded_create_require_call(span)
            || self.module_loads.recorded_loader_resolve(span)
            || self.module_loads.recorded_loader_bind(span))
            && self.nest.follows_js_dependencies(self.builder)
        {
            return true;
        }
        let callee = &call.callee;
        if self
            .resolve_effect_callee(callee)
            .is_some_and(|c| is_inert_module_call(&c.module, &c.function, call))
        {
            return true;
        }
        if self.is_quiet_promise_callee(callee) {
            return true;
        }
        if crate::js::source_string::array_join_receiver(call).is_some()
            && self
                .evaluated_source_strings
                .get(&(call.span.start, call.span.end))
                .is_some_and(|value| value.resource.is_some())
        {
            return true;
        }
        // `os.homedir()` evaluates to `$HOME` once the host supplies it or a
        // literal write before it assigns it; without either the result is
        // the account's home, which stays unresolved.
        if is_home_directory_call(call, self.bindings)
            && match resolve::literal_environment_read("HOME", call.span.start) {
                Some(resolve::JsLiteralEnvironmentRead::Value(_)) => true,
                Some(resolve::JsLiteralEnvironmentRead::Unknown) => false,
                _ => self.host_environment_value("HOME").is_some(),
            }
        {
            return true;
        }
        if let Some(base) = js_callee_base_name(callee)
            && (self.bindings.declared.contains(base)
                || self
                    .active_bodies
                    .last()
                    .is_some_and(|body| body.local_names.contains(base)))
        {
            return false;
        }
        if is_inert_callee(callee) || resolve::is_get_builtin_module(callee) {
            return true;
        }
        false
    }

    pub(in crate::js) fn is_quiet_promise_callee(&self, callee: &Expression<'a>) -> bool {
        let Expression::StaticMemberExpression(member) = unparen(callee) else {
            return false;
        };
        matches!(member.property.name.as_str(), "then" | "catch" | "finally")
            && self.is_known_promise(&member.object, 0)
    }

    fn is_known_promise(&self, expr: &Expression<'a>, depth: u32) -> bool {
        if depth >= MAX_KNOWN_PROMISE_DEPTH {
            return false;
        }
        match unparen(expr) {
            Expression::CallExpression(call) => {
                if self.bindings.dynamic_imports.is_quiet_import_call(call) {
                    return true;
                }
                if let Some(callee) = self.resolve_effect_callee(&call.callee)
                    && (callee.module == "fs/promises"
                        || callee.module == "node-fetch"
                        || callee.module == "node-fetch-native"
                        || (callee.module == "__global__" && callee.function == "fetch")
                        || (callee.module == "fs" && callee.function.starts_with("promises.")))
                {
                    return true;
                }
                let Expression::StaticMemberExpression(member) = unparen(&call.callee) else {
                    return false;
                };
                matches!(member.property.name.as_str(), "then" | "catch" | "finally")
                    && self.is_known_promise(&member.object, depth + 1)
            }
            Expression::NewExpression(new_expr) => matches!(
                unparen(&new_expr.callee),
                Expression::Identifier(id) if id.name == "Promise"
            ),
            Expression::ImportExpression(_) => true,
            _ => false,
        }
    }
}
