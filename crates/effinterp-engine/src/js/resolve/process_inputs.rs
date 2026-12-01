//! Program-scoped reads of JavaScript process environment and launch arguments.

use std::cell::RefCell;
use std::collections::HashSet;

use effinterp_proto::ResourceExpr;
use oxc_ast::ast::{Expression, StaticMemberExpression};

use crate::js::expression_values::unwrap_awaited_expression;
use crate::js::literal_members;
use crate::value::unresolved_resource;

thread_local! {
    /// References to `const` locals bound to the runtime's `process` in the
    /// program being walked, by span start and name.
    static PROCESS_ALIASES: RefCell<HashSet<(u32, String)>> = RefCell::default();
}

/// Installs the `process` aliases of the program being walked until dropped,
/// then restores those of the enclosing program.
pub(in crate::js) struct JsProcessAliases(HashSet<(u32, String)>);

impl JsProcessAliases {
    pub(in crate::js) fn enter(aliases: HashSet<(u32, String)>) -> Self {
        Self(PROCESS_ALIASES.with(|slot| slot.replace(aliases)))
    }
}

impl Drop for JsProcessAliases {
    fn drop(&mut self) {
        PROCESS_ALIASES.with(|slot| slot.replace(std::mem::take(&mut self.0)));
    }
}

thread_local! {
    static LITERAL_ENVIRONMENT: RefCell<Option<JsLiteralEnvironment>> = RefCell::default();
}

/// The literal module-scope environment writes of the program being walked
/// (target span start, name, value), and the function and class bodies,
/// whose code can run after any of them.
pub(in crate::js) struct JsLiteralEnvironment {
    pub(in crate::js) writes: Vec<(u32, String, String)>,
    pub(in crate::js) bodies: Vec<(u32, u32)>,
}

/// Installs the literal environment writes of the program being walked
/// until dropped, then restores those of the enclosing program.
pub(in crate::js) struct JsLiteralEnvironmentScope(Option<JsLiteralEnvironment>);

impl JsLiteralEnvironmentScope {
    pub(in crate::js) fn enter(environment: Option<JsLiteralEnvironment>) -> Self {
        Self(LITERAL_ENVIRONMENT.with(|slot| slot.replace(environment)))
    }
}

impl Drop for JsLiteralEnvironmentScope {
    fn drop(&mut self) {
        LITERAL_ENVIRONMENT.with(|slot| slot.replace(self.0.take()));
    }
}

/// What a read of `name` sees where it runs, when a literal write assigns it.
pub(in crate::js) enum JsLiteralEnvironmentRead {
    /// Module-scope code before every write: the host's value.
    Host,
    /// Module-scope code after a write: the last value written before it.
    Value(String),
    /// A function or class body, which can run before or after any write.
    Unknown,
}

/// The value a read of `name` at `span` sees. None when no literal write in
/// the program being walked assigns `name`.
pub(in crate::js) fn literal_environment_read(
    name: &str,
    span: u32,
) -> Option<JsLiteralEnvironmentRead> {
    LITERAL_ENVIRONMENT.with(|slot| {
        let slot = slot.borrow();
        let environment = slot.as_ref()?;
        if !environment
            .writes
            .iter()
            .any(|(_, written, _)| written == name)
        {
            return None;
        }
        if environment
            .bodies
            .iter()
            .any(|(start, end)| (*start..*end).contains(&span))
        {
            return Some(JsLiteralEnvironmentRead::Unknown);
        }
        // Module-scope statements run in source order.
        Some(
            environment
                .writes
                .iter()
                .filter(|(at, written, _)| written == name && *at < span)
                .max_by_key(|(at, _, _)| *at)
                .map_or(JsLiteralEnvironmentRead::Host, |(_, _, value)| {
                    JsLiteralEnvironmentRead::Value(value.clone())
                }),
        )
    })
}

/// An environment variable read at `span` as an untyped value: the host's
/// variable, or the literal a module-scope write assigned before it.
pub(in crate::js) fn js_environment_value(name: &str, span: u32) -> ResourceExpr {
    match literal_environment_read(name, span) {
        None | Some(JsLiteralEnvironmentRead::Host) => ResourceExpr::Environment {
            name: name.to_string(),
        },
        Some(JsLiteralEnvironmentRead::Value(value)) => ResourceExpr::Literal { value },
        Some(JsLiteralEnvironmentRead::Unknown) => unresolved_resource("value"),
    }
}

/// Whether `expr` names `process`, directly or through a `const` bound to the
/// runtime's own, so `p.env.HOME` is read and written as `process.env.HOME`.
pub(in crate::js) fn is_process_object(expr: &Expression) -> bool {
    let Expression::Identifier(id) = unwrap_awaited_expression(expr) else {
        return false;
    };
    id.name.as_str() == "process"
        || PROCESS_ALIASES.with(|aliases| {
            aliases
                .borrow()
                .contains(&(id.span.start, id.name.to_string()))
        })
}

/// Whether an expression is `process.env` or `process["env"]` — the whole
/// environment handed to a callee (zx: `resolveDefaults(..., process.env)`).
pub(in crate::js) fn is_process_env(expr: &Expression) -> bool {
    match unwrap_awaited_expression(expr) {
        Expression::StaticMemberExpression(member) => {
            is_process_object(&member.object) && member.property.name == "env"
        }
        Expression::ComputedMemberExpression(member) => {
            is_process_object(&member.object)
                && literal_members::literal_property_name(&member.expression).as_deref()
                    == Some("env")
        }
        _ => false,
    }
}

/// If `member` is `process.env.NAME`, return NAME.
pub(in crate::js) fn process_env_name(member: &StaticMemberExpression) -> Option<String> {
    is_process_env(&member.object).then(|| member.property.name.to_string())
}

/// Match argv slots after the interpreter; the launch's argv says which are
/// operands. Callers check receiver ownership.
pub(in crate::js) fn process_argv_index(
    member: &oxc_ast::ast::ComputedMemberExpression<'_>,
) -> Option<usize> {
    let Expression::StaticMemberExpression(argv) = unwrap_awaited_expression(&member.object) else {
        return None;
    };
    if argv.property.name.as_str() != "argv"
        || !matches!(unwrap_awaited_expression(&argv.object), Expression::Identifier(id) if id.name.as_str() == "process")
    {
        return None;
    }
    let Expression::NumericLiteral(index) = unwrap_awaited_expression(&member.expression) else {
        return None;
    };
    (index.value >= 1.0 && index.value.fract() == 0.0 && index.value < usize::MAX as f64)
        .then_some(index.value as usize)
}
