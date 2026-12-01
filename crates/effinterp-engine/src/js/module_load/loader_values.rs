//! Loader values and specifier expressions. Alias, bound value and property reads
//! share the same rules so an uncertain loader stays uncertain through each form.

use oxc_ast::ast::{CallExpression, Expression};

use super::loader_base::{
    JsLoaderBase, create_require_base, is_relative_specifier, literal_specifier_text,
    specifier_at_loader_base,
};
use super::{JsLoaderBindings, JsLoaderSpecifierSource};
use crate::js::call_arguments::{logical_call_argument, logical_call_argument_count};
use crate::js::expression_values::{cooked_template_string, sequence_callee_value, unparen};
use crate::js::resolve;

/// A loader stored on one object property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum JsLoaderPropertySlot {
    Loader(JsLoaderBase),
    /// More than one write, or a write this owner cannot name. A use is a gap.
    Uncertain,
}

/// A loader-related value that can be carried by a stable lexical binding.
pub(super) enum JsLoaderAlias {
    Loader,
    Based(JsLoaderBase),
    Factory,
    Namespace,
    Path(String),
    Fixed(String),
    FixedUnknown,
    Method(JsLoaderMethod),
    Forward(JsLoaderSpecifierSource, JsLoaderBase),
}

/// `Function.prototype.call`, `apply` or `bind`, read off a loader
/// (`const c = require.call`). What it loads depends on the receiver it is
/// later invoked on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JsLoaderMethod {
    Call,
    Apply,
    Bind,
}

impl JsLoaderMethod {
    fn named(name: &str) -> Option<JsLoaderMethod> {
        match name {
            "call" => Some(JsLoaderMethod::Call),
            "apply" => Some(JsLoaderMethod::Apply),
            "bind" => Some(JsLoaderMethod::Bind),
            _ => None,
        }
    }

    /// The complete property name used in call classification.
    pub(super) fn name(self) -> &'static str {
        match self {
            JsLoaderMethod::Call => "call",
            JsLoaderMethod::Apply => "apply",
            JsLoaderMethod::Bind => "bind",
        }
    }
}

/// What a loader-bearing value loads when it is called.
#[derive(Clone, Debug)]
pub(super) enum JsLoaderValue {
    /// The loader itself: the first argument is the specifier.
    Loader(JsLoaderBase),
    /// A bind that fixed this specifier, already resolved against its base.
    Fixed(String),
    /// A loader-bearing value whose module cannot be named: a bind of an
    /// unnamed specifier, or a property whose writes disagree. A call is a gap.
    Unknown,
    /// A bound `call` or `apply` (`require.call.bind(require)`): the
    /// specifier comes from this argument of the later call.
    Forward(JsLoaderSpecifierSource, JsLoaderBase),
}

/// Classify an initializer without assuming its binding is stable.
pub(super) fn loader_alias(
    init: &Expression<'_>,
    bindings: &JsLoaderBindings,
) -> Option<JsLoaderAlias> {
    // `module` was written, so `module.require` may not be the loader. A
    // binding of it fails closed on every call.
    if uncertain_module_require(init, bindings) {
        return Some(JsLoaderAlias::FixedUnknown);
    }
    if let Some(receiver) = loader_value(init, bindings) {
        return Some(match receiver {
            JsLoaderValue::Loader(JsLoaderBase::Enclosing) => JsLoaderAlias::Loader,
            JsLoaderValue::Loader(base) => JsLoaderAlias::Based(base),
            JsLoaderValue::Fixed(specifier) => JsLoaderAlias::Fixed(specifier),
            JsLoaderValue::Unknown => JsLoaderAlias::FixedUnknown,
            JsLoaderValue::Forward(source, base) => JsLoaderAlias::Forward(source, base),
        });
    }
    if is_factory_value(init, bindings) {
        return Some(JsLoaderAlias::Factory);
    }
    if is_module_namespace_value(init, bindings) {
        return Some(JsLoaderAlias::Namespace);
    }
    if let Expression::Identifier(id) = sequence_callee_value(init)
        && let Some(specifier) = bindings.paths.get(&id.span.start)
    {
        return Some(JsLoaderAlias::Path(specifier.clone()));
    }
    if let Some(method) = loader_method_value(init, bindings) {
        return Some(JsLoaderAlias::Method(method));
    }
    let Expression::CallExpression(call) = sequence_callee_value(init) else {
        return None;
    };
    require_resolve_specifier(call, bindings).map(JsLoaderAlias::Path)
}

/// The loader-bearing value this expression evaluates to. Every way of
/// invoking a loader, passing it on or binding it asks this one question, so
/// a value's specifier and its uncertainty reach every use.
pub(super) fn loader_value(
    expr: &Expression<'_>,
    bindings: &JsLoaderBindings,
) -> Option<JsLoaderValue> {
    match property_slot(expr, bindings) {
        Some(JsLoaderPropertySlot::Loader(base)) => return Some(JsLoaderValue::Loader(base)),
        Some(JsLoaderPropertySlot::Uncertain) => return Some(JsLoaderValue::Unknown),
        None => {}
    }
    match sequence_callee_value(expr) {
        Expression::Identifier(id) => {
            let span = id.span.start;
            if let Some(specifier) = bindings.fixed.get(&span) {
                Some(JsLoaderValue::Fixed(specifier.clone()))
            } else if bindings.fixed_gap.contains(&span) {
                Some(JsLoaderValue::Unknown)
            } else if let Some((source, base)) = bindings.forwards.get(&span) {
                Some(JsLoaderValue::Forward(source.clone(), base.clone()))
            } else if let Some(base) = bindings.bases.get(&span) {
                Some(JsLoaderValue::Loader(base.clone()))
            } else if bindings.loaders.contains(&span) {
                Some(JsLoaderValue::Loader(JsLoaderBase::Enclosing))
            } else {
                None
            }
        }
        Expression::CallExpression(call) if is_create_require_call(call, bindings) => {
            Some(JsLoaderValue::Loader(create_require_base(call, bindings)))
        }
        Expression::CallExpression(call) => bound_loader_value(call, bindings),
        other if module_require_function(other, bindings) => {
            Some(JsLoaderValue::Loader(JsLoaderBase::Enclosing))
        }
        _ => None,
    }
}

/// `require.call` and the like, or a binding of one.
pub(super) fn loader_method_value(
    expr: &Expression<'_>,
    bindings: &JsLoaderBindings,
) -> Option<JsLoaderMethod> {
    match sequence_callee_value(expr) {
        Expression::Identifier(id) => bindings.methods.get(&id.span.start).copied(),
        other => {
            let (object, name) = loader_member(other)?;
            loader_method(object, name?.as_str(), bindings)
        }
    }
}

/// A loader's own `call`, `apply` or `bind`. A property whose writes
/// disagree may not hold a function, so its method is not named; a loader
/// invoked through it is then an argument, which records a gap.
fn loader_method(
    object: &Expression<'_>,
    name: &str,
    bindings: &JsLoaderBindings,
) -> Option<JsLoaderMethod> {
    match loader_value(object, bindings)? {
        JsLoaderValue::Unknown => None,
        _ => JsLoaderMethod::named(name),
    }
}

fn module_require_function(expr: &Expression<'_>, bindings: &JsLoaderBindings) -> bool {
    let Some((object, name)) = loader_member(expr) else {
        return false;
    };
    name.as_deref() == Some("require") && is_module_object(object, bindings)
}

fn is_module_object(expr: &Expression<'_>, bindings: &JsLoaderBindings) -> bool {
    matches!(sequence_callee_value(expr), Expression::Identifier(id)
        if bindings.module_objects.contains(&id.span.start))
}

fn is_factory_value(expr: &Expression<'_>, bindings: &JsLoaderBindings) -> bool {
    match sequence_callee_value(expr) {
        Expression::Identifier(id) => bindings.factories.contains(&id.span.start),
        other => {
            let Some((object, name)) = loader_member(other) else {
                return false;
            };
            // `module.createRequire` is the CommonJS factory; an import of
            // the builtin `module` module exposes the same function.
            name.as_deref() == Some("createRequire")
                && (is_module_namespace_value(object, bindings)
                    || is_module_object(object, bindings))
        }
    }
}

/// Recognize the builtin module namespace and its aliases.
pub(super) fn is_module_namespace_value(
    expr: &Expression<'_>,
    bindings: &JsLoaderBindings,
) -> bool {
    match sequence_callee_value(expr) {
        Expression::Identifier(id) => bindings.namespaces.contains(&id.span.start),
        Expression::CallExpression(call) => module_builtin_call(call, bindings),
        other => resolve::dynamic_import_module(other).as_deref() == Some("module"),
    }
}

fn module_builtin_call(call: &CallExpression<'_>, bindings: &JsLoaderBindings) -> bool {
    let Expression::Identifier(id) = sequence_callee_value(&call.callee) else {
        return false;
    };
    if !bindings.loaders.contains(&id.span.start) {
        return false;
    }
    literal_loader_argument(call, 0, bindings)
        .is_some_and(|specifier| is_module_builtin(&specifier))
}

/// A call to the factory builds a loader without loading a module.
pub(super) fn is_create_require_call(
    call: &CallExpression<'_>,
    bindings: &JsLoaderBindings,
) -> bool {
    is_factory_value(&call.callee, bindings)
}

fn uncertain_module_require(expr: &Expression<'_>, bindings: &JsLoaderBindings) -> bool {
    let Some((object, name)) = loader_member(expr) else {
        return false;
    };
    name.as_deref() == Some("require") && is_uncertain_module_object(object, bindings)
}

/// The function a bind of a loader-bearing value returns.
pub(super) fn bound_loader_value(
    call: &CallExpression<'_>,
    bindings: &JsLoaderBindings,
) -> Option<JsLoaderValue> {
    let (object, name) = loader_member(&call.callee)?;
    match (name.as_deref(), loader_method_value(object, bindings)) {
        // `require.call.bind(require)`: the method is bound to the loader.
        (Some("bind"), Some(method)) => {
            let (target, _) = logical_call_argument(&call.arguments, 0)?;
            Some(bound_method(
                method,
                loader_value(target?, bindings)?,
                call,
                bindings,
            ))
        }
        (Some("bind"), None) => Some(bind_of(loader_value(object, bindings)?, call, 0, bindings)),
        // `bind.call(require, null)` is `require.bind(null)`.
        (Some("call"), Some(JsLoaderMethod::Bind)) => {
            let (target, _) = logical_call_argument(&call.arguments, 0)?;
            Some(bind_of(loader_value(target?, bindings)?, call, 1, bindings))
        }
        _ => None,
    }
}

/// `receiver.bind(this, ...)`, whose arguments start at logical argument
/// `first` of `call`. A bind of the receiver alone forwards the later call's
/// first argument. A bound specifier is loaded from the receiver's base when
/// it is relative. A further bind keeps the specifier an earlier bind fixed:
/// `require.bind(null, './file.js').bind(null)()` still loads that file.
fn bind_of(
    receiver: JsLoaderValue,
    call: &CallExpression<'_>,
    first: usize,
    bindings: &JsLoaderBindings,
) -> JsLoaderValue {
    match receiver {
        JsLoaderValue::Loader(base) => match logical_call_argument(&call.arguments, first + 1) {
            None => JsLoaderValue::Loader(base),
            Some((Some(argument), _)) => literal_loader_specifier(argument, bindings)
                .and_then(|specifier| specifier_at_loader_base(Some(&base), Some(specifier)))
                .map_or(JsLoaderValue::Unknown, JsLoaderValue::Fixed),
            Some((None, _)) => JsLoaderValue::Unknown,
        },
        JsLoaderValue::Fixed(specifier) => JsLoaderValue::Fixed(specifier),
        // A bound `call` bound again shifts its arguments. This owner does
        // not follow that, so the later call is a gap.
        JsLoaderValue::Unknown | JsLoaderValue::Forward(..) => JsLoaderValue::Unknown,
    }
}

/// `method.bind(receiver, ...)`. A bound `call` is `receiver.bind(...)` once
/// it binds a `this` too. Bound to the receiver alone, `call` and `apply`
/// read the specifier from the later call's second argument.
fn bound_method(
    method: JsLoaderMethod,
    receiver: JsLoaderValue,
    call: &CallExpression<'_>,
    bindings: &JsLoaderBindings,
) -> JsLoaderValue {
    let receiver_only = logical_call_argument(&call.arguments, 1).is_none();
    match (method, receiver) {
        (JsLoaderMethod::Call, receiver) if !receiver_only => bind_of(receiver, call, 1, bindings),
        (JsLoaderMethod::Call, JsLoaderValue::Loader(base)) => {
            JsLoaderValue::Forward(JsLoaderSpecifierSource::Argument(1), base)
        }
        (JsLoaderMethod::Apply, JsLoaderValue::Loader(base)) if receiver_only => {
            JsLoaderValue::Forward(JsLoaderSpecifierSource::Apply(1), base)
        }
        (JsLoaderMethod::Call | JsLoaderMethod::Apply, JsLoaderValue::Fixed(specifier)) => {
            JsLoaderValue::Fixed(specifier)
        }
        _ => JsLoaderValue::Unknown,
    }
}

/// Name a one-argument `require.resolve` against the resolving loader's base.
pub(super) fn require_resolve_specifier(
    call: &CallExpression<'_>,
    bindings: &JsLoaderBindings,
) -> Option<String> {
    let (object, name) = loader_member(&call.callee)?;
    // Options can redirect the lookup to a different directory.
    if name.as_deref() != Some("resolve") || logical_call_argument_count(&call.arguments) != Some(1)
    {
        return None;
    }
    let base = load_base(object, bindings)?;
    let specifier = literal_loader_argument(call, 0, bindings)?;
    // The result belongs to the resolving loader's directory. Passing on a
    // relative spelling would make another loader search its own directory.
    if base == JsLoaderBase::Enclosing && is_relative_specifier(&specifier) {
        let dir = bindings
            .source_cwd
            .as_deref()
            .filter(|dir| dir.starts_with('/'))?;
        return Some(crate::paths::join_cwd(dir, &specifier));
    }
    specifier_at_loader_base(Some(&base), Some(specifier))
}

/// Read a specifier from the logical argument after expanding a literal spread.
pub(super) fn literal_loader_argument(
    call: &CallExpression<'_>,
    index: usize,
    bindings: &JsLoaderBindings,
) -> Option<String> {
    let (argument, _) = logical_call_argument(&call.arguments, index)?;
    literal_loader_specifier(argument?, bindings)
}

/// Read literal text or a path already named by `require.resolve`.
pub(super) fn literal_loader_specifier(
    expr: &Expression<'_>,
    bindings: &JsLoaderBindings,
) -> Option<String> {
    match sequence_callee_value(expr) {
        Expression::Identifier(id) => bindings.paths.get(&id.span.start).cloned(),
        Expression::CallExpression(call) => require_resolve_specifier(call, bindings),
        other => literal_specifier_text(other),
    }
}

/// Recognize both spellings of Node's builtin module namespace.
pub(super) fn is_module_builtin(specifier: &str) -> bool {
    matches!(specifier, "module" | "node:module")
}

/// A write to the CommonJS `module` global makes its loader uncertain.
pub(super) fn is_uncertain_module_object(
    expr: &Expression<'_>,
    bindings: &JsLoaderBindings,
) -> bool {
    matches!(sequence_callee_value(expr), Expression::Identifier(id)
        if bindings.module_uncertain.contains(&id.span.start))
}

/// The resolution base of a loader expression, when it is a loader.
fn load_base(expr: &Expression<'_>, bindings: &JsLoaderBindings) -> Option<JsLoaderBase> {
    match loader_value(expr, bindings)? {
        JsLoaderValue::Loader(base) => Some(base),
        _ => None,
    }
}

/// Loader properties and the evidence that their object can be carried.
pub(super) struct JsLiteralLoaderSlots {
    pub(super) open: bool,
    /// A factory, a nested container, or another value this owner does not
    /// carry. The object itself is a dependency gap.
    pub(super) loose: bool,
    pub(super) contains_loader: bool,
    pub(super) slots: Vec<(String, JsLoaderPropertySlot)>,
}

/// Whether a container can carry this loader value to a later read.
pub(super) enum JsStoredLoader {
    Slot(JsLoaderPropertySlot),
    /// A loader-related value this owner does not carry through the write.
    Escape,
    Plain,
}

/// Keep the last literal write to each named property.
pub(super) fn literal_loader_slots(
    object: &oxc_ast::ast::ObjectExpression<'_>,
    bindings: &JsLoaderBindings,
) -> JsLiteralLoaderSlots {
    let mut out = JsLiteralLoaderSlots {
        open: false,
        loose: false,
        contains_loader: false,
        slots: Vec::new(),
    };
    for property in &object.properties {
        match property {
            oxc_ast::ast::ObjectPropertyKind::SpreadProperty(spread) => {
                out.open = true;
                if contains_stored_loader(&spread.argument, bindings) {
                    out.contains_loader = true;
                }
            }
            oxc_ast::ast::ObjectPropertyKind::ObjectProperty(property) => {
                let Some(name) = property.key.static_name() else {
                    out.open = true;
                    if contains_stored_loader(&property.value, bindings) {
                        out.contains_loader = true;
                    }
                    continue;
                };
                let name = name.to_string();
                match stored_loader_value(&property.value, bindings) {
                    JsStoredLoader::Slot(slot) => {
                        out.contains_loader = true;
                        out.slots.retain(|(key, _)| key != &name);
                        out.slots.push((name, slot));
                    }
                    JsStoredLoader::Escape => {
                        out.contains_loader = true;
                        out.loose = true;
                        out.slots.retain(|(key, _)| key != &name);
                    }
                    JsStoredLoader::Plain => {
                        out.slots.retain(|(key, _)| key != &name);
                    }
                }
            }
        }
    }
    out
}

/// Carry a loader base in a property slot, with uncertainty for bound specifiers.
pub(super) fn stored_loader_value(
    expr: &Expression<'_>,
    bindings: &JsLoaderBindings,
) -> JsStoredLoader {
    match loader_alias(expr, bindings) {
        Some(JsLoaderAlias::Loader) => {
            JsStoredLoader::Slot(JsLoaderPropertySlot::Loader(JsLoaderBase::Enclosing))
        }
        Some(JsLoaderAlias::Based(base)) => {
            JsStoredLoader::Slot(JsLoaderPropertySlot::Loader(base))
        }
        Some(
            JsLoaderAlias::Fixed(_) | JsLoaderAlias::FixedUnknown | JsLoaderAlias::Forward(..),
        ) => JsStoredLoader::Slot(JsLoaderPropertySlot::Uncertain),
        Some(JsLoaderAlias::Factory | JsLoaderAlias::Namespace) => JsStoredLoader::Escape,
        // `Function.prototype.call` loads nothing until it is invoked on a
        // loader, and that loader is then itself an argument.
        Some(JsLoaderAlias::Path(_) | JsLoaderAlias::Method(_)) => JsStoredLoader::Plain,
        None if contains_stored_loader(expr, bindings) => JsStoredLoader::Escape,
        None => JsStoredLoader::Plain,
    }
}

/// Find a loader inside a container even when a later property read cannot name it.
pub(super) fn contains_stored_loader(expr: &Expression<'_>, bindings: &JsLoaderBindings) -> bool {
    match sequence_callee_value(expr) {
        Expression::ObjectExpression(object) => {
            let literal = literal_loader_slots(object, bindings);
            literal.contains_loader || literal.loose
        }
        Expression::ArrayExpression(array) => array_contains_stored_loader(array, bindings),
        Expression::CallExpression(call) => {
            loader_value(expr, bindings).is_some()
                || call.arguments.iter().any(|argument| {
                    argument
                        .as_expression()
                        .is_some_and(|expr| contains_stored_loader(expr, bindings))
                })
        }
        Expression::ConditionalExpression(cond) => {
            contains_stored_loader(&cond.consequent, bindings)
                || contains_stored_loader(&cond.alternate, bindings)
        }
        Expression::LogicalExpression(logical) => {
            contains_stored_loader(&logical.left, bindings)
                || contains_stored_loader(&logical.right, bindings)
        }
        Expression::AssignmentExpression(assignment) => {
            contains_stored_loader(&assignment.right, bindings)
        }
        Expression::Identifier(id)
            if bindings
                .properties
                .keys()
                .any(|(span, _)| *span == id.span.start) =>
        {
            true
        }
        other => loader_value(other, bindings).is_some(),
    }
}

/// Detect loader values inside arrays, including spreads.
pub(super) fn array_contains_stored_loader(
    array: &oxc_ast::ast::ArrayExpression<'_>,
    bindings: &JsLoaderBindings,
) -> bool {
    array.elements.iter().any(|element| match element {
        oxc_ast::ast::ArrayExpressionElement::SpreadElement(spread) => {
            contains_stored_loader(&spread.argument, bindings)
        }
        oxc_ast::ast::ArrayExpressionElement::Elision(_) => false,
        element => element
            .as_expression()
            .is_some_and(|expr| contains_stored_loader(expr, bindings)),
    })
}

/// Carry a named loader method or property through object destructuring.
pub(super) fn destructured_loader(
    init: &Expression<'_>,
    name: &str,
    bindings: &JsLoaderBindings,
) -> Option<JsLoaderAlias> {
    if let Some(method) = loader_method(init, name, bindings) {
        return Some(JsLoaderAlias::Method(method));
    }
    let slot = property_slot_named(init, name, bindings)?;
    Some(match slot {
        JsLoaderPropertySlot::Loader(JsLoaderBase::Enclosing) => JsLoaderAlias::Loader,
        JsLoaderPropertySlot::Loader(base) => JsLoaderAlias::Based(base),
        JsLoaderPropertySlot::Uncertain => JsLoaderAlias::FixedUnknown,
    })
}

fn property_slot(
    expr: &Expression<'_>,
    bindings: &JsLoaderBindings,
) -> Option<JsLoaderPropertySlot> {
    let (object, name) = loader_member(expr)?;
    property_slot_named(object, name?.as_str(), bindings)
}

fn property_slot_named(
    object: &Expression<'_>,
    name: &str,
    bindings: &JsLoaderBindings,
) -> Option<JsLoaderPropertySlot> {
    match sequence_callee_value(object) {
        Expression::Identifier(id) => bindings
            .properties
            .get(&(id.span.start, name.to_string()))
            .cloned(),
        Expression::ObjectExpression(object) => {
            let literal = literal_loader_slots(object, bindings);
            if literal.open || literal.loose {
                return (literal.contains_loader || literal.loose)
                    .then_some(JsLoaderPropertySlot::Uncertain);
            }
            literal
                .slots
                .into_iter()
                .find(|(key, _)| key == name)
                .map(|(_, slot)| slot)
        }
        _ => None,
    }
}

/// Keep the member receiver when a computed property name is unknown.
pub(super) fn loader_member<'a>(
    expr: &'a Expression<'a>,
) -> Option<(&'a Expression<'a>, Option<String>)> {
    let member = sequence_callee_value(expr).get_member_expr()?;
    let name = member
        .static_property_name()
        .map(str::to_string)
        .or_else(|| match member {
            oxc_ast::ast::MemberExpression::ComputedMemberExpression(computed) => {
                template_property(&computed.expression)
            }
            _ => None,
        });
    Some((member.object(), name))
}

fn template_property(expr: &Expression<'_>) -> Option<String> {
    match unparen(expr) {
        Expression::TemplateLiteral(template) if template.expressions.is_empty() => {
            cooked_template_string(template)
        }
        _ => None,
    }
}
