//! Classify loader calls, including indirect invocation and callbacks that receive a loader.

use oxc_ast::ast::{CallExpression, Expression, Program};
use oxc_ast_visit::{Visit, walk};

use super::loader_base::{JsLoaderBase, specifier_at_loader_base};
use super::loader_values::{
    JsLoaderMethod, JsLoaderValue, bound_loader_value, contains_stored_loader,
    is_create_require_call, is_uncertain_module_object, literal_loader_argument,
    literal_loader_specifier, loader_member, loader_method_value, loader_value,
    require_resolve_specifier,
};
use super::{JsLoaderBindings, JsLoaderEscape, JsLoaderSpecifierSource, JsModuleLoads};
use crate::js::call_arguments::{logical_call_argument, logical_call_argument_count};
use crate::js::expression_values::sequence_callee_value;
use crate::js::literal_members::array_element;
use crate::js::resolve;
use crate::lang::frontend::MAX_WALK_DEPTH;

/// Record loader calls after their nested calls, with the full span as the key.
pub(super) fn classify_loader_calls(
    program: &Program<'_>,
    bindings: &JsLoaderBindings,
    loads: &mut JsModuleLoads,
) {
    let mut classify = JsLoaderCallClassifier {
        bindings,
        loads,
        depth: 0,
    };
    classify.visit_program(program);
}

struct JsLoaderCallClassifier<'a, 's> {
    bindings: &'s JsLoaderBindings,
    loads: &'a mut JsModuleLoads,
    depth: u32,
}

impl<'a> Visit<'a> for JsLoaderCallClassifier<'_, '_> {
    fn visit_statement(&mut self, it: &oxc_ast::ast::Statement<'a>) {
        if self.depth >= MAX_WALK_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_statement(self, it);
        self.depth -= 1;
    }

    fn visit_expression(&mut self, it: &Expression<'a>) {
        if self.depth >= MAX_WALK_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_expression(self, it);
        self.depth -= 1;
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if self.depth >= MAX_WALK_DEPTH {
            return;
        }
        // `visit_expression` already counts this call. Counting it again
        // would stop classifying a `require` the effect walk still enters.
        walk::walk_call_expression(self, it);
        let key = (it.span.start, it.span.end);
        if is_create_require_call(it, self.bindings) {
            self.loads.factories.insert(key);
        }
        if let Some(specifier) = require_resolve_specifier(it, self.bindings) {
            self.loads.resolves.insert(key, specifier);
        }
        if bound_loader_value(it, self.bindings).is_some() {
            self.loads.binds.insert(key);
        }
        if let Some(escape) = loader_escape(it, self.bindings) {
            self.loads.escapes.insert(key, escape);
        }
        let Some((source, base)) = classify_call(it, self.bindings) else {
            return;
        };
        if !matches!(base, JsLoaderBase::Enclosing) {
            self.loads.bases.insert(key, base);
        }
        if let Some(specifier) = named_specifier(it, &source, self.bindings) {
            self.loads
                .loaded_literals
                .insert(key, resolve::canonical_js_module(&specifier));
        }
        self.loads.calls.insert(key, source);
    }
}

fn named_specifier(
    call: &CallExpression<'_>,
    source: &JsLoaderSpecifierSource,
    bindings: &JsLoaderBindings,
) -> Option<String> {
    match source {
        JsLoaderSpecifierSource::Known(specifier) => Some(specifier.clone()),
        JsLoaderSpecifierSource::Gap => None,
        JsLoaderSpecifierSource::Argument(index) => literal_loader_argument(call, *index, bindings),
        JsLoaderSpecifierSource::Apply(index) => {
            let (argument, _) = logical_call_argument(&call.arguments, *index)?;
            let element = array_first(argument?)?;
            literal_loader_specifier(element, bindings)
        }
    }
}

fn array_first<'a>(expr: &'a Expression<'a>) -> Option<&'a Expression<'a>> {
    array_element(expr, 0)
}

/// Classify one call, and the base its relative specifier resolves from. A
/// method of the loader that is not `call`, `apply`, `bind`, or `resolve` is
/// a gap: an unrecognized loader use never falls through to full coverage.
fn classify_call(
    call: &CallExpression<'_>,
    bindings: &JsLoaderBindings,
) -> Option<(JsLoaderSpecifierSource, JsLoaderBase)> {
    let callee = sequence_callee_value(&call.callee);
    if let Some(receiver) = loader_value(callee, bindings) {
        return Some(match receiver {
            JsLoaderValue::Loader(base) => (JsLoaderSpecifierSource::Argument(0), base),
            JsLoaderValue::Fixed(specifier) => (
                JsLoaderSpecifierSource::Known(specifier),
                JsLoaderBase::Enclosing,
            ),
            JsLoaderValue::Unknown => (JsLoaderSpecifierSource::Gap, JsLoaderBase::Enclosing),
            JsLoaderValue::Forward(source, base) => (source, base),
        });
    }
    let (object, name) = loader_member(callee)?;
    // `Reflect.apply(loader, this, args)` is `loader.apply(this, args)`, and
    // `call.call(loader, this, specifier)` is `loader.call(this, specifier)`.
    let method = match (name.as_deref(), sequence_callee_value(object)) {
        (Some("apply"), Expression::Identifier(id))
            if bindings.reflect.contains(&id.span.start) =>
        {
            Some(JsLoaderMethod::Apply)
        }
        (Some("call"), object) => loader_method_value(object, bindings),
        _ => None,
    };
    if let Some(method) = method {
        let (target, _) = logical_call_argument(&call.arguments, 0)?;
        return method_load(loader_value(target?, bindings)?, Some(method.name()), 1);
    }
    if let Some(receiver) = loader_value(object, bindings) {
        return method_load(receiver, name.as_deref(), 0);
    }
    if name.as_deref() == Some("require") && is_uncertain_module_object(object, bindings) {
        return Some((JsLoaderSpecifierSource::Gap, JsLoaderBase::Enclosing));
    }
    None
}

/// `receiver.name(...)`, whose own arguments start at logical argument
/// `first`.
fn method_load(
    receiver: JsLoaderValue,
    name: Option<&str>,
    first: usize,
) -> Option<(JsLoaderSpecifierSource, JsLoaderBase)> {
    Some(match (receiver, name) {
        // `bind` and `resolve` produce a function or a path. The load is the
        // later call, classified from that result.
        (_, Some("bind")) | (JsLoaderValue::Loader(_), Some("resolve")) => return None,
        (JsLoaderValue::Loader(base), Some("call")) => {
            (JsLoaderSpecifierSource::Argument(first + 1), base)
        }
        (JsLoaderValue::Loader(base), Some("apply")) => {
            (JsLoaderSpecifierSource::Apply(first + 1), base)
        }
        (JsLoaderValue::Fixed(specifier), Some("call" | "apply")) => (
            JsLoaderSpecifierSource::Known(specifier),
            JsLoaderBase::Enclosing,
        ),
        // Any other call on the loader, and any call through a value whose
        // module is not named, is a use this owner does not name.
        _ => (JsLoaderSpecifierSource::Gap, JsLoaderBase::Enclosing),
    })
}

/// A loader escape passes a loader value as an argument to a call other than
/// a load or bind. A fulfilled `Promise.resolve(specifier).then(loader)` names
/// the module. Every other escape is a dependency gap.
fn loader_escape(call: &CallExpression<'_>, bindings: &JsLoaderBindings) -> Option<JsLoaderEscape> {
    if classify_call(call, bindings).is_some() || bound_loader_value(call, bindings).is_some() {
        return None;
    }
    let loader = call
        .arguments
        .iter()
        .enumerate()
        .find_map(|(index, argument)| {
            Some((index, loader_value(argument.as_expression()?, bindings)?))
        });
    if let Some((index, loader)) = loader {
        // Only the first `then` callback runs on fulfilment.
        let resolve = promise_resolve_then(call, bindings).filter(|_| index == 0);
        return Some(match (loader, resolve) {
            (JsLoaderValue::Loader(base), Some(resolve)) => {
                literal_loader_argument(resolve, 0, bindings)
                    .and_then(|specifier| specifier_at_loader_base(Some(&base), Some(specifier)))
                    .map_or(JsLoaderEscape::Gap, JsLoaderEscape::Follow)
            }
            // A fixed bind ignores the value. The promise fulfils when the
            // value is absent or a literal string.
            (JsLoaderValue::Fixed(specifier), Some(resolve))
                if logical_call_argument_count(&resolve.arguments) == Some(0)
                    || literal_loader_argument(resolve, 0, bindings).is_some() =>
            {
                JsLoaderEscape::Follow(specifier)
            }
            _ => JsLoaderEscape::Gap,
        });
    }
    // `{ load: require }` passed into a call, or an object that holds one.
    // The loader leaves this owner without a name.
    let buried = call.arguments.iter().any(|argument| {
        argument
            .as_expression()
            .is_some_and(|expr| contains_stored_loader(expr, bindings))
    });
    buried.then_some(JsLoaderEscape::Gap)
}

/// The `Promise.resolve(...)` call of `Promise.resolve(...).then(...)`.
fn promise_resolve_then<'a>(
    call: &'a CallExpression<'a>,
    bindings: &JsLoaderBindings,
) -> Option<&'a CallExpression<'a>> {
    let (object, name) = loader_member(&call.callee)?;
    if name.as_deref() != Some("then") {
        return None;
    }
    let Expression::CallExpression(resolve) = sequence_callee_value(object) else {
        return None;
    };
    let (receiver, method) = loader_member(&resolve.callee)?;
    if method.as_deref() != Some("resolve") {
        return None;
    }
    let Expression::Identifier(id) = sequence_callee_value(receiver) else {
        return None;
    };
    bindings.promise.contains(&id.span.start).then_some(resolve)
}
