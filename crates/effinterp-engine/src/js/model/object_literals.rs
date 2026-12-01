//! Object literal bindings used for call options and environment writes.

use std::collections::HashMap;

use oxc_ast::ast::{CallExpression, Expression, ObjectExpression, ObjectPropertyKind};

use crate::js::call_arguments::logical_call_argument;
use crate::js::expression_values::unparen;
use crate::js::walker::JsWalker;

#[derive(Clone)]
pub(in crate::js) enum StaticOptionValue {
    Bool(bool),
    String(String),
    /// A property whose value is not a literal.
    Unresolved,
}

/// Properties still known after accounting for computed keys and spreads.
#[derive(Clone, Default)]
pub(in crate::js) struct JsObjectLiteral {
    pub(in crate::js) values: HashMap<String, StaticOptionValue>,
    pub(in crate::js) env_keys: Vec<Option<String>>,
    /// A computed key or unknown spread may have set any property that
    /// `values` does not name.
    pub(in crate::js) open: bool,
}

pub(in crate::js) type JsObjectLiteralBindings = HashMap<String, JsObjectLiteral>;

/// Project an object literal using only values visible in its syntax and known spreads.
pub(in crate::js) fn js_object_literal(
    expr: &Expression<'_>,
    bindings: &JsObjectLiteralBindings,
) -> Option<JsObjectLiteral> {
    js_object_literal_resolving(expr, bindings, &|_| None)
}

/// Project an object literal with access to string bindings through `string`.
pub(in crate::js) fn js_object_literal_resolving<'a>(
    expr: &Expression<'a>,
    bindings: &JsObjectLiteralBindings,
    string: &dyn Fn(&Expression<'a>) -> Option<String>,
) -> Option<JsObjectLiteral> {
    let Expression::ObjectExpression(object) = unparen(expr) else {
        return None;
    };
    Some(object_literal_properties(object, bindings, string))
}

fn object_literal_properties<'a>(
    object: &ObjectExpression<'a>,
    bindings: &JsObjectLiteralBindings,
    string: &dyn Fn(&Expression<'a>) -> Option<String>,
) -> JsObjectLiteral {
    let mut literal = JsObjectLiteral::default();
    for property in &object.properties {
        match property {
            ObjectPropertyKind::ObjectProperty(property) => {
                let Some(key) = property.key.static_name() else {
                    literal.values.clear();
                    literal.env_keys.push(None);
                    literal.open = true;
                    continue;
                };
                literal.env_keys.push(Some(key.to_string()));
                let value = match unparen(&property.value) {
                    Expression::BooleanLiteral(value) => StaticOptionValue::Bool(value.value),
                    // Node treats an unset option like `false`.
                    Expression::NullLiteral(_) => StaticOptionValue::Bool(false),
                    Expression::Identifier(id) if id.name == "undefined" => {
                        StaticOptionValue::Bool(false)
                    }
                    Expression::StringLiteral(value) => {
                        StaticOptionValue::String(value.value.to_string())
                    }
                    value => string(value).map_or(StaticOptionValue::Unresolved, |value| {
                        StaticOptionValue::String(value)
                    }),
                };
                literal.values.insert(key.to_string(), value);
            }
            ObjectPropertyKind::SpreadProperty(spread) => {
                let nested;
                let spread = match unparen(&spread.argument) {
                    Expression::Identifier(id) => bindings.get(id.name.as_str()),
                    Expression::ObjectExpression(object) => {
                        nested = object_literal_properties(object, bindings, string);
                        Some(&nested)
                    }
                    _ => None,
                };
                if let Some(spread) = spread {
                    // An open object may override any earlier property.
                    if spread.open {
                        literal.values.clear();
                    }
                    literal.values.extend(spread.values.clone());
                    literal.env_keys.extend(spread.env_keys.clone());
                    literal.open |= spread.open;
                } else {
                    literal.values.clear();
                    literal.env_keys.push(None);
                    literal.open = true;
                }
            }
        }
    }
    literal
}

/// Whether call argument `index` resolves to an options object with `{ key: true }`.
pub(in crate::js) fn js_call_option_true(
    call: &CallExpression,
    index: usize,
    key: &str,
    bindings: &JsObjectLiteralBindings,
) -> bool {
    js_call_option(call, index, key, bindings)
        .is_some_and(|value| matches!(value, StaticOptionValue::Bool(true)))
}

/// Read a known option from a literal or a tracked object binding.
pub(super) fn js_call_option<'a>(
    call: &'a CallExpression<'a>,
    index: usize,
    key: &str,
    bindings: &JsObjectLiteralBindings,
) -> Option<StaticOptionValue> {
    let expr = logical_call_argument(&call.arguments, index)?.0?;
    match unparen(expr) {
        Expression::Identifier(id) => bindings
            .get(id.name.as_str())
            .and_then(|o| o.values.get(key))
            .cloned(),
        Expression::ObjectExpression(_) => {
            js_object_literal(expr, bindings)?.values.get(key).cloned()
        }
        _ => None,
    }
}

impl<'a> JsWalker<'_, 'a> {
    /// Snapshot object literal bindings only at module scope.
    pub(in crate::js) fn sync_module_object_literals(&mut self) {
        if self.function_depth == 0 {
            self.module_object_literal_vars
                .clone_from(&self.object_literal_vars);
        }
    }
}
