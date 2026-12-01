use std::collections::HashMap;

use oxc_ast::ast::{AssignmentTarget, BindingPattern, CallExpression, Expression, Statement};

use super::JsSummaryVisitor;
use super::call_edges::call_edge_callee_name;
use crate::js::bindings::Bindings;
use crate::js::expression_values::unparen;
use crate::js::resolve;
use crate::{
    ObjectIdentity, SemanticValue, SemanticValueKind, ValueArgument, positional_arguments,
};

/// Infer a returned class or namespace-import name for receiver dispatch.
/// Once a name is seen, every later return must agree with it.
pub(super) fn infer_returns_instances(
    stmts: &[Statement],
    bindings: &Bindings,
    instance_vars: &HashMap<String, SemanticValue>,
) -> Vec<Option<String>> {
    let mut values = Vec::new();
    let mut saw_bare = false;
    resolve::collect_js_return_expressions(stmts, &mut values, &mut saw_bare);
    if saw_bare || values.is_empty() {
        return Vec::new();
    }
    let mut result: Option<String> = None;
    for expr in values {
        let class = instance_class_name(expr, bindings, instance_vars);
        match &result {
            None => result = class,
            Some(prev) if class.as_deref() == Some(prev) => {}
            _ => return Vec::new(),
        }
    }
    match result {
        Some(name) => vec![Some(name)],
        None => Vec::new(),
    }
}

fn instance_class_name(
    expr: &Expression,
    bindings: &Bindings,
    instance_vars: &HashMap<String, SemanticValue>,
) -> Option<String> {
    match unparen(expr) {
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            if let Some(SemanticValue {
                kind:
                    SemanticValueKind::Object(crate::ObjectValue {
                        identity: ObjectIdentity::Class { name, .. },
                        ..
                    }),
                ..
            }) = instance_vars.get(name)
            {
                return Some(name.clone());
            }
            // A namespace/default import returned as a value is the module's
            // export object (`return npm`).
            if bindings.namespaces.contains_key(name) {
                return Some(name.to_string());
            }
            None
        }
        Expression::NewExpression(n) => new_class_name(n),
        Expression::AwaitExpression(a) => instance_class_name(&a.argument, bindings, instance_vars),
        _ => None,
    }
}

/// Constructor identity is the identifier as written, for later resolution by composition.
pub(super) fn new_class_name(new_expr: &oxc_ast::ast::NewExpression) -> Option<String> {
    match unparen(&new_expr.callee) {
        Expression::Identifier(id) => Some(id.name.as_str().to_string()),
        _ => None,
    }
}

impl<'a> JsSummaryVisitor<'_, 'a> {
    /// Leave imported receivers to module-member resolution. Keep local identities for composition.
    pub(super) fn call_receiver(&mut self, callee: &Expression<'a>) -> Option<SemanticValue> {
        let Expression::StaticMemberExpression(m) = unparen(callee) else {
            return None;
        };
        match unparen(&m.object) {
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                if name == "this" {
                    return Some(SemanticValue::object(ObjectIdentity::Receiver));
                }
                if let Some(instance) = self.instance_vars.get(name) {
                    return Some(instance.clone());
                }
                if self.parameters.contains(name) {
                    return Some(SemanticValue::object(ObjectIdentity::Parameter {
                        name: name.to_string(),
                        fallback: None,
                    }));
                }
                // An import (`fs.writeFile`, `git.add`) is resolved as a
                // module member, not a typed receiver. A local may be typed
                // later from a callee's returned instance.
                if self.bindings.namespaces.contains_key(name)
                    || self.bindings.named.contains_key(name)
                {
                    return None;
                }
                Some(SemanticValue::object(ObjectIdentity::Local {
                    name: name.to_string(),
                    fallback: None,
                }))
            }
            Expression::NewExpression(n) => {
                let class = new_class_name(n)?;
                Some(
                    SemanticValue::object(ObjectIdentity::Class {
                        name: class,
                        constructor: positional_arguments(
                            n.arguments
                                .iter()
                                .map(|argument| self.call_argument_value(argument)),
                        ),
                    })
                    .with_origin(Some(self.origin_for_node(n))),
                )
            }
            Expression::StaticMemberExpression(inner) => {
                let Expression::Identifier(obj) = unparen(&inner.object) else {
                    return None;
                };
                let prop = inner.property.name.as_str();
                if let Some(instance) = self
                    .instance_attrs
                    .get(&(obj.name.as_str().to_string(), prop.to_string()))
                {
                    return Some(instance.clone());
                }
                if self.instance_vars.contains_key(obj.name.as_str()) {
                    return Some(SemanticValue::object(ObjectIdentity::LocalProperty {
                        name: obj.name.as_str().to_string(),
                        property: prop.to_string(),
                    }));
                }
                None
            }
            _ => None,
        }
    }

    /// Keep constructed values and parameters at their original argument positions.
    pub(super) fn call_object_arguments(
        &mut self,
        call: &CallExpression<'a>,
    ) -> Vec<ValueArgument> {
        let mut out = Vec::new();
        for (i, arg) in call.arguments.iter().enumerate() {
            let Some(expr) = arg.as_expression() else {
                continue;
            };
            if let Some(instance) = self.instance_value(expr) {
                out.push(ValueArgument {
                    name: None,
                    index: i,
                    value: instance,
                });
            }
        }
        out
    }

    fn instance_value(&mut self, expr: &Expression<'a>) -> Option<SemanticValue> {
        if let Some(new_expr) = ctor_expr_of(expr) {
            return Some(
                SemanticValue::object(ObjectIdentity::Class {
                    name: new_class_name(new_expr)?,
                    constructor: positional_arguments(
                        new_expr
                            .arguments
                            .iter()
                            .map(|argument| self.call_argument_value(argument)),
                    ),
                })
                .with_origin(Some(self.origin_for_node(new_expr))),
            );
        }
        match unparen(expr) {
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                if let Some(instance) = self.instance_vars.get(name) {
                    return Some(instance.clone());
                }
                if self.parameters.contains(name) {
                    return Some(SemanticValue::object(ObjectIdentity::Parameter {
                        name: name.to_string(),
                        fallback: None,
                    }));
                }
                if name == "this" {
                    return Some(SemanticValue::object(ObjectIdentity::Receiver));
                }
                None
            }
            _ => None,
        }
    }

    /// Record singleton constructor results only for stable module bindings.
    pub(super) fn track_binding_initializer(
        &mut self,
        id: &BindingPattern<'a>,
        init: Option<&Expression<'a>>,
    ) {
        match id {
            BindingPattern::BindingIdentifier(name) => {
                let local = name.name.as_str().to_string();
                self.instance_vars.remove(&local);
                self.returned_objects.remove(&local);
                self.callable_attrs
                    .retain(|(object, _), _| object != &local);
                let Some(init) = init else {
                    return;
                };
                if let Expression::ArrayExpression(array) = unparen(init) {
                    let elements = array
                        .elements
                        .iter()
                        .map(|element| self.proven_callback_resource(element.as_expression()?))
                        .collect();
                    self.array_elements.insert(name.span.start, elements);
                }
                self.track_callable_properties(&local, init);
                if let Some(instance) = self.instance_value(init) {
                    if self.stable_module_bindings.is_some_and(|bound| {
                        bound.get(&local) == Some(&1)
                            && matches!(unparen(init), Expression::NewExpression(_))
                    }) {
                        self.pending_binds = Some(vec![(0, local.clone())]);
                    }
                    self.instance_vars.insert(local, instance);
                } else if is_callish(init) {
                    self.pending_binds = Some(vec![(0, local)]);
                    if let Some(producer) = called_function(init)
                        && self.known_bodies.contains_key(&producer)
                    {
                        self.returned_objects
                            .insert(name.name.as_str().to_string(), producer);
                    }
                }
            }
            BindingPattern::ObjectPattern(obj) => {
                let Some(init) = init else {
                    return;
                };
                let Expression::Identifier(src) = unparen(init) else {
                    return;
                };
                let src = src.name.as_str();
                for prop in &obj.properties {
                    let Some(key) = prop.key.static_name() else {
                        continue;
                    };
                    let BindingPattern::BindingIdentifier(local) = &prop.value else {
                        continue;
                    };
                    if let Some(instance) = self
                        .instance_attrs
                        .get(&(src.to_string(), key.to_string()))
                        .cloned()
                    {
                        self.instance_vars
                            .insert(local.name.as_str().to_string(), instance);
                    }
                }
            }
            _ => {}
        }
    }

    /// Reassignment replaces the tracked identity of the local or static property.
    pub(super) fn track_assignment_target(
        &mut self,
        left: &AssignmentTarget<'a>,
        right: &Expression<'a>,
    ) {
        match left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let local = id.name.as_str().to_string();
                self.instance_vars.remove(&local);
                self.returned_objects.remove(&local);
                self.callable_attrs
                    .retain(|(object, _), _| object != &local);
                self.track_callable_properties(&local, right);
                if let Some(instance) = self.instance_value(right) {
                    self.instance_vars.insert(local, instance);
                } else if is_callish(right) {
                    self.pending_binds = Some(vec![(0, local.clone())]);
                    if let Some(producer) = called_function(right)
                        && self.known_bodies.contains_key(&producer)
                    {
                        self.returned_objects.insert(local, producer);
                    }
                }
            }
            AssignmentTarget::StaticMemberExpression(m) => {
                let Expression::Identifier(obj) = unparen(&m.object) else {
                    return;
                };
                let key = (
                    obj.name.as_str().to_string(),
                    m.property.name.as_str().to_string(),
                );
                if let Some(instance) = self.instance_value(right) {
                    self.instance_attrs.insert(key.clone(), instance);
                } else {
                    self.instance_attrs.remove(&key);
                }
                if let Some(callable) = self.callable_ref(right) {
                    self.callable_attrs.insert(key, callable);
                } else {
                    self.callable_attrs.remove(&key);
                }
            }
            _ => {}
        }
    }
}

/// The `new Foo()` selected by a wrapped expression when its class is unique.
fn ctor_expr_of<'a>(expr: &'a Expression<'a>) -> Option<&'a oxc_ast::ast::NewExpression<'a>> {
    match unparen(expr) {
        Expression::NewExpression(n) => Some(n),
        Expression::AwaitExpression(a) => ctor_expr_of(&a.argument),
        Expression::LogicalExpression(l) => {
            // `x || new Foo()` / `x ?? new Foo()`: unique constructor wins.
            match (ctor_expr_of(&l.left), ctor_expr_of(&l.right)) {
                (Some(a), Some(b)) if new_class_name(a) == new_class_name(b) => Some(a),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                _ => None,
            }
        }
        Expression::ConditionalExpression(c) => {
            match (ctor_expr_of(&c.consequent), ctor_expr_of(&c.alternate)) {
                (Some(a), Some(b)) if new_class_name(a) == new_class_name(b) => Some(a),
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_callish(expr: &Expression) -> bool {
    match unparen(expr) {
        Expression::CallExpression(_) => true,
        Expression::AwaitExpression(a) => is_callish(&a.argument),
        _ => false,
    }
}

fn called_function(expr: &Expression) -> Option<String> {
    match unparen(expr) {
        Expression::CallExpression(call) => call_edge_callee_name(&call.callee),
        Expression::AwaitExpression(awaited) => called_function(&awaited.argument),
        _ => None,
    }
}
