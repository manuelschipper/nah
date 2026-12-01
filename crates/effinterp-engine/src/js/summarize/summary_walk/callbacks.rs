use effinterp_proto::ResourceExpr;
use oxc_ast::ast::{BindingPattern, CallExpression, Expression, FormalParameters, FunctionBody};
use oxc_ast_visit::Visit;

use super::super::MAX_CALLBACK_EXPANSIONS;
use super::JsSummaryVisitor;
use crate::js::bindings::CalleeBinding;
use crate::js::collect::param_binding_names;
use crate::js::expression_values::unparen;
use crate::js::identifier_references::function_process_scope;
use crate::js::resolve::{self, JsResourceBindings};
use crate::module_summary::CallEdge;
use crate::{ObjectIdentity, SemanticValue, SemanticValueKind, ValueArgument};

/// A named callback: the function body its reference binds to, if
/// one is proven, and the arguments its call site proves for its formals.
#[derive(Clone)]
pub(super) struct CallbackSite {
    callable: CallableRef,
    proven: Vec<Option<ResourceExpr>>,
}

/// A function named where a callable is expected: its summary name, the
/// body span its reference's symbol proves, and whether that symbol is a
/// reassigned local whose function is not known.
#[derive(Clone)]
pub(super) struct CallableRef {
    name: String,
    span: Option<(u32, u32)>,
    rebound: bool,
}

impl<'a> JsSummaryVisitor<'_, 'a> {
    /// Expand a callback parameter's member to each proved dynamic import namespace.
    pub(super) fn dynamic_callee_names(&self, name: &str) -> Vec<String> {
        let Some((head, member)) = name.split_once('.') else {
            return vec![name.to_string()];
        };
        self.dynamic_namespaces
            .get(head)
            .map(|aliases| {
                aliases
                    .iter()
                    .map(|alias| format!("{alias}.{member}"))
                    .collect()
            })
            .unwrap_or_else(|| vec![name.to_string()])
    }

    /// A dynamic import callback sees the namespace aliases proved for its own parameter.
    pub(super) fn follow_dynamic_import_callback(
        &mut self,
        expr: &Expression<'a>,
        callback: &resolve::JsDynamicImportCallback,
    ) {
        let (body, params, process_runtime) = match unparen(expr) {
            Expression::FunctionExpression(function) => {
                let Some(body) = &function.body else {
                    return;
                };
                (
                    body.as_ref(),
                    function.params.as_ref(),
                    function_process_scope(body, &function.params).unwrap_or(self.process_runtime),
                )
            }
            Expression::ArrowFunctionExpression(function) => (
                function.body.as_ref(),
                function.params.as_ref(),
                function_process_scope(&function.body, &function.params)
                    .unwrap_or(self.process_runtime),
            ),
            _ => return,
        };
        let previous = self
            .dynamic_namespaces
            .insert(callback.parameter.clone(), callback.aliases.clone());
        let previous_chained = std::mem::replace(
            &mut self.dynamic_chained_calls,
            callback.chained_calls.clone(),
        );
        self.visit_callback_body(body, params, &[], true, process_runtime);
        self.dynamic_chained_calls = previous_chained;
        match previous {
            Some(value) => {
                self.dynamic_namespaces
                    .insert(callback.parameter.clone(), value);
            }
            None => {
                self.dynamic_namespaces.remove(&callback.parameter);
            }
        }
    }

    /// Follow inline functions nested in a call argument, including object
    /// property values and array elements (`{ task: () => ... }`).
    pub(super) fn follow_callback_expr(
        &mut self,
        expr: &Expression<'a>,
        proven: &[Option<ResourceExpr>],
    ) {
        match unparen(expr) {
            Expression::FunctionExpression(f) => {
                if let Some(body) = &f.body {
                    let process_runtime =
                        function_process_scope(body, &f.params).unwrap_or(self.process_runtime);
                    self.visit_callback_body(body, &f.params, proven, true, process_runtime);
                }
            }
            Expression::ArrowFunctionExpression(a) => {
                let process_runtime =
                    function_process_scope(&a.body, &a.params).unwrap_or(self.process_runtime);
                self.visit_callback_body(&a.body, &a.params, proven, true, process_runtime);
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    if let oxc_ast::ast::ObjectPropertyKind::ObjectProperty(p) = prop {
                        self.follow_callback_expr(&p.value, &[]);
                    }
                }
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    if let Some(e) = el.as_expression() {
                        self.follow_callback_expr(e, &[]);
                    }
                }
            }
            _ => {}
        }
    }

    /// Record callable arguments for composition and queue their lexical bodies for expansion.
    pub(super) fn callback_fn_args(&self, call: &CallExpression<'a>) -> Vec<ValueArgument> {
        let mut out = Vec::new();
        for (index, argument) in call.arguments.iter().enumerate() {
            let Some(expr) = argument.as_expression() else {
                continue;
            };
            let invocations = if index == 0 {
                self.callback_invocations(call)
            } else {
                vec![Vec::new()]
            };
            self.collect_callback_args(expr, None, index, &invocations, &mut out);
        }
        out
    }

    /// The argument lists `call` proves for its first argument's callback,
    /// one per invocation: a timer's extra arguments (`setTimeout(cb, ms,
    /// ...args)`) or each element of a fixed array (`roots.forEach(cb)`).
    /// Any other call proves one invocation with no arguments.
    pub(super) fn callback_invocations(
        &self,
        call: &CallExpression<'a>,
    ) -> Vec<Vec<Option<ResourceExpr>>> {
        match unparen(&call.callee) {
            Expression::Identifier(callee)
                if !self
                    .bindings
                    .reference_bindings
                    .contains_key(&callee.span.start)
                    && !self.bindings.declared.contains(callee.name.as_str()) =>
            {
                let first = match callee.name.as_str() {
                    "setTimeout" | "setInterval" => 2,
                    "setImmediate" => 1,
                    _ => return vec![Vec::new()],
                };
                vec![
                    call.arguments
                        .iter()
                        .skip(first)
                        .map(|argument| self.proven_callback_resource(argument.as_expression()?))
                        .collect(),
                ]
            }
            Expression::StaticMemberExpression(member) => {
                let Expression::Identifier(receiver) = unparen(&member.object) else {
                    return vec![Vec::new()];
                };
                let elements = self
                    .bindings
                    .fixed_arrays
                    .get(&receiver.span.start)
                    .and_then(|binding| self.array_elements.get(binding));
                match elements {
                    Some(elements)
                        if !elements.is_empty() && elements.len() <= MAX_CALLBACK_EXPANSIONS =>
                    {
                        elements
                            .iter()
                            .map(|element| vec![element.clone()])
                            .collect()
                    }
                    _ => vec![Vec::new()],
                }
            }
            _ => vec![Vec::new()],
        }
    }

    /// Resolve callback arguments in the caller's parameter environment.
    pub(super) fn proven_callback_resource(&self, expr: &Expression<'a>) -> Option<ResourceExpr> {
        let resource = resolve::js_fs_resource(expr, None, None, &self.param_env, self.bindings);
        (!matches!(resource, ResourceExpr::Unresolved { .. })).then_some(resource)
    }

    /// The function body span a reference's own symbol binds to.
    fn reference_function(&self, id: &oxc_ast::ast::IdentifierReference<'a>) -> Option<(u32, u32)> {
        match self.bindings.reference_bindings.get(&id.span.start) {
            Some(CalleeBinding::Function(span)) => Some(*span),
            _ => None,
        }
    }

    /// The summarized function whose body has `span`.
    fn function_name(&self, span: (u32, u32)) -> Option<String> {
        self.known_bodies.iter().find_map(|(name, bodies)| {
            bodies
                .iter()
                .any(|body| (body.body.span.start, body.body.span.end) == span)
                .then(|| name.clone())
        })
    }

    fn collect_callback_args(
        &self,
        expr: &Expression<'a>,
        name: Option<String>,
        index: usize,
        invocations: &[Vec<Option<ResourceExpr>>],
        out: &mut Vec<ValueArgument>,
    ) {
        if let Expression::Identifier(id) = unparen(expr) {
            let object = id.name.as_str();
            let mut properties: Vec<_> = self
                .callable_attrs
                .iter()
                .filter(|((base, _), _)| base == object)
                .collect();
            if !properties.is_empty() && self.reference_function(id).is_none() {
                properties.sort_by(|((_, left), _), ((_, right), _)| left.cmp(right));
                for ((_, property), function) in properties {
                    self.callback_sites.borrow_mut().push(CallbackSite {
                        callable: function.clone(),
                        proven: Vec::new(),
                    });
                    out.push(ValueArgument {
                        name: Some(property.clone()),
                        index,
                        value: SemanticValue::callable(function.name.clone()),
                    });
                }
                return;
            }
        }
        if let Some(function) = self.callable_ref(expr) {
            self.callback_sites
                .borrow_mut()
                .extend(invocations.iter().map(|proven| CallbackSite {
                    callable: function.clone(),
                    proven: proven.clone(),
                }));
            out.push(ValueArgument {
                name,
                index,
                value: SemanticValue::callable(function.name),
            });
            return;
        }
        match unparen(expr) {
            Expression::ObjectExpression(object) => {
                for property in &object.properties {
                    match property {
                        oxc_ast::ast::ObjectPropertyKind::ObjectProperty(property) => {
                            let Some(key) = property.key.static_name() else {
                                continue;
                            };
                            self.collect_callback_args(
                                &property.value,
                                Some(key.to_string()),
                                index,
                                &[Vec::new()],
                                out,
                            );
                        }
                        oxc_ast::ast::ObjectPropertyKind::SpreadProperty(spread) => {
                            self.collect_callback_args(
                                &spread.argument,
                                name.clone(),
                                index,
                                &[Vec::new()],
                                out,
                            );
                        }
                    }
                }
            }
            Expression::ArrayExpression(array) => {
                for (element_index, element) in array.elements.iter().enumerate() {
                    if let Some(value) = element.as_expression() {
                        self.collect_callback_args(
                            value,
                            Some(element_index.to_string()),
                            index,
                            &[Vec::new()],
                            out,
                        );
                    }
                }
            }
            Expression::AwaitExpression(awaited) => {
                self.collect_callback_args(&awaited.argument, name, index, invocations, out)
            }
            _ => {}
        }
    }

    /// A local function reference carries its own lexical body span when known.
    pub(super) fn callable_ref(&self, expr: &Expression<'a>) -> Option<CallableRef> {
        let named = |name: String| CallableRef {
            name,
            span: None,
            rebound: false,
        };
        match unparen(expr) {
            // The function this reference's own symbol binds to, through
            // any `const alias = name`.
            Expression::Identifier(id) => {
                let span = self.reference_function(id);
                Some(CallableRef {
                    name: span
                        .and_then(|span| self.function_name(span))
                        .unwrap_or_else(|| id.name.as_str().to_string()),
                    span,
                    rebound: matches!(
                        self.bindings.reference_bindings.get(&id.span.start),
                        Some(CalleeBinding::Rebound)
                    ),
                })
            }
            Expression::StaticMemberExpression(member) => {
                let Expression::Identifier(object) = unparen(&member.object) else {
                    return None;
                };
                let object_name = object.name.as_str();
                let property = member.property.name.as_str();
                if let Some(function) = self
                    .callable_attrs
                    .get(&(object_name.to_string(), property.to_string()))
                {
                    return Some(function.clone());
                }
                if let Some(producer) = self.returned_objects.get(object_name) {
                    let function = format!("{producer}.{property}");
                    if self.returned_methods.contains(&function) {
                        return Some(named(function));
                    }
                }
                let SemanticValueKind::Object(crate::ObjectValue {
                    identity: ObjectIdentity::Class { name, .. },
                    ..
                }) = &self.instance_vars.get(object_name)?.kind
                else {
                    return None;
                };
                Some(named(format!("{name}.{property}")))
            }
            Expression::AwaitExpression(awaited) => self.callable_ref(&awaited.argument),
            _ => None,
        }
    }

    /// Object spread copies the callable identities already tracked for its source.
    pub(super) fn track_callable_properties(&mut self, target: &str, expr: &Expression<'a>) {
        match unparen(expr) {
            Expression::ObjectExpression(object) => {
                for property in &object.properties {
                    match property {
                        oxc_ast::ast::ObjectPropertyKind::ObjectProperty(property) => {
                            let Some(key) = property.key.static_name() else {
                                continue;
                            };
                            if let Some(function) = self.callable_ref(&property.value) {
                                self.callable_attrs
                                    .insert((target.to_string(), key.to_string()), function);
                            }
                        }
                        oxc_ast::ast::ObjectPropertyKind::SpreadProperty(spread) => {
                            let Expression::Identifier(source) = unparen(&spread.argument) else {
                                continue;
                            };
                            let source = source.name.as_str();
                            let copied: Vec<_> = self
                                .callable_attrs
                                .iter()
                                .filter(|((object, _), _)| object == source)
                                .map(|((_, property), function)| {
                                    ((target.to_string(), property.clone()), function.clone())
                                })
                                .collect();
                            self.callable_attrs.extend(copied);
                        }
                    }
                }
            }
            Expression::AwaitExpression(awaited) => {
                self.track_callable_properties(target, &awaited.argument)
            }
            _ => {}
        }
    }

    /// Walk local function/arrow bodies that a call in this scope passed as a
    /// callback, under the current instance typing, so `const task = () =>
    /// shell.exec(); show({ task })` sees `shell` as the constructed class.
    pub(super) fn flush_callbacks(&mut self) {
        loop {
            let sites: Vec<CallbackSite> =
                self.callback_sites.borrow()[self.flushed_sites..].to_vec();
            if sites.is_empty() {
                break;
            }
            self.flushed_sites += sites.len();
            for site in sites {
                let CallableRef {
                    name,
                    span,
                    rebound,
                } = site.callable;
                if rebound {
                    self.push_dynamic_callback(name);
                    continue;
                }
                let Some(bodies) = self.known_bodies.get(&name) else {
                    continue;
                };
                // Only the body the callback's reference binds to runs; a
                // namesake elsewhere in the module is never a stand-in.
                let function = span.and_then(|span| {
                    bodies
                        .iter()
                        .find(|body| (body.body.span.start, body.body.span.end) == span)
                        .copied()
                });
                let Some((function, span)) = function.zip(span) else {
                    self.push_dynamic_callback(name);
                    continue;
                };
                // Each distinct set of proven arguments is its own expansion;
                // past a small cap the callee is left to composition.
                let key = format!("{span:?}{:?}", site.proven);
                if self.expanded_callbacks.contains(&key) {
                    continue;
                }
                let prefix = format!("{span:?}");
                if self
                    .expanded_callbacks
                    .iter()
                    .filter(|seen| seen.starts_with(&prefix))
                    .count()
                    >= MAX_CALLBACK_EXPANSIONS
                {
                    self.push_dynamic_callback(name);
                    continue;
                }
                self.expanded_callbacks.insert(key);
                let nested = self
                    .body_span
                    .is_none_or(|outer| outer.0 <= span.0 && span.1 <= outer.1);
                let process_runtime = function
                    .process_scope
                    .unwrap_or_else(|| self.bindings.process_runtime());
                self.visit_callback_body(
                    function.body,
                    function.formals,
                    &site.proven,
                    nested,
                    process_runtime,
                );
            }
        }
    }

    fn push_dynamic_callback(&mut self, callee: String) {
        self.calls.push(CallEdge {
            callee,
            dynamic_target: true,
            ..Default::default()
        });
    }

    /// Walk a callback body in its own frame. Its formals see only the
    /// arguments the call site proved (`proven`, by position) and are
    /// otherwise unknown; a body declared outside the function being
    /// summarized (`nested == false`) sees none of that function's locals.
    fn visit_callback_body(
        &mut self,
        body: &FunctionBody<'a>,
        formals: &FormalParameters<'a>,
        proven: &[Option<ResourceExpr>],
        nested: bool,
        process_runtime: bool,
    ) {
        self.callback_visits += 1;
        let saved_env = self.param_env.clone();
        let saved_parameters = self.parameters.clone();
        let saved_sources = self.source_literals.clone();
        let saved_objects = self.object_literal_vars.clone();
        let saved_attrs = self.callable_attrs.clone();
        let saved_instances = self.instance_vars.clone();
        if !nested {
            self.param_env = JsResourceBindings::new();
            self.parameters.clear();
            self.source_literals = self.bindings.source_literals.clone();
            self.object_literal_vars = self.bindings.object_literal_vars.clone();
            self.callable_attrs.clear();
            self.instance_vars.clear();
        }
        for name in param_binding_names(formals) {
            self.param_env.remove(&name);
            self.parameters.remove(&name);
            self.source_literals.remove(&name);
            self.object_literal_vars.remove(&name);
            self.callable_attrs.retain(|(object, _), _| object != &name);
            self.instance_vars.remove(&name);
        }
        for (formal, value) in formals.items.iter().zip(proven) {
            if let (BindingPattern::BindingIdentifier(name), Some(value)) = (&formal.pattern, value)
            {
                self.param_env
                    .insert(name.name.as_str().to_string(), value.clone());
            }
        }
        let in_callback = std::mem::replace(&mut self.in_callback, true);
        let saved = self.process_runtime;
        self.process_runtime = process_runtime;
        for stmt in &body.statements {
            self.visit_statement(stmt);
        }
        self.process_runtime = saved;
        self.in_callback = in_callback;
        self.param_env = saved_env;
        self.parameters = saved_parameters;
        self.source_literals = saved_sources;
        self.object_literal_vars = saved_objects;
        self.callable_attrs = saved_attrs;
        self.instance_vars = saved_instances;
    }
}
