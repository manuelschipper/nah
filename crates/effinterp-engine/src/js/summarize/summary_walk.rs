mod call_edges;
mod callbacks;
mod instance_flow;
mod modeled_effects;

use std::collections::{HashMap, HashSet};

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, Effect,
    ResourceExpr,
};
use oxc_ast::ast::{
    Argument, AssignmentTarget, BindingPattern, CallExpression, Expression, FormalParameters,
    FunctionBody, ImportExpression, NewExpression, Program, Statement, StaticMemberExpression,
    UnaryExpression, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use self::callbacks::{CallableRef, CallbackSite};
use self::instance_flow::{infer_returns_instances, new_class_name};
use super::function_definitions::{JsFunctionDefinition, KnownBodies};
use crate::control_flow::{
    ControlCaps, ControlExit, ControlFact, ControlFlow, ControlStack, SiteFacts,
};
use crate::js::bindings::{Bindings, function_local_binding_names};
use crate::js::expression_values::{cooked_template_string, unparen};
use crate::js::literal_members::literal_property_name;
use crate::js::model::has_js_call_model;
use crate::js::model::object_literals::{JsObjectLiteralBindings, js_object_literal};
use crate::js::model::quiet_calls::{is_inert_callee, is_inert_module_call};
use crate::js::model::runtime_bindings::js_callee_base_name;
use crate::js::module_load::JsLoaderUse;
use crate::js::resolve::{self, JsResourceBindings};
use crate::js::{JS_DOMAINS, MAX_WALK_DEPTH, is_node_builtin_module};
use crate::module_summary::{CallEdge, CallResult, FunctionEntry};
use crate::resource_transfer::TransferBinding;
use crate::summary::Summary;
use crate::{
    ObjectIdentity, SemanticValue, SemanticValueKind, TypeRef, ValueOrigin, positional_arguments,
};

// ControlStack matches source allocations, so every capture uses this stable key.
static CAPTURE_SOURCE: &str = "js-summary";

fn summary_control(build: impl FnOnce(&mut crate::control_flow::ControlGraph)) -> ControlStack {
    let mut control = ControlStack::default();
    let limits = crate::AnalysisLimits::default();
    control.enter(
        CAPTURE_SOURCE,
        true,
        Default::default(),
        0,
        0,
        None,
        ControlCaps {
            nodes: limits.max_causal_nodes,
            work: limits.max_causal_pairs,
        },
        build,
    );
    control
}

/// The module body walk skips function definitions and carries only budget
/// boundaries into the summary.
pub(super) fn summarize_js_module_body<'a>(
    program: &'a Program<'a>,
    bound: &HashMap<String, u32>,
    bindings: &Bindings,
    known_bodies: &KnownBodies<'a>,
    file: &str,
) -> (
    Vec<CallEdge>,
    Vec<effinterp_proto::Effect>,
    Vec<TransferBinding>,
    ControlFlow,
    Vec<Boundary>,
) {
    let _walk = crate::limits::summary_walk();
    let returned_methods = HashSet::new();
    let mut v = JsSummaryVisitor {
        control: summary_control(|graph| {
            crate::js::control::build_program(graph, program, &bindings.readonly_writes)
        }),
        bindings,
        param_env: JsResourceBindings::new(),
        object_literal_vars: JsObjectLiteralBindings::new(),
        source_literals: HashMap::new(),
        effects: Vec::new(),
        transfers: Vec::new(),
        boundaries: Vec::new(),
        calls: Vec::new(),
        instance_vars: HashMap::new(),
        instance_attrs: HashMap::new(),
        callable_attrs: HashMap::new(),
        returned_objects: HashMap::new(),
        pending_binds: None,
        stable_module_bindings: Some(bound),
        body_span: None,
        parameters: HashSet::new(),
        local_names: bindings.declared.clone(),
        known_bodies,
        returned_methods: &returned_methods,
        callback_sites: Default::default(),
        flushed_sites: 0,
        expanded_callbacks: HashSet::new(),
        array_elements: HashMap::new(),
        in_callback: false,
        callback_visits: 0,
        dynamic_namespaces: HashMap::new(),
        dynamic_chained_calls: HashSet::new(),
        nodes: 0,
        saturated: false,
        walk_depth: 0,
        depth_stopped: false,
        process_runtime: bindings.process_runtime(),
        unsupported_process_receiver_reported: false,
        fact_file: file.to_string(),
        fact_function: String::new(),
        site_ordinal: 0,
        site_origins: HashMap::new(),
        _marker: std::marker::PhantomData,
    };
    for stmt in &program.body {
        if let Some((span, module)) = crate::js::module_load::static_load(stmt) {
            let mut facts = SiteFacts::known(Vec::new());
            if !is_node_builtin_module(module) {
                facts.exit = Some(ControlExit::Import {
                    module: module.to_string(),
                });
            }
            v.control
                .register(CAPTURE_SOURCE, true, crate::js::control::span(span), facts);
        }
        v.visit_statement(stmt);
    }
    v.flush_callbacks();
    // Direct module analysis owns this file's model boundaries; from this
    // summary-only graph only budget refusals travel: the walk's own limits
    // and the control graph's.
    let boundary_start = v.boundaries.len();
    let flow = v.finish_control();
    let control_boundaries = v.boundaries.split_off(boundary_start);
    v.boundaries.retain(|boundary| boundary.limit.is_some());
    v.boundaries.extend(control_boundaries);
    (v.calls, v.effects, v.transfers, flow, v.boundaries)
}

/// Keep the lexical body span so a call edge can distinguish same-named functions.
pub(super) fn summarize_js_function<'a>(
    func: &JsFunctionDefinition<'a>,
    bindings: &Bindings,
    consts: &JsResourceBindings,
    known_bodies: &KnownBodies<'a>,
    returned_methods: &HashSet<String>,
    file: &str,
) -> FunctionEntry {
    let mut entry = summarize_js_function_body(
        func.name.clone(),
        func.is_async,
        func.params.clone(),
        func.formal_params,
        func.parameter_type_narrowing.clone(),
        func.body,
        func.process_scope,
        bindings,
        consts,
        known_bodies,
        returned_methods,
        file,
    );
    entry.lexical_span = Some((func.body.span.start, func.body.span.end));
    entry
}

/// A function body keeps its formals symbolic for specialization at a call site.
#[allow(clippy::too_many_arguments)]
pub(super) fn summarize_js_function_body<'a>(
    name: String,
    is_async: bool,
    params: Vec<String>,
    formal_params: &FormalParameters<'a>,
    parameter_type_narrowing: Vec<Vec<String>>,
    body: &FunctionBody<'a>,
    process_scope: Option<bool>,
    bindings: &Bindings,
    consts: &JsResourceBindings,
    known_bodies: &KnownBodies<'a>,
    returned_methods: &HashSet<String>,
    file: &str,
) -> FunctionEntry {
    let _walk = crate::limits::summary_walk();
    // Parameters resolve to symbolic Parameter nodes so a modeled call on a
    // parameter yields a parameterized effect the repository can specialize.
    let param_env: JsResourceBindings = params
        .iter()
        .filter(|p| !p.is_empty())
        .map(|p| (p.clone(), ResourceExpr::Parameter { name: p.clone() }))
        .collect();

    // Return-value inference resolves module constants but keeps parameters
    // symbolic, so `path.join(BASE, t)` becomes `Join[<BASE>, Parameter t]`.
    // A parameter that shadows a constant wins.
    let mut ret_env = consts.clone();
    ret_env.extend(param_env.iter().map(|(k, v)| (k.clone(), v.clone())));
    let returns =
        resolve::infer_js_return_resource(&body.statements, None, None, &ret_env, bindings)
            .map(SemanticValue::from);

    let mut local_names = function_local_binding_names(body);
    local_names.extend(params.iter().filter(|p| !p.is_empty()).cloned());
    let mut object_literal_vars = bindings.object_literal_vars.clone();
    let mut source_literals = bindings.source_literals.clone();
    for name in &local_names {
        object_literal_vars.remove(name);
        source_literals.remove(name);
    }

    let mut v = JsSummaryVisitor {
        bindings,
        param_env,
        control: summary_control(|graph| {
            crate::js::control::build_function(
                graph,
                formal_params,
                body,
                &bindings.readonly_writes,
            )
        }),
        object_literal_vars,
        source_literals,
        effects: Vec::new(),
        transfers: Vec::new(),
        boundaries: Vec::new(),
        calls: Vec::new(),
        instance_vars: HashMap::new(),
        instance_attrs: HashMap::new(),
        callable_attrs: HashMap::new(),
        returned_objects: HashMap::new(),
        pending_binds: None,
        stable_module_bindings: None,
        body_span: Some((body.span.start, body.span.end)),
        parameters: params.iter().filter(|p| !p.is_empty()).cloned().collect(),
        local_names,
        known_bodies,
        returned_methods,
        callback_sites: Default::default(),
        flushed_sites: 0,
        expanded_callbacks: HashSet::new(),
        array_elements: HashMap::new(),
        in_callback: false,
        callback_visits: 0,
        dynamic_namespaces: HashMap::new(),
        dynamic_chained_calls: HashSet::new(),
        nodes: 0,
        saturated: false,
        walk_depth: 0,
        depth_stopped: false,
        process_runtime: process_scope.unwrap_or_else(|| bindings.process_runtime()),
        unsupported_process_receiver_reported: false,
        fact_file: file.to_string(),
        fact_function: name.clone(),
        site_ordinal: 0,
        site_origins: HashMap::new(),
        _marker: std::marker::PhantomData,
    };
    for parameter in &formal_params.items {
        if let Some(initializer) = &parameter.initializer {
            v.visit_expression(initializer);
        }
    }
    // Walk the body statements directly; function visits are no-ops so
    // nested definitions are not descended into (they are separate entries).
    for stmt in &body.statements {
        v.visit_statement(stmt);
    }
    v.flush_callbacks();

    let returns_instances = infer_returns_instances(&body.statements, bindings, &v.instance_vars);
    let control_flow = v.finish_control();

    // The function contributes coverage in whatever domains it touches; a
    // recorded boundary degrades those at apply time.
    let coverage = JS_DOMAINS
        .iter()
        .map(|d| (Domain::new(*d), CoverageLevel::Full))
        .collect();

    FunctionEntry {
        name,
        is_async,
        summary: Summary {
            control_flow,
            params,
            effects: v.effects,
            effect_models: Vec::new(),
            transfers: v.transfers,
            returns,
            boundaries: v.boundaries,
            coverage,
        },
        calls: v.calls,
        parameter_type_narrowing,
        returns_instances,
        ..Default::default()
    }
}

struct JsSummaryVisitor<'v, 'a> {
    control: ControlStack,
    bindings: &'v Bindings,
    param_env: JsResourceBindings,
    object_literal_vars: JsObjectLiteralBindings,
    source_literals: HashMap<String, String>,
    effects: Vec<Effect>,
    /// Transfer pairings among `effects`, by slot.
    transfers: Vec<TransferBinding>,
    boundaries: Vec<Boundary>,
    calls: Vec<CallEdge>,
    /// Local → constructed value (`const shell = new Shell()`).
    instance_vars: HashMap<String, SemanticValue>,
    /// `(obj, prop)` → constructed value (`container.shell = new Shell()`).
    instance_attrs: HashMap<(String, String), SemanticValue>,
    /// Local aliases and collection properties that retain a callable's exact
    /// defining name across rebinding, destructuring, and object spread.
    callable_attrs: HashMap<(String, String), CallableRef>,
    /// Local → producer function for a statically returned object value.
    returned_objects: HashMap<String, String>,
    /// Call currently being recorded, so `const x = foo()` can attach binds.
    pending_binds: Option<Vec<(usize, String)>>,
    /// Module bindings that are never rebound. Only the module execution walk
    /// records constructor calls for singleton resolution.
    stable_module_bindings: Option<&'v HashMap<String, u32>>,
    /// Declared parameters are runtime values supplied by callers. They can
    /// dispatch only when composition binds one to an evidence-backed object.
    parameters: HashSet<String>,
    local_names: HashSet<String>,
    /// Bodies of functions defined in this file, walked when a later call
    /// passes the name as a callback (`const task = () => ...; show({task})`).
    known_bodies: &'v KnownBodies<'a>,
    returned_methods: &'v HashSet<String>,
    /// Each callback passed by name, in the order the walk met it, and how
    /// many of them `flush_callbacks` has handled.
    callback_sites: std::cell::RefCell<Vec<CallbackSite>>,
    flushed_sites: usize,
    /// Each distinct `(body, proven arguments)` expansion of a callback body,
    /// so a callback that passes itself on stops.
    expanded_callbacks: HashSet<String>,
    /// Resolved elements of each fixed array (see `Bindings::fixed_arrays`),
    /// by its binding's span start.
    array_elements: HashMap<u32, Vec<Option<ResourceExpr>>>,
    /// The span of the function body this visitor summarizes; None at module
    /// level. A callback declared inside it sees its bindings.
    body_span: Option<(u32, u32)>,
    in_callback: bool,
    callback_visits: u64,
    dynamic_namespaces: HashMap<String, Vec<String>>,
    dynamic_chained_calls: HashSet<u32>,
    nodes: u64,
    saturated: bool,
    walk_depth: u32,
    /// Whether a node past the walk-depth bound was skipped, which is
    /// reported once.
    depth_stopped: bool,
    process_runtime: bool,
    unsupported_process_receiver_reported: bool,
    fact_file: String,
    fact_function: String,
    site_ordinal: u32,
    site_origins: HashMap<usize, ValueOrigin>,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> Visit<'a> for JsSummaryVisitor<'_, 'a> {
    fn visit_variable_declaration(&mut self, it: &oxc_ast::ast::VariableDeclaration<'a>) {
        if it.kind.is_using() {
            self.record_opaque_boundary("resource disposal or asynchronous cleanup");
        }
        walk::walk_variable_declaration(self, it);
    }

    fn visit_expression(&mut self, it: &Expression<'a>) {
        if !self.enter_walk() {
            return;
        }
        let start = self.effects.len();
        let call_start = self.calls.len();
        let awaited_site = match it {
            Expression::AwaitExpression(awaited) => match unparen(&awaited.argument) {
                Expression::CallExpression(call) => Some(effinterp_proto::stable_hash(
                    effinterp_proto::CONDITION_SITE_HASH_DOMAIN,
                    &(&self.bindings.source_digest, call.span.start, call.span.end),
                )),
                _ => None,
            },
            _ => None,
        };
        walk::walk_expression(self, it);
        let guard = self.bindings.guards.at(effinterp_proto::ByteSpan {
            start: it.span().start,
            end: it.span().end,
        });
        for effect in &mut self.effects[start..] {
            effect.condition =
                effinterp_proto::Condition::compose(effect.condition.iter().chain(guard.iter()));
        }
        for call in &mut self.calls[call_start..] {
            if awaited_site.is_some() && call.call_site == awaited_site {
                call.awaited = true;
            }
            call.condition =
                effinterp_proto::Condition::compose(call.condition.iter().chain(guard.iter()));
            if call.call_site.is_none() {
                call.call_site = Some(effinterp_proto::stable_hash(
                    effinterp_proto::CONDITION_SITE_HASH_DOMAIN,
                    &(&self.bindings.source_digest, it.span().start, it.span().end),
                ));
            }
        }
        self.walk_depth -= 1;
    }

    fn visit_statement(&mut self, it: &Statement<'a>) {
        if !self.enter_walk() {
            return;
        }
        walk::walk_statement(self, it);
        self.walk_depth -= 1;
    }

    // Nested function definitions are separate entries; do not descend.
    fn visit_function(
        &mut self,
        _it: &oxc_ast::ast::Function<'a>,
        _flags: oxc_semantic::ScopeFlags,
    ) {
    }

    fn visit_arrow_function_expression(&mut self, _it: &oxc_ast::ast::ArrowFunctionExpression<'a>) {
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if !self.charge() {
            return;
        }
        let dynamic_callback = self
            .bindings
            .dynamic_imports
            .dynamic_import_callback(it)
            .cloned();
        let effect_start = self.effects.len();
        let call_start = self.calls.len();
        let callbacks = self.callback_visits;
        self.capture_call(it);
        let callee = unparen(&it.callee);
        let resolved = resolve::resolve_js_api_callee(callee, self.bindings);
        let loader_use = self.bindings.loader_uses.get(&(it.span.start, it.span.end));
        let inert = loader_use.is_some()
            || resolved
                .as_ref()
                .is_some_and(|callee| is_inert_module_call(&callee.module, &callee.function, it))
            || ((is_inert_callee(callee) || resolve::is_get_builtin_module(callee))
                && !js_callee_base_name(callee).is_some_and(|name| {
                    self.local_names.contains(name) || self.bindings.declared.contains(name)
                }));
        let direct_delete = resolved
            .as_ref()
            .is_some_and(|callee| callee.module == "fs" && callee.function == "unlinkSync");
        let mut facts = if direct_delete {
            SiteFacts::known(
                (effect_start..self.effects.len())
                    .map(|slot| ControlFact::Effect(slot as u32))
                    .collect(),
            )
        } else if inert
            || resolved
                .as_ref()
                .is_some_and(|callee| has_js_call_model(&callee.module, &callee.function, it))
        {
            SiteFacts::known(Vec::new())
        } else {
            SiteFacts::unknown()
        };
        if self.calls.len() == call_start + 1 {
            facts.facts.push(ControlFact::Call(call_start as u32));
            facts.throw_facts.push(ControlFact::Call(call_start as u32));
            facts.call_return = self.calls[call_start].arguments.iter().all(|argument| {
                matches!(
                    &argument.value.kind,
                    SemanticValueKind::Literal(_) | SemanticValueKind::Parameter(_)
                )
            });
        }
        let bare_require = matches!(callee, Expression::Identifier(name) if name.name == "require");
        if let Some(loader_use) = loader_use
            && !bare_require
        {
            // A load through another loader spelling completes like the
            // `require` call below; building a loader loads nothing.
            facts.exit = match loader_use {
                JsLoaderUse::Builds => facts.exit,
                JsLoaderUse::Loads(Some(module)) if is_node_builtin_module(module) => None,
                JsLoaderUse::Loads(Some(module)) => Some(ControlExit::Import {
                    module: module.clone(),
                }),
                JsLoaderUse::Loads(None) => Some(ControlExit::Unknown),
            };
        } else if bare_require && inert {
            facts.exit = match it.arguments.first() {
                Some(Argument::StringLiteral(source))
                    if is_node_builtin_module(source.value.as_str()) =>
                {
                    None
                }
                Some(Argument::StringLiteral(source)) => Some(ControlExit::Import {
                    module: source.value.to_string(),
                }),
                _ => Some(ControlExit::Unknown),
            };
        }
        walk::walk_call_expression(self, it);
        // An inline function/arrow passed as an argument — including nested
        // in an object/array (`spinner.show({ task: () => shell.exec() })`)
        // — may be invoked by the callee. Named definitions passed by
        // reference are recorded as `fn_args` for composition.
        if let Some(callback) = dynamic_callback {
            if let Some(expr) = it
                .arguments
                .first()
                .and_then(|argument| argument.as_expression())
            {
                self.follow_dynamic_import_callback(expr, &callback);
            }
        } else {
            for (index, arg) in it.arguments.iter().enumerate() {
                if let Some(expr) = arg.as_expression() {
                    let invocations = if index == 0 {
                        self.callback_invocations(it)
                    } else {
                        vec![Vec::new()]
                    };
                    for proven in &invocations {
                        self.follow_callback_expr(expr, proven);
                    }
                }
            }
        }
        if self.callback_visits != callbacks {
            facts.exit = Some(ControlExit::Unknown);
            facts.call_return = false;
        }
        if !self.in_callback {
            self.control.register(
                CAPTURE_SOURCE,
                true,
                crate::js::control::span(it.span),
                facts,
            );
        }
    }

    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        if !self
            .bindings
            .dynamic_imports
            .is_literal_import(it.span.start)
        {
            self.record_opaque_boundary("dynamic import target");
        }
        walk::walk_import_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        let call_start = self.calls.len();
        if resolve::is_js_function_constructor(it)
            && !self
                .bindings
                .dynamic_imports
                .is_transparent_import_constructor(it)
        {
            self.record_opaque_boundary("dynamic code execution (Function)");
        }
        if let Some(binds) = self.pending_binds.take()
            && let Some(class) = new_class_name(it)
        {
            let arguments = positional_arguments(
                it.arguments
                    .iter()
                    .map(|argument| self.call_argument_value(argument)),
            );
            let origin = self.origin_for_node(it);
            self.calls.push(CallEdge {
                callee: class.clone(),
                arguments: arguments.clone(),
                receiver: Some(
                    SemanticValue::object(ObjectIdentity::Class {
                        name: class.clone(),
                        constructor: arguments,
                    })
                    .with_origin(Some(origin.clone())),
                ),
                results: binds
                    .into_iter()
                    .map(|(index, binding)| {
                        CallResult::new(
                            index,
                            Some(binding),
                            Some(origin.clone()),
                            Some(TypeRef::External {
                                path: class.clone(),
                            }),
                        )
                    })
                    .collect(),
                ..Default::default()
            });
        }
        if !self.in_callback && self.calls.len() == call_start + 1 {
            let mut facts = SiteFacts::unknown();
            facts.facts.push(ControlFact::Call(call_start as u32));
            facts.throw_facts.push(ControlFact::Call(call_start as u32));
            facts.call_return = true;
            self.control.register(
                CAPTURE_SOURCE,
                true,
                crate::js::control::span(it.span),
                facts,
            );
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        self.track_binding_initializer(&it.id, it.init.as_ref());
        walk::walk_variable_declarator(self, it);
        if let BindingPattern::BindingIdentifier(id) = &it.id {
            let name = id.name.as_str().to_string();
            self.object_literal_vars.remove(&name);
            self.source_literals.remove(&name);
            if let Some(init) = &it.init {
                if let Some(object) = js_object_literal(init, &self.object_literal_vars) {
                    self.object_literal_vars.insert(name.clone(), object);
                }
                let source = match unparen(init) {
                    Expression::StringLiteral(value) => Some(value.value.as_str().to_string()),
                    Expression::TemplateLiteral(value) if value.expressions.is_empty() => {
                        cooked_template_string(value)
                    }
                    _ => None,
                };
                if let Some(source) = source {
                    self.source_literals.insert(name, source);
                }
            }
        }
        self.pending_binds = None;
    }

    fn visit_assignment_expression(&mut self, it: &oxc_ast::ast::AssignmentExpression<'a>) {
        self.track_assignment_target(&it.left, &it.right);
        walk::walk_assignment_expression(self, it);
        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &it.left {
            self.object_literal_vars.remove(id.name.as_str());
            self.source_literals.remove(id.name.as_str());
        }
        self.pending_binds = None;
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        if self.charge()
            && let Some(name) = resolve::process_env_name(it)
            && !self.bindings.env_write_spans.contains(&it.span.start)
        {
            if self.process_runtime {
                self.env_effect("environment.read", &name, false);
            } else {
                self.unsupported_process_receiver();
            }
        }
        walk::walk_static_member_expression(self, it);
    }

    fn visit_computed_member_expression(
        &mut self,
        it: &oxc_ast::ast::ComputedMemberExpression<'a>,
    ) {
        if self.charge()
            && resolve::is_process_env(&it.object)
            && !self.bindings.env_write_spans.contains(&it.span.start)
        {
            if self.process_runtime {
                self.unknown_env_effect("environment.read", false);
            } else {
                self.unsupported_process_receiver();
            }
        }
        walk::walk_computed_member_expression(self, it);
    }

    fn visit_assignment_target(&mut self, it: &AssignmentTarget<'a>) {
        if let AssignmentTarget::StaticMemberExpression(m) = it
            && let Some(name) = resolve::process_env_name(m)
        {
            if self.process_runtime {
                self.env_effect("environment.write", &name, false);
            } else {
                self.unsupported_process_receiver();
            }
        }
        if let AssignmentTarget::ComputedMemberExpression(m) = it
            && resolve::is_process_env(&m.object)
        {
            if self.process_runtime {
                self.unknown_env_effect("environment.write", false);
            } else {
                self.unsupported_process_receiver();
            }
        }
        walk::walk_assignment_target(self, it);
    }

    fn visit_unary_expression(&mut self, it: &UnaryExpression<'a>) {
        walk::walk_unary_expression(self, it);
        if it.operator.as_str() != "delete" {
            return;
        }
        match unparen(&it.argument) {
            Expression::StaticMemberExpression(member) => {
                if let Some(name) = resolve::process_env_name(member) {
                    if self.process_runtime {
                        self.env_effect("environment.write", &name, true);
                    } else {
                        self.unsupported_process_receiver();
                    }
                }
            }
            Expression::ComputedMemberExpression(member)
                if resolve::is_process_env(&member.object) =>
            {
                if self.process_runtime {
                    if let Some(name) = literal_property_name(&member.expression) {
                        self.env_effect("environment.write", &name, true);
                    } else {
                        self.unknown_env_effect("environment.write", true);
                    }
                } else {
                    self.unsupported_process_receiver();
                }
            }
            _ => {}
        }
    }
}

impl<'a> JsSummaryVisitor<'_, 'a> {
    fn finish_control(&mut self) -> ControlFlow {
        if self.saturated {
            self.control.widen();
        }
        let finished = self.control.leave(0).expect("JavaScript summary frame");
        if let Some(limit) = finished.refused {
            self.boundaries.push(Boundary {
                reason: BoundaryReason::LIMIT_SATURATED,
                class: BoundaryClass::Limit,
                scope: BoundaryScope::Invocation,
                domains: JS_DOMAINS
                    .iter()
                    .map(|domain| Domain::new(*domain))
                    .collect(),
                provenance: Vec::new(),
                limit: Some(limit.to_string()),
                detail: Some("JavaScript summary control flow widened".to_string()),
                callee: None,
                affected_resource: None,
            });
        }
        finished.flow
    }

    fn record_opaque_boundary(&mut self, detail: &str) {
        self.boundaries.push(Boundary {
            reason: BoundaryReason::UNMODELED_DYNAMIC_CODE,
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: JS_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
            provenance: Vec::new(),
            limit: None,
            detail: Some(detail.to_string()),
        });
    }

    /// Enter one Visit frame; false at the walk-depth bound. The node that
    /// would pass the bound is skipped with a boundary and the walk resumes
    /// at its next sibling.
    fn enter_walk(&mut self) -> bool {
        if self.saturated {
            return false;
        }
        if self.walk_depth >= MAX_WALK_DEPTH {
            if std::mem::replace(&mut self.depth_stopped, true) {
                return false;
            }
            self.boundaries.push(Boundary {
                reason: BoundaryReason::PARTIAL_ANALYSIS,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: JS_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
                provenance: Vec::new(),
                limit: Some("max_walk_depth".to_string()),
                detail: Some("js summary walk depth bound reached".to_string()),
            });
            return false;
        }
        self.walk_depth += 1;
        true
    }

    /// Count one node against a fixed budget so an adversarial function body
    /// cannot make extraction unbounded.
    fn charge(&mut self) -> bool {
        if self.saturated {
            return false;
        }
        self.nodes += 1;
        if !crate::limits::summary_step() {
            self.saturated = true;
            self.boundaries.push(Boundary {
                reason: BoundaryReason::LIMIT_SATURATED,
                class: BoundaryClass::Limit,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: JS_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
                provenance: Vec::new(),
                limit: Some("max_js_nodes".to_string()),
                detail: None,
            });
            return false;
        }
        true
    }
}
