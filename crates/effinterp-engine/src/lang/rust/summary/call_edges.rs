mod receiver_types;

use std::collections::{BTreeMap, HashMap, HashSet};

use syn::spanned::Spanned;
use syn::{Block, Expr, Item, Local, Stmt};

use crate::control_flow::Span;
use crate::lang::frontend::MAX_WALK_DEPTH;
use crate::module_summary::{CallEdge, ImportBinding, call_results};
use crate::nesting_budget::{NestingBudget, NestingFrame};
use crate::{ObjectIdentity, SemanticValue, merge_arguments, positional_arguments};

use super::super::call_resolution::dispatch_types::PEEL_METHODS;
use super::super::call_resolution::{
    RustFunction, RustFunctions, RustUseResolver, is_effectless_rust_call,
};
use super::super::control;
use super::super::deferred_calls::{
    RustClosure, bound_future, closure_def, future_eager_arguments, future_name,
};
use super::super::model::{
    self, arg_resource, command_receiver, is_known_api, open_options_mode, polls_future_argument,
};
use super::super::syntax::{
    block_exprs, chain_base_ident, child_exprs, closure_expr, pat_ident, path_segments,
};
use super::super::value_facts::{
    RustValueFacts, cross_file_value_call_key, expr_key, is_unresolved_value,
    match_preserves_scrutinee, span_key, value_facts_or_default,
};
use super::super::{MAX_CALL_DEPTH, over_budget};
use receiver_types::{
    RUST_PRELUDE_TYPES, RustCallReceiverTypes, rust_object_arguments, rust_receiver_identity,
};

/// The call edges a Rust call-edge walk collected.
pub(super) struct RustCollectedCallEdges {
    pub(super) edges: Vec<CallEdge>,
    /// Binds single-edge calls to control flow.
    pub(super) sites: BTreeMap<Span, u32>,
    /// The nesting budget had no room for a frame, so some calls are unread.
    pub(super) nesting_stopped: bool,
}

/// Collect cross-file call edges through same-file helpers. The site map binds
/// single-edge calls to control flow, and qualified calls can add synthetic imports.
pub(super) fn collect_rust_function_call_edges<'a>(
    f: &RustFunction<'a>,
    fns: &'a RustFunctions<'a>,
    value_facts: &'a HashMap<String, RustValueFacts>,
    name: &str,
    synthetic_imports: &mut Vec<ImportBinding>,
    nesting: &NestingBudget,
) -> RustCollectedCallEdges {
    let mut edges = Vec::new();
    let mut sites = BTreeMap::new();
    let nesting_stopped;
    {
        let _walk = crate::limits::summary_walk();
        let mut nodes = 0u64;
        let mut collector = RustCallEdgeCollector {
            uses: &f.uses,
            fns,
            out: &mut edges,
            sites: &mut sites,
            synthetic_imports,
            nodes: &mut nodes,
            visited: HashSet::new(),
            value_facts: value_facts_or_default(value_facts, name),
            all_value_facts: value_facts,
            nesting,
            nesting_stopped: false,
        };
        let mut scope = RustCallEdgeScope::for_fn(f, &f.uses);
        collector.walk_block(f.body, &mut scope);
        nesting_stopped = collector.nesting_stopped;
    }
    RustCollectedCallEdges {
        edges,
        sites,
        nesting_stopped,
    }
}

/// Collect module call edges from `main`, then from static and const
/// initializers, sharing the walk budget and visited set across those roots.
pub(super) fn collect_rust_module_call_edges<'a>(
    file: &syn::File,
    uses: &'a RustUseResolver,
    fns: &'a RustFunctions<'a>,
    value_facts: &'a HashMap<String, RustValueFacts>,
    synthetic_imports: &mut Vec<ImportBinding>,
    nesting: &NestingBudget,
) -> RustCollectedCallEdges {
    let mut module_calls = Vec::new();
    let mut module_sites = BTreeMap::new();
    let nesting_stopped;
    {
        let _walk = crate::limits::summary_walk();
        let mut nodes = 0u64;
        let mut collector = RustCallEdgeCollector {
            uses: fns.get("main").map(|main| &main.uses).unwrap_or(uses),
            fns,
            out: &mut module_calls,
            sites: &mut module_sites,
            synthetic_imports,
            nodes: &mut nodes,
            visited: HashSet::new(),
            value_facts: value_facts_or_default(value_facts, "main"),
            all_value_facts: value_facts,
            nesting,
            nesting_stopped: false,
        };
        if let Some(main) = fns.get("main") {
            let mut scope = RustCallEdgeScope::for_fn(main, &main.uses);
            collector.walk_block(main.body, &mut scope);
        }
        collector.uses = uses;
        for item in &file.items {
            let init = match item {
                Item::Static(s) => &s.expr,
                Item::Const(c) => &c.expr,
                _ => continue,
            };
            let mut scope = RustCallEdgeScope::default();
            collector.walk_expr(init, &mut scope, None);
        }
        nesting_stopped = collector.nesting_stopped;
    }
    RustCollectedCallEdges {
        edges: module_calls,
        sites: module_sites,
        nesting_stopped,
    }
}

/// The bindings that the Rust call-edge walk carries through a function.
#[derive(Clone, Default)]
struct RustCallEdgeScope {
    receivers: RustCallReceiverTypes,
    closures: HashMap<String, RustClosure>,
    futures: HashMap<String, Expr>,
    future_edges: HashMap<String, usize>,
}

impl RustCallEdgeScope {
    fn for_fn(f: &RustFunction, uses: &RustUseResolver) -> Self {
        Self {
            receivers: RustCallReceiverTypes::for_fn(f, uses),
            closures: HashMap::new(),
            futures: HashMap::new(),
            future_edges: HashMap::new(),
        }
    }
}

/// Collects a function's outgoing call edges: cross-file function calls,
/// `Type::method` static calls, and method calls with their receiver typing —
/// the substrate the repo layer dispatches at composition time. A same-file
/// bare call does not add an edge (its in-file effects are already inlined
/// into the summary), but its body IS walked so a cross-file call reached only
/// THROUGH a local helper still surfaces on the calling function's edge set.
struct RustCallEdgeCollector<'a, 'b> {
    uses: &'a RustUseResolver,
    fns: &'a RustFunctions<'a>,
    out: &'b mut Vec<CallEdge>,
    sites: &'b mut BTreeMap<crate::control_flow::Span, u32>,
    synthetic_imports: &'b mut Vec<ImportBinding>,
    nodes: &'b mut u64,
    visited: HashSet<String>,
    value_facts: &'a RustValueFacts,
    all_value_facts: &'a HashMap<String, RustValueFacts>,
    /// The budget of the analysis or extraction this walk runs in.
    nesting: &'b NestingBudget,
    nesting_stopped: bool,
}

impl RustCallEdgeCollector<'_, '_> {
    fn walk_block(&mut self, block: &Block, scope: &mut RustCallEdgeScope) {
        for stmt in &block.stmts {
            if over_budget(self.nodes) {
                return;
            }
            match stmt {
                Stmt::Expr(e, _) => self.walk_expr(e, scope, None),
                Stmt::Local(local @ Local { init: Some(li), .. }) => {
                    let bind = pat_ident(&local.pat);
                    if let Some(name) = &bind {
                        scope.futures.remove(name);
                        scope.future_edges.remove(name);
                        if let Some(closure) = closure_def(&li.expr) {
                            scope.closures.insert(name.clone(), closure);
                            continue;
                        }
                        scope.closures.remove(name);
                        if let Some(future) = bound_future(&li.expr, self.fns, &scope.futures) {
                            for argument in future_eager_arguments(&li.expr, self.fns) {
                                self.walk_expr(argument, scope, None);
                            }
                            scope.futures.insert(name.clone(), future);
                            continue;
                        }
                        scope.receivers.bind_local_receiver_types(
                            name, &local.pat, &li.expr, self.uses, self.fns,
                        );
                    }
                    let edge_start = self.out.len();
                    self.walk_expr(&li.expr, scope, bind.as_deref());
                    if let Some(name) = bind
                        && let Some(offset) = self.out[edge_start..].iter().position(|edge| {
                            edge.result_bindings().any(|(_, binding)| binding == name)
                        })
                    {
                        scope.future_edges.insert(name, edge_start + offset);
                    }
                }
                _ => {}
            }
        }
    }

    fn walk_expr(&mut self, expr: &Expr, scope: &mut RustCallEdgeScope, bind: Option<&str>) {
        self.walk_expr_at(expr, scope, bind, 0, false);
    }

    fn walk_call_arg(&mut self, expr: &Expr, scope: &mut RustCallEdgeScope, polled: bool) {
        match closure_expr(expr) {
            Some(closure) => self.walk_expr(&closure.body, scope, None),
            None => self.walk_expr_at(expr, scope, None, 0, polled),
        }
    }

    fn walk_expr_at(
        &mut self,
        expr: &Expr,
        scope: &mut RustCallEdgeScope,
        bind: Option<&str>,
        depth: u32,
        awaited: bool,
    ) {
        self.walk_expr_at_state(expr, scope, bind, depth, awaited, false);
    }

    fn walk_expr_at_state(
        &mut self,
        expr: &Expr,
        scope: &mut RustCallEdgeScope,
        bind: Option<&str>,
        depth: u32,
        awaited: bool,
        arguments_evaluated: bool,
    ) {
        // Every recursion of this walk (a nested expression, a block, a
        // closure, a same-file helper, a bound future) re-enters here, so
        // each frame holds the shared nesting budget while it is on the stack.
        let nesting = self.nesting;
        let Some(_frame) = nesting.enter(NestingFrame::Walk) else {
            self.nesting_stopped = true;
            return;
        };
        let start = self.out.len();
        self.walk_expr_at_state_inner(expr, scope, bind, depth, awaited, arguments_evaluated);
        let range = expr.span().byte_range();
        let guard = self.uses.guards.at(effinterp_proto::ByteSpan {
            start: range.start as u32,
            end: range.end as u32,
        });
        let single = self.out.len() == start + 1;
        for (offset, edge) in self.out[start..].iter_mut().enumerate() {
            edge.condition =
                effinterp_proto::Condition::compose(edge.condition.iter().chain(guard.iter()));
            if edge.call_site.is_none() {
                if single && matches!(expr, Expr::Call(_) | Expr::MethodCall(_)) {
                    self.sites
                        .insert(control::span(expr), (start + offset) as u32);
                }
                edge.call_site = Some(effinterp_proto::stable_hash(
                    effinterp_proto::CONDITION_SITE_HASH_DOMAIN,
                    &(self.uses.source_id, range.start, range.end),
                ));
            }
        }
    }

    fn walk_expr_at_state_inner(
        &mut self,
        expr: &Expr,
        scope: &mut RustCallEdgeScope,
        bind: Option<&str>,
        depth: u32,
        awaited: bool,
        arguments_evaluated: bool,
    ) {
        if over_budget(self.nodes) || depth >= MAX_WALK_DEPTH {
            return;
        }
        match expr {
            // Wrappers pass the bind through to the underlying call.
            Expr::Try(t) => {
                return self.walk_expr_at_state(
                    &t.expr,
                    scope,
                    bind,
                    depth + 1,
                    awaited,
                    arguments_evaluated,
                );
            }
            Expr::Paren(p) => {
                return self.walk_expr_at_state(
                    &p.expr,
                    scope,
                    bind,
                    depth + 1,
                    awaited,
                    arguments_evaluated,
                );
            }
            Expr::Reference(r) => {
                return self.walk_expr_at_state(
                    &r.expr,
                    scope,
                    bind,
                    depth + 1,
                    awaited,
                    arguments_evaluated,
                );
            }
            Expr::Await(a) => {
                if let Some(name) = future_name(&a.base) {
                    if let Some(future) = scope.futures.get(&name).cloned() {
                        return self.walk_expr_at_state(
                            &future,
                            scope,
                            bind,
                            depth + 1,
                            true,
                            true,
                        );
                    }
                    if let Some(index) = scope.future_edges.get(&name).copied() {
                        let edge = &mut self.out[index];
                        edge.awaited = true;
                        if let Some(binding) = bind {
                            for result in &mut edge.results {
                                if result.index == 0 {
                                    result.binding = Some(binding.to_string());
                                }
                            }
                        }
                        return;
                    }
                }
                return self.walk_expr_at(&a.base, scope, bind, depth + 1, true);
            }
            Expr::Path(_) => {
                if let Some(name) = future_name(expr)
                    && let Some(future) = scope.futures.get(&name).cloned()
                {
                    return self.walk_expr_at_state(&future, scope, bind, depth + 1, awaited, true);
                }
                if awaited
                    && let Some(name) = future_name(expr)
                    && let Some(index) = scope.future_edges.get(&name).copied()
                {
                    let edge = &mut self.out[index];
                    edge.awaited = true;
                    if let Some(binding) = bind {
                        for result in &mut edge.results {
                            if result.index == 0 {
                                result.binding = Some(binding.to_string());
                            }
                        }
                    }
                    return;
                }
            }
            Expr::Async(async_) if awaited => {
                self.walk_block(&async_.block, scope);
                return;
            }
            Expr::Async(_) | Expr::Closure(_) => return,
            Expr::Call(c) => {
                if let Some(segs) = path_segments(&c.func) {
                    self.path_call(c, &segs, scope, bind, awaited);
                    if !arguments_evaluated {
                        let polled = polls_future_argument(expr, self.uses);
                        for a in &c.args {
                            self.walk_call_arg(a, scope, polled);
                        }
                    }
                    return;
                }
            }
            Expr::MethodCall(m) => {
                self.method_call(m, scope, bind, awaited);
                return;
            }
            // Nested blocks (match/if arms) must type their `let` locals so a
            // `let exa = Exa { .. }; exa.run()` inside `Ok(options) => { .. }`
            // still constructs a typed receiver.
            Expr::Block(b) => {
                self.walk_block(&b.block, scope);
                return;
            }
            Expr::Unsafe(u) => {
                self.walk_block(&u.block, scope);
                return;
            }
            Expr::If(i) => {
                self.walk_expr_at(&i.cond, scope, None, depth + 1, false);
                self.walk_block(&i.then_branch, scope);
                if let Some((_, else_e)) = &i.else_branch {
                    self.walk_expr_at(else_e, scope, None, depth + 1, false);
                }
                return;
            }
            Expr::Match(m) => {
                let preserves_scrutinee = match_preserves_scrutinee(m, &self.fns.unit_variants);
                let selected = (!preserves_scrutinee)
                    .then(|| cross_file_value_call_key(expr, self.fns, self.uses))
                    .flatten();
                self.walk_expr_at(
                    &m.expr,
                    scope,
                    preserves_scrutinee.then_some(bind).flatten(),
                    depth + 1,
                    false,
                );
                for arm in &m.arms {
                    let arm_bind = selected
                        .filter(|selected| {
                            cross_file_value_call_key(&arm.body, self.fns, self.uses)
                                == Some(*selected)
                        })
                        .and(bind);
                    self.walk_expr_at(&arm.body, scope, arm_bind, depth + 1, false);
                }
                return;
            }
            // Iterating a typed collection types the loop variable
            // (`for input in inputs` with `inputs: Vec<Input>`).
            Expr::ForLoop(f) => {
                if let Some(var) = pat_ident(&f.pat)
                    && let Some(src) = chain_base_ident(&f.expr)
                    && let Some(t) = scope.receivers.receiver_class_name(&src).cloned()
                {
                    scope.receivers.set_receiver_class_name(var, t);
                }
                self.walk_expr_at(&f.expr, scope, None, depth + 1, false);
                for e in block_exprs(&f.body) {
                    self.walk_expr_at(e, scope, None, depth + 1, false);
                }
                return;
            }
            _ => {}
        }
        for child in child_exprs(expr) {
            self.walk_expr_at_state(child, scope, None, depth + 1, false, arguments_evaluated);
        }
    }

    /// A `path(...)` call: a bare local/cross-file function, a `Type::method`
    /// static call, or a module-qualified function.
    fn path_call(
        &mut self,
        c: &syn::ExprCall,
        segs: &[String],
        scope: &mut RustCallEdgeScope,
        bind: Option<&str>,
        awaited: bool,
    ) {
        let resolved = self.uses.resolve_use_path(segs);
        if is_known_api(&resolved)
            && model::rust_api_has_required_arguments(&resolved, c.args.len())
        {
            return; // modeled effect: already in the summary, never an edge
        }
        let rsegs: Vec<&str> = resolved.split("::").collect();
        if matches!(rsegs[0], "std" | "core" | "alloc") {
            if rsegs
                .iter()
                .all(|s| !s.chars().next().is_some_and(char::is_uppercase))
                || !matches!(
                    crate::external::classify_rust_call(&resolved),
                    Some(crate::external::ExternalCall::Inert)
                )
            {
                let fn_name = (*rsegs.last().unwrap()).to_string();
                self.synthetic_imports.push(ImportBinding {
                    local: fn_name.clone(),
                    module: resolved.clone(),
                    imported: Some(fn_name.clone()),
                });
                self.out.push(CallEdge {
                    callee: fn_name,
                    awaited,
                    ..Default::default()
                });
            }
            return;
        }
        let args: Vec<&Expr> = c.args.iter().collect();
        if segs.len() == 1 && rsegs.len() == 1 {
            let name = &segs[0];
            if let Some(closure) = scope.closures.get(name).cloned() {
                let marker = format!("closure::{name}");
                if self.visited.len() >= MAX_CALL_DEPTH || !self.visited.insert(marker.clone()) {
                    return;
                }
                let mut inner = scope.clone();
                for (param, argument) in closure.params.iter().zip(&c.args) {
                    if let Some(base) = chain_base_ident(argument)
                        && let Some(typ) = scope.receivers.receiver_class_name(&base).cloned()
                    {
                        inner.receivers.set_receiver_class_name(param.clone(), typ);
                    }
                }
                self.walk_expr(&closure.body, &mut inner, bind);
                self.visited.remove(&marker);
            } else if let Some(def) = self.fns.get(name) {
                // Same-file helper: descend so its cross-file edges propagate.
                if (!def.is_async || awaited) && self.visited.insert(name.clone()) {
                    let caller_uses = std::mem::replace(&mut self.uses, &def.uses);
                    let mut inner = RustCallEdgeScope::for_fn(def, &def.uses);
                    let caller_facts = std::mem::replace(
                        &mut self.value_facts,
                        value_facts_or_default(self.all_value_facts, name),
                    );
                    self.walk_block(def.body, &mut inner);
                    self.value_facts = caller_facts;
                    self.uses = caller_uses;
                }
            } else if !is_effectless_rust_call(name) && !RUST_PRELUDE_TYPES.contains(&name.as_str())
            {
                let result = self.value_facts.expressions.get(&span_key(c)).cloned();
                self.edge(name.clone(), &args, None, scope, bind, awaited, result);
            }
            return;
        }
        // The first uppercase segment splits the path into module / type.
        let type_pos = rsegs
            .iter()
            .position(|s| s.chars().next().is_some_and(char::is_uppercase));
        match type_pos {
            Some(p) if p + 1 == rsegs.len() - 1 => {
                let method = rsegs[p + 1];
                if method.chars().next().is_some_and(char::is_uppercase) {
                    return; // `Enum::Variant(..)`: a value constructor, inert
                }
                // Prefer the call-site type ident so `use theme::Options as
                // ThemeOptions; ThemeOptions::deduce()` stays ThemeOptions
                // and does not collide with a same-named local `Options`.
                let type_name = if rsegs[p] == "Self" || segs.iter().any(|s| s == "Self") {
                    match &scope.receivers.impl_type {
                        Some(t) => t.clone(),
                        None => return,
                    }
                } else if let Some(local) = segs
                    .iter()
                    .rev()
                    .nth(1)
                    .filter(|s| s.chars().next().is_some_and(char::is_uppercase))
                {
                    local.clone()
                } else {
                    rsegs[p].to_string()
                };
                // An unbound prelude type (`String::new`) is std, not repo.
                if p == 0 && resolved == segs.join("::") && RUST_PRELUDE_TYPES.contains(&rsegs[0]) {
                    return;
                }
                if p > 0 && !self.uses.is_imported(&type_name) {
                    self.synthetic_imports.push(ImportBinding {
                        local: type_name.clone(),
                        module: rsegs[..=p].join("::"),
                        imported: Some(rsegs[p].to_string()),
                    });
                }
                self.edge(
                    format!("{type_name}.{method}"),
                    &args,
                    None,
                    scope,
                    bind,
                    awaited,
                    self.value_facts.expressions.get(&span_key(c)).cloned(),
                );
            }
            Some(_) => {} // deeper nested type path: not resolvable
            None => {
                // All-lowercase module path (`crate::util::wipe`,
                // `pager::get_pager`): record the bare function name and
                // add a synthetic import with the whole path.
                let fn_name = (*rsegs.last().unwrap()).to_string();
                self.synthetic_imports.push(ImportBinding {
                    local: fn_name.clone(),
                    module: resolved.clone(),
                    imported: Some(fn_name.clone()),
                });
                self.edge(
                    fn_name,
                    &args,
                    None,
                    scope,
                    bind,
                    awaited,
                    self.value_facts.expressions.get(&span_key(c)).cloned(),
                );
            }
        }
    }

    /// A `recv.method(...)` call: typed receivers dispatch at composition time;
    /// modeled builder chains (Command spawns, OpenOptions opens) and pure
    /// adapters record nothing.
    fn method_call(
        &mut self,
        m: &syn::ExprMethodCall,
        scope: &mut RustCallEdgeScope,
        bind: Option<&str>,
        awaited: bool,
    ) {
        let method = m.method.to_string();
        let effect_chain =
            (matches!(
                method.as_str(),
                "arg"
                    | "args"
                    | "env"
                    | "envs"
                    | "env_clear"
                    | "current_dir"
                    | "stdin"
                    | "stdout"
                    | "stderr"
                    | "spawn"
                    | "output"
                    | "status"
            ) && command_receiver(&m.receiver, self.uses, &scope.receivers.command_receivers))
                || (method == "open" && open_options_mode(&m.receiver, self.uses).is_some());
        // A closure argument on a typed chain base carries the base's element
        // type into the closure's single parameter (`preprocessors.iter()
        // .try_for_each(|p| ...)`, `config.and_then(|config| ...)`).
        if let Some(base) = chain_base_ident(&m.receiver)
            && let Some(t) = scope.receivers.receiver_class_name(&base).cloned()
        {
            for a in &m.args {
                if let Expr::Closure(cl) = a
                    && cl.inputs.len() == 1
                    && let Some(p) = pat_ident(&cl.inputs[0])
                {
                    scope.receivers.set_receiver_class_name(p, t.clone());
                }
            }
        }
        let pass_through = PEEL_METHODS.contains(&method.as_str());
        if !effect_chain {
            let args: Vec<&Expr> = m.args.iter().collect();
            let recv = rust_receiver_identity(&m.receiver, &scope.receivers, self.uses, self.fns);
            match recv {
                Some((label, instance)) => {
                    self.edge(
                        format!("{label}.{method}"),
                        &args,
                        Some(instance),
                        scope,
                        bind,
                        awaited,
                        self.value_facts.expressions.get(&span_key(m)).cloned(),
                    );
                }
                None => {
                    // Retain the unresolved edge for an explicit boundary;
                    // its unknown receiver cannot activate a dispatch target.
                    self.edge(
                        format!("?.{method}"),
                        &args,
                        Some(SemanticValue::object(ObjectIdentity::Local {
                            name: "?".to_string(),
                            fallback: None,
                        })),
                        scope,
                        bind,
                        awaited,
                        self.value_facts.expressions.get(&span_key(m)).cloned(),
                    );
                }
            }
        }
        self.walk_expr(&m.receiver, scope, pass_through.then_some(bind).flatten());
        for a in &m.args {
            self.walk_call_arg(a, scope, false);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn edge(
        &mut self,
        callee: String,
        args: &[&Expr],
        receiver: Option<SemanticValue>,
        scope: &RustCallEdgeScope,
        bind: Option<&str>,
        awaited: bool,
        result: Option<SemanticValue>,
    ) {
        let arg_exprs: Vec<_> = args
            .iter()
            .map(|argument| {
                let resource = SemanticValue::from(arg_resource(argument, &scope.receivers.params));
                if is_unresolved_value(&resource) {
                    self.value_facts
                        .expressions
                        .get(&expr_key(argument))
                        .cloned()
                        .unwrap_or(resource)
                } else {
                    resource
                }
            })
            .collect();
        let mut arguments = positional_arguments(arg_exprs);
        let objects = rust_object_arguments(args, &scope.receivers, self.uses, self.fns)
            .into_iter()
            .filter(|object| {
                arguments
                    .iter()
                    .find(|argument| argument.index == object.index && argument.name == object.name)
                    .is_none_or(|argument| is_unresolved_value(&argument.value))
            })
            .collect();
        merge_arguments(&mut arguments, objects);
        let mut results = call_results(
            bind.map(|value| vec![(0, value.to_string())])
                .unwrap_or_default(),
            None,
            None,
        );
        if let Some(result) = result.filter(|value| !is_unresolved_value(value))
            && let Some(first) = results.first_mut()
        {
            first.value = result;
        }
        self.out.push(CallEdge {
            callee,
            arguments,
            awaited,
            receiver,
            results,
            ..Default::default()
        });
    }
}
