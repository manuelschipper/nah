use std::collections::{HashMap, HashSet};

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, CoverageLevel, Domain, Effect, ResourceExpr,
};
use syn::spanned::Spanned;
use syn::{Block, Expr, Local, Stmt};

use crate::control_flow::{ControlCaps, ControlFact, ControlStack, SiteFacts};
use crate::lang::frontend::nesting_budget_stop_boundary;
use crate::nesting_budget::{NESTING_BUDGET_STOP, NestingBudget, NestingFrame};
use crate::resource_transfer::TransferBinding;
use crate::summary::{Summary, bind_positional, substitute_resource_expr};
use crate::word::{Word, WordPart};
use crate::{SemanticValue, substitute_value};

use super::super::call_resolution::{RustFunctions, RustUseResolver};
use super::super::control;
use super::super::deferred_calls::{
    RustClosure, bound_future, closure_def, future_eager_arguments, future_name,
};
use super::super::model::{
    self, CallKind, RustSinkDomain, arg_resource, base_effect, call_argument_resource,
    classify_call, command_effect, command_receiver, command_template_effect, env_effect_struct,
    fs_effect_struct, git_effect_struct, git_resource, is_indirect_call, is_known_api,
    net_addr_effect_struct, net_effect_struct, polls_future_argument, resolve_rust_command_cwd,
    resolve_rust_env_name, resolve_rust_sink, rust_sink_boundary, rust_sink_detail,
    semantic_bindings,
};
use super::super::syntax::{
    call_arg_exprs, child_exprs, closure_expr, pat_ident, path_segments, single_ident,
};
use super::super::value_facts::{RustValueFacts, expr_key, value_facts_or_default};
use super::super::{MAX_CALL_DEPTH, RUST_DOMAINS, over_budget, simple_boundary};

// ControlStack matches source allocations, so every capture uses this stable key.
static CAPTURE_SOURCE: &str = "rust-summary";

/// Infer parameterized effects for every Rust function, including functions
/// unreachable from `main` so repository callers can specialize their effects.
pub(super) fn infer_rust_function_summaries<'a>(
    fns: &RustFunctions<'a>,
    uses: &RustUseResolver,
    value_facts: &HashMap<String, RustValueFacts>,
    value_limits: crate::ValueLimits,
    nesting: &NestingBudget,
) -> HashMap<String, Summary> {
    let mut out = HashMap::new();
    for name in &fns.order {
        let mut visiting = HashSet::new();
        let _walk = crate::limits::summary_walk();
        let mut nodes = 0u64;
        let s = infer_rust_function_summary(
            name,
            fns,
            uses,
            value_facts,
            &mut visiting,
            &mut nodes,
            0,
            value_limits,
            nesting,
        );
        out.insert(name.clone(), s);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn infer_rust_function_summary(
    name: &str,
    fns: &RustFunctions,
    _uses: &RustUseResolver,
    all_value_facts: &HashMap<String, RustValueFacts>,
    visiting: &mut HashSet<String>,
    nodes: &mut u64,
    depth: usize,
    value_limits: crate::ValueLimits,
    nesting: &NestingBudget,
) -> Summary {
    let Some(f) = fns.get(name) else {
        return Summary::pure();
    };
    if depth >= MAX_CALL_DEPTH || !visiting.insert(name.to_string()) {
        let mut summary = Summary::pure();
        summary.boundaries.push(simple_boundary(
            BoundaryReason::UNRESOLVED_CALL,
            BoundaryClass::Unresolved,
            &RUST_DOMAINS,
            "recursive or exhausted call",
        ));
        return summary;
    }
    let value_facts = value_facts_or_default(all_value_facts, name);
    let uses = &f.uses;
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
        |graph| control::build(graph, f.body, false),
    );
    let mut sm = RustFunctionSummaryWalker {
        control,
        value_limits,
        fns,
        uses,
        params: f.params.iter().cloned().collect(),
        command_receivers: f.command_params(uses),
        closures: HashMap::new(),
        futures: HashMap::new(),
        effects: Vec::new(),
        transfers: Vec::new(),
        boundaries: Vec::new(),
        visiting,
        nodes,
        depth,
        value_facts,
        all_value_facts,
        nesting,
    };
    let env = f.param_env();
    sm.walk_block(f.body, &env);
    let control_flow = sm.leave_control().flow;
    let effects = sm.effects;
    let transfers = sm.transfers;
    let boundaries = sm.boundaries;
    visiting.remove(name);

    let command_candidates_widened = boundaries.iter().any(|boundary| {
        boundary.reason.as_str() == "value_widened"
            && boundary.domains.iter().any(|domain| domain.0 == "process")
    });
    let coverage = RUST_DOMAINS
        .iter()
        .map(|d| {
            (
                Domain::new(*d),
                if *d == "process" && command_candidates_widened {
                    CoverageLevel::Partial
                } else {
                    CoverageLevel::Full
                },
            )
        })
        .collect();
    Summary {
        control_flow,
        params: f.params.clone(),
        effects,
        effect_models: Vec::new(),
        transfers,
        returns: value_facts.returns.clone(),
        boundaries,
        coverage,
    }
}

/// Walks a function body accumulating parameterized effects (not emitting to a
/// plan). Local calls inline the callee's summary substituted with the call's
/// argument expressions; a subprocess spawn cannot be composed into a stored
/// summary, so it is recorded as a boundary.
struct RustFunctionSummaryWalker<'a, 'b> {
    control: ControlStack,
    value_limits: crate::ValueLimits,
    fns: &'a RustFunctions<'a>,
    uses: &'a RustUseResolver,
    params: HashSet<String>,
    /// Names holding a `std::process::Command` (declared parameters and
    /// `let`-bound builder chains), so a split spawn still models.
    command_receivers: HashSet<String>,
    closures: HashMap<String, RustClosure>,
    futures: HashMap<String, Expr>,
    effects: Vec<Effect>,
    /// Transfer pairings among `effects`, by slot.
    transfers: Vec<TransferBinding>,
    boundaries: Vec<Boundary>,
    visiting: &'b mut HashSet<String>,
    nodes: &'b mut u64,
    depth: usize,
    value_facts: &'a RustValueFacts,
    all_value_facts: &'a HashMap<String, RustValueFacts>,
    /// The budget of the analysis or extraction this walk runs in.
    nesting: &'b NestingBudget,
}

impl RustFunctionSummaryWalker<'_, '_> {
    fn leave_control(&mut self) -> crate::control_flow::FinishedControlFrame {
        let finished = self.control.leave(0).expect("Rust summary frame");
        if let Some(limit) = finished.refused {
            let mut boundary = simple_boundary(
                BoundaryReason::LIMIT_SATURATED,
                BoundaryClass::Limit,
                &RUST_DOMAINS,
                "Rust summary control flow widened",
            );
            boundary.limit = Some(limit.to_string());
            self.boundaries.push(boundary);
        }
        finished
    }

    fn walk_block(&mut self, block: &Block, env: &HashMap<String, ResourceExpr>) {
        for stmt in &block.stmts {
            self.walk_stmt(stmt, env);
        }
    }

    fn walk_stmt(&mut self, stmt: &Stmt, env: &HashMap<String, ResourceExpr>) {
        if over_budget(self.nodes) {
            self.partial_nodes();
            return;
        }
        match stmt {
            Stmt::Expr(e, _) => self.walk_expr(e, env),
            Stmt::Local(local @ Local { init: Some(li), .. }) => {
                if let Some(name) = pat_ident(&local.pat) {
                    if let Some(closure) = closure_def(&li.expr) {
                        self.futures.remove(&name);
                        self.closures.insert(name, closure);
                        return;
                    }
                    self.closures.remove(&name);
                    if let Some(future) = bound_future(&li.expr, self.fns, &self.futures) {
                        for argument in future_eager_arguments(&li.expr, self.fns) {
                            self.walk_expr(argument, env);
                        }
                        self.futures.insert(name, future);
                        return;
                    }
                    self.futures.remove(&name);
                    if command_receiver(&li.expr, self.uses, &self.command_receivers) {
                        self.command_receivers.insert(name);
                    }
                }
                self.walk_expr(&li.expr, env)
            }
            _ => {}
        }
    }

    fn walk_expr(&mut self, expr: &Expr, env: &HashMap<String, ResourceExpr>) {
        self.walk_expr_at(expr, env, false);
    }

    fn walk_expr_at(
        &mut self,
        expr: &Expr,
        env: &HashMap<String, ResourceExpr>,
        root_awaited: bool,
    ) {
        self.walk_expr_at_state(expr, env, root_awaited, false);
    }

    fn walk_expr_at_state(
        &mut self,
        expr: &Expr,
        env: &HashMap<String, ResourceExpr>,
        root_awaited: bool,
        root_arguments_evaluated: bool,
    ) {
        // Every recursion of this walk (an awaited async block, a bound
        // future, a closure, an inlined local call) re-enters here, so each
        // level holds the shared nesting budget while it is on the stack.
        let nesting = self.nesting;
        let Some(_frame) = nesting.enter(NestingFrame::Walk) else {
            self.nesting_budget_stop();
            return;
        };
        // Iterative: left-deep `+` / call spines overflow the process stack
        // before the node cap can fire.
        let mut stack = vec![(expr, root_awaited, root_arguments_evaluated)];
        while let Some((expr, awaited, arguments_evaluated)) = stack.pop() {
            if over_budget(self.nodes) {
                self.partial_nodes();
                return;
            }
            match expr {
                Expr::Await(await_) => {
                    if let Some(name) = future_name(&await_.base)
                        && let Some(future) = self.futures.get(&name).cloned()
                    {
                        self.walk_expr_at_state(&future, env, true, true);
                        continue;
                    }
                    stack.push((&await_.base, true, false));
                    continue;
                }
                Expr::Path(_) => {
                    if let Some(name) = future_name(expr)
                        && let Some(future) = self.futures.get(&name).cloned()
                    {
                        self.walk_expr_at_state(&future, env, awaited, true);
                        continue;
                    }
                }
                Expr::Async(async_) if awaited => {
                    self.walk_block(&async_.block, env);
                    continue;
                }
                Expr::Async(_) => {
                    self.boundaries.push(simple_boundary(
                        BoundaryReason::UNRESOLVED_CALL,
                        BoundaryClass::Unresolved,
                        &RUST_DOMAINS,
                        "async block is not known to be polled",
                    ));
                    continue;
                }
                Expr::Closure(_) => continue,
                _ => {}
            }
            let polls_future = polls_future_argument(expr, self.uses);
            if is_indirect_call(expr) {
                self.boundaries.push(simple_boundary(
                    BoundaryReason::UNRESOLVED_CALL,
                    BoundaryClass::Unresolved,
                    &RUST_DOMAINS,
                    "indirect callable expression cannot be resolved",
                ));
            }
            // Effect calls contribute a parameterized effect; local calls inline a
            // substituted summary; everything else walks children generically.
            if !arguments_evaluated {
                for argument in call_arg_exprs(expr) {
                    if let Expr::Path(path) = argument
                        && let Some(name) = single_ident(&path.path)
                    {
                        if let Some(closure) = self.closures.get(&name).cloned() {
                            self.call_closure(&name, &closure, &[], env);
                        } else if self.fns.get(&name).is_some_and(|f| !f.is_async) {
                            self.inline_local(&name, &[], env, expr);
                        }
                    }
                }
            }
            if let Expr::Call(call) = expr
                && let Some(segments) = path_segments(&call.func)
                && is_known_api(&self.uses.resolve_use_path(&segments))
                && !model::rust_api_has_required_arguments(
                    &self.uses.resolve_use_path(&segments),
                    call.args.len(),
                )
            {
                self.boundaries.push(simple_boundary(
                    BoundaryReason::UNRESOLVED_CALL,
                    BoundaryClass::Unresolved,
                    &RUST_DOMAINS,
                    "unsupported standard-library argument shape",
                ));
            }
            if let Some(handled) = classify_call(expr, self.uses, &self.command_receivers) {
                let effect_start = self.effects.len();
                let direct_delete = matches!(
                    &handled,
                    CallKind::Fs {
                        operation: "filesystem.delete",
                        ..
                    }
                );
                let mut facts = SiteFacts::unknown();
                match handled {
                    CallKind::Fs {
                        operation,
                        recursive,
                        arg,
                    } => {
                        let resolution = resolve_rust_sink(
                            arg,
                            self.value_facts,
                            env,
                            arg_resource(arg, &self.params),
                            RustSinkDomain::Filesystem,
                            self.value_limits,
                        );
                        self.effects.push(fs_effect_struct(
                            operation,
                            recursive,
                            resolution.resource.clone(),
                        ));
                        if let Some(give_up) = resolution.give_up {
                            self.boundaries.push(rust_sink_boundary(
                                give_up,
                                "filesystem",
                                resolution.resource,
                                rust_sink_detail(arg, give_up, "filesystem"),
                            ));
                        }
                    }
                    CallKind::Git {
                        operation,
                        field,
                        arg,
                    } => self.effects.push(git_effect_struct(
                        operation,
                        git_resource(arg, &self.params, field),
                    )),
                    CallKind::Env { operation, arg } => {
                        self.effects.push(env_effect_struct(
                            operation,
                            resolve_rust_env_name(arg, self.value_facts, env, self.value_limits),
                        ));
                    }
                    CallKind::Net { arg } => {
                        let resolution = resolve_rust_sink(
                            arg,
                            self.value_facts,
                            env,
                            net_effect_struct(arg, &self.params).resource,
                            RustSinkDomain::Network,
                            self.value_limits,
                        );
                        self.effects
                            .push(base_effect("network.request", resolution.resource.clone()));
                        if let Some(give_up) = resolution.give_up {
                            self.boundaries.push(rust_sink_boundary(
                                give_up,
                                "network",
                                resolution.resource,
                                rust_sink_detail(arg, give_up, "network"),
                            ));
                        }
                    }
                    CallKind::NetAddr { operation, arg } => {
                        let resolution = resolve_rust_sink(
                            arg,
                            self.value_facts,
                            env,
                            net_addr_effect_struct(operation, arg, &self.params).resource,
                            RustSinkDomain::NetworkAddress,
                            self.value_limits,
                        );
                        self.effects
                            .push(base_effect(operation, resolution.resource.clone()));
                        if let Some(give_up) = resolution.give_up {
                            self.boundaries.push(rust_sink_boundary(
                                give_up,
                                "network",
                                resolution.resource,
                                rust_sink_detail(arg, give_up, "network"),
                            ));
                        }
                    }
                    // `std::fs::copy` reads the source and writes the
                    // destination; `std::fs::rename` moves the source entry
                    // instead, under the `filesystem.move` semantic layer.
                    CallKind::Copy { src, dst } | CallKind::Rename { src, dst } => {
                        let rename = matches!(handled, CallKind::Rename { .. });
                        let src_resolution = resolve_rust_sink(
                            src,
                            self.value_facts,
                            env,
                            arg_resource(src, &self.params),
                            RustSinkDomain::Filesystem,
                            self.value_limits,
                        );
                        let dst_resolution = resolve_rust_sink(
                            dst,
                            self.value_facts,
                            env,
                            arg_resource(dst, &self.params),
                            RustSinkDomain::Filesystem,
                            self.value_limits,
                        );
                        if rename {
                            self.effects.push(fs_effect_struct(
                                "filesystem.move",
                                false,
                                src_resolution.resource.clone(),
                            ));
                        }
                        self.effects.push(fs_effect_struct(
                            if rename {
                                "filesystem.delete"
                            } else {
                                "filesystem.read"
                            },
                            false,
                            src_resolution.resource.clone(),
                        ));
                        let source = self.effects.len() as u32 - 1;
                        self.effects.push(fs_effect_struct(
                            "filesystem.write",
                            false,
                            dst_resolution.resource.clone(),
                        ));
                        self.transfers
                            .push(TransferBinding::new(source, self.effects.len() as u32 - 1));
                        for (expr, resolution) in [(src, src_resolution), (dst, dst_resolution)] {
                            if let Some(give_up) = resolution.give_up {
                                self.boundaries.push(rust_sink_boundary(
                                    give_up,
                                    "filesystem",
                                    resolution.resource,
                                    rust_sink_detail(expr, give_up, "filesystem"),
                                ));
                            }
                        }
                    }
                    CallKind::Command { argv } => {
                        // The exec itself is a summary effect; the nested command
                        // analysis cannot compose into a stored summary, so that
                        // remains a boundary.
                        let mut effects = Vec::new();
                        if let Some(commands) = self.value_facts.commands.get(&expr_key(expr)) {
                            let bindings = semantic_bindings(env);
                            let cwd = commands
                                .cwd
                                .as_ref()
                                .map(|cwd| resolve_rust_command_cwd(cwd, env, self.value_limits));
                            effects.extend(commands.values.iter().map(|command| {
                                let command = command
                                    .iter()
                                    .map(|value| {
                                        substitute_value(value, &bindings, self.value_limits)
                                    })
                                    .collect::<Vec<_>>();
                                command_template_effect(
                                    &command,
                                    cwd.as_ref().map(|cwd| cwd.resource.clone()),
                                )
                            }));
                            if let Some(cwd) = cwd
                                && let Some(give_up) = cwd.give_up
                            {
                                self.boundaries.push(rust_sink_boundary(
                                    give_up,
                                    "filesystem",
                                    cwd.resource,
                                    "Command::current_dir value could not be lowered for filesystem"
                                        .to_string(),
                                ));
                            }
                            if commands.widened {
                                effects.push(command_effect(&[Word::new(vec![WordPart::Unknown])]));
                                self.boundaries.push(simple_boundary(
                                    BoundaryReason::VALUE_WIDENED,
                                    BoundaryClass::Unresolved,
                                    &["process"],
                                    "rust command candidates widened",
                                ));
                            }
                        } else {
                            effects.push(command_effect(&argv));
                        }
                        for effect in effects {
                            let mut boundary = simple_boundary(
                                BoundaryReason::UNCOMPOSED_SUBPROCESS,
                                BoundaryClass::Unmodeled,
                                &RUST_DOMAINS,
                                "subprocess spawned inside a summarized function",
                            );
                            boundary.affected_resource = Some(effect.resource.clone());
                            self.effects.push(effect);
                            self.boundaries.push(boundary);
                        }
                    }
                    CallKind::Local { name, args } => {
                        if let Some(closure) = self.closures.get(&name).cloned() {
                            facts = self.call_closure(&name, &closure, &args, env);
                        } else if self
                            .fns
                            .get(&name)
                            .is_some_and(|function| function.is_async)
                            && !awaited
                        {
                            self.boundaries.push(simple_boundary(
                                BoundaryReason::UNRESOLVED_CALL,
                                BoundaryClass::Unresolved,
                                &RUST_DOMAINS,
                                &format!("async function {name:?} is not known to be polled"),
                            ));
                        } else {
                            facts = self.inline_local(&name, &args, env, expr);
                        }
                    }
                }
                if direct_delete {
                    facts = SiteFacts::known(
                        (effect_start..self.effects.len())
                            .map(|slot| ControlFact::Effect(slot as u32))
                            .collect(),
                    );
                }
                self.control
                    .register(CAPTURE_SOURCE, true, control::span(expr), facts);
                let range = expr.span().byte_range();
                let guard = self.uses.guards.at(effinterp_proto::ByteSpan {
                    start: range.start as u32,
                    end: range.end as u32,
                });
                for effect in &mut self.effects[effect_start..] {
                    effect.condition = effinterp_proto::Condition::compose(
                        effect.condition.iter().chain(guard.iter()),
                    );
                }
                if !arguments_evaluated {
                    for sub in call_arg_exprs(expr).into_iter().rev() {
                        stack.push((
                            closure_expr(sub)
                                .map(|closure| &*closure.body)
                                .unwrap_or(sub),
                            polls_future,
                            false,
                        ));
                    }
                }
                continue;
            }
            for child in child_exprs(expr).into_iter().rev() {
                stack.push((child, polls_future, arguments_evaluated));
            }
        }
    }

    fn call_closure(
        &mut self,
        name: &str,
        closure: &RustClosure,
        args: &[&Expr],
        env: &HashMap<String, ResourceExpr>,
    ) -> SiteFacts {
        let marker = format!("closure::{name}");
        if self.visiting.len() >= MAX_CALL_DEPTH || !self.visiting.insert(marker.clone()) {
            self.boundaries.push(simple_boundary(
                BoundaryReason::RECURSIVE_CALL,
                BoundaryClass::Limit,
                &["filesystem", "process"],
                "recursive closure call widened",
            ));
            return SiteFacts::unknown();
        }
        let arg_exprs: Vec<_> = args
            .iter()
            .map(|arg| substitute_resource_expr(&arg_resource(arg, &self.params), env))
            .collect();
        let mut closure_env = env.clone();
        closure_env.extend(bind_positional(&closure.params, &arg_exprs));
        let new_params: Vec<_> = closure
            .params
            .iter()
            .filter(|param| self.params.insert((*param).clone()))
            .cloned()
            .collect();
        let limits = crate::AnalysisLimits::default();
        self.control.enter(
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
            |graph| control::build_expr(graph, &closure.body),
        );
        match &closure.body {
            Expr::Block(block) => {
                let caller_cmds = self.command_receivers.clone();
                let caller_closures = self.closures.clone();
                let caller_futures = self.futures.clone();
                self.walk_block(&block.block, &closure_env);
                self.command_receivers = caller_cmds;
                self.closures = caller_closures;
                self.futures = caller_futures;
            }
            body => self.walk_expr(body, &closure_env),
        }
        for param in new_params {
            self.params.remove(&param);
        }
        self.visiting.remove(&marker);
        let finished = self.leave_control();
        SiteFacts::call(&finished.requirements, Some)
    }

    /// The nesting budget had no room for the next frame: the unread
    /// interior widens control flow and is a limit boundary, recorded once.
    fn nesting_budget_stop(&mut self) {
        self.control.widen();
        if !self
            .boundaries
            .iter()
            .any(|b| b.detail.as_deref() == Some(NESTING_BUDGET_STOP))
        {
            self.boundaries
                .push(nesting_budget_stop_boundary(&RUST_DOMAINS, None));
        }
    }

    fn partial_nodes(&mut self) {
        self.control.widen();
        if self
            .boundaries
            .iter()
            .any(|b| b.reason.as_str() == "partial_analysis")
        {
            return;
        }
        let mut boundary = simple_boundary(
            BoundaryReason::PARTIAL_ANALYSIS,
            BoundaryClass::Unmodeled,
            &RUST_DOMAINS,
            "rust summary walk node budget exhausted",
        );
        boundary.limit = Some("max_rust_nodes".to_string());
        self.boundaries.push(boundary);
    }

    fn inline_local(
        &mut self,
        name: &str,
        args: &[&Expr],
        env: &HashMap<String, ResourceExpr>,
        site: &Expr,
    ) -> SiteFacts {
        let Some(callee) = self.fns.get(name) else {
            return SiteFacts::unknown();
        };
        if self.depth + 1 >= MAX_CALL_DEPTH || self.visiting.contains(name) {
            self.boundaries.push(simple_boundary(
                BoundaryReason::RECURSIVE_CALL,
                BoundaryClass::Limit,
                &["filesystem", "process"],
                "recursive local call widened",
            ));
            return SiteFacts::unknown();
        }
        // Resolve the call's arguments in the current parameter scope, then
        // apply the callee's summary specialized to them.
        let arg_exprs: Vec<ResourceExpr> = args
            .iter()
            .map(|a| substitute_resource_expr(&call_argument_resource(a, &self.params), env))
            .collect();
        let sub = infer_rust_function_summary(
            name,
            self.fns,
            self.uses,
            self.all_value_facts,
            self.visiting,
            self.nodes,
            self.depth + 1,
            self.value_limits,
            self.nesting,
        );
        let bindings = bind_positional(&callee.params, &arg_exprs);
        let base = self.effects.len() as u32;
        for e in &sub.effects {
            let mut e2 = e.clone();
            if let Some(condition) = &mut e2.condition {
                let range = site.span().byte_range();
                condition.rebind(&effinterp_proto::stable_hash(
                    effinterp_proto::CONDITION_SITE_HASH_DOMAIN,
                    &(self.uses.source_id, range.start, range.end),
                ));
            }
            e2.resource = substitute_resource_expr(&e.resource, &bindings);
            let value = SemanticValue::from(&e2.resource);
            crate::lower_effect_value(&mut e2, &value);
            self.effects.push(e2);
        }
        self.transfers
            .extend(sub.transfers.iter().map(|binding| binding.shifted(base)));
        self.boundaries.extend(sub.boundaries.iter().cloned());
        let requirements = self.control.requirements(&sub.control_flow);
        SiteFacts::call(&requirements, |fact| match fact {
            ControlFact::Effect(slot) => Some(ControlFact::Effect(base + slot)),
            ControlFact::Call(_) | ControlFact::CallSuccess(_) => None,
        })
    }
}
