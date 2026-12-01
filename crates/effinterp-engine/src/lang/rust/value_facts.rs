//! Rust value facts shared by the execution and summary walks.

mod aggregate_values;
mod branch_values;
mod call_values;
mod closure_captures;
mod command_candidates;
mod loop_widening;
mod macro_values;
mod path_values;
mod pattern_bindings;

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use syn::spanned::Spanned;
use syn::{Block, Expr, Stmt};

use crate::{SemanticValue, SemanticValueKind, join_branches};

use self::aggregate_values::{
    peel_rust_wrapper, rust_collection_value, rust_object_value, rust_property_access,
    rust_variant_value,
};
pub(super) use self::branch_values::is_rust_branch;
pub(in crate::lang) use self::branch_values::scope_rust_branch_groups;
use self::branch_values::{is_rust_never_value, rust_never_value};
pub(super) use self::call_values::cross_file_value_call_key;
use self::closure_captures::rust_closure_captures;
pub(super) use self::command_candidates::command_method_preserves_executable_and_argv;
use self::command_candidates::{
    RustCommandCandidates, bound_command_chain_appends_arguments, invalidate_command_alias_source,
};
pub(super) use self::path_values::rust_path_literal;
pub(super) use self::pattern_bindings::match_preserves_scrutinee;
use self::pattern_bindings::{bind_rust_pattern, restore_scope_bindings, save_pattern_bindings};
use super::call_resolution::{RustFunctions, RustUseResolver};
use super::syntax::{
    child_exprs, is_compound_assignment, mutated_base_ident, pat_ident, single_ident,
};
use super::{DEFAULT_MAX_RUST_NODES, MAX_CALL_DEPTH, MAX_VALUE_DEPTH, over_budget};

type ExprKey = (usize, usize);

#[derive(Clone, Default)]
struct RustValueState {
    values: HashMap<String, SemanticValue>,
    commands: HashMap<String, RustCommandCandidates>,
    closures: HashMap<String, HashSet<String>>,
}

#[derive(Clone, Default)]
pub(super) struct RustValueFacts {
    pub(super) expressions: HashMap<ExprKey, SemanticValue>,
    pub(super) commands: HashMap<ExprKey, RustCommandCandidates>,
    pub(super) returns: Option<SemanticValue>,
}

static DEFAULT_VALUE_FACTS: LazyLock<RustValueFacts> = LazyLock::new(RustValueFacts::default);

pub(super) fn value_facts_or_default<'a>(
    facts: &'a HashMap<String, RustValueFacts>,
    name: &str,
) -> &'a RustValueFacts {
    facts.get(name).unwrap_or(&DEFAULT_VALUE_FACTS)
}

fn unresolved_value_facts() -> RustValueFacts {
    RustValueFacts {
        returns: Some(SemanticValue::unresolved("value")),
        ..RustValueFacts::default()
    }
}

pub(super) fn expr_key(expr: &Expr) -> ExprKey {
    span_key(expr)
}

pub(super) fn span_key(node: &impl Spanned) -> ExprKey {
    let range = node.span().byte_range();
    (range.start, range.end)
}

pub(super) fn rust_value_facts<'a>(
    names: impl IntoIterator<Item = &'a str>,
    fns: &RustFunctions<'_>,
    uses: &RustUseResolver,
    value_limits: crate::ValueLimits,
) -> HashMap<String, RustValueFacts> {
    rust_value_facts_counted(names, fns, uses, value_limits).0
}

/// Count the work to compute cached Rust value facts once per local function.
pub(super) fn rust_value_facts_counted<'a>(
    names: impl IntoIterator<Item = &'a str>,
    fns: &RustFunctions<'_>,
    uses: &RustUseResolver,
    value_limits: crate::ValueLimits,
) -> (HashMap<String, RustValueFacts>, u64) {
    let mut visiting = HashSet::new();
    let mut cache = HashMap::new();
    let mut value_steps = 0;
    let mut total_nodes = 0u64;
    for name in names {
        let _walk = crate::limits::summary_walk();
        let mut nodes = 0;
        infer_rust_value_facts(
            name,
            fns,
            uses,
            &mut visiting,
            &mut cache,
            &mut nodes,
            &mut value_steps,
            0,
            value_limits,
        );
        total_nodes = total_nodes.saturating_add(nodes);
    }
    // Execution walks every match arm, including arms value analysis can prove
    // unreachable, so every declared local function needs a safe fact entry.
    for name in &fns.order {
        cache.entry(name.clone()).or_default();
    }
    let steps = total_nodes.saturating_add(value_steps);
    crate::limits::note_summary_value_steps(steps);
    (cache, steps)
}

#[allow(clippy::too_many_arguments)]
fn infer_rust_value_facts(
    name: &str,
    fns: &RustFunctions<'_>,
    _uses: &RustUseResolver,
    visiting: &mut HashSet<String>,
    cache: &mut HashMap<String, RustValueFacts>,
    nodes: &mut u64,
    value_steps: &mut u64,
    depth: usize,
    value_limits: crate::ValueLimits,
) -> Option<SemanticValue> {
    if let Some(facts) = cache.get(name) {
        return facts.returns.clone();
    }
    let Some(function) = fns.get(name) else {
        cache.insert(name.to_string(), RustValueFacts::default());
        return None;
    };
    if *nodes >= crate::limits::invocation_node_limit(DEFAULT_MAX_RUST_NODES) {
        let facts = unresolved_value_facts();
        let returns = facts.returns.clone();
        cache.insert(name.to_string(), facts);
        return returns;
    }
    if depth >= MAX_CALL_DEPTH || !visiting.insert(name.to_string()) {
        let facts = unresolved_value_facts();
        let returns = facts.returns.clone();
        cache.insert(name.to_string(), facts);
        return returns;
    }
    let mut analyzer = RustValueAnalyzer {
        value_limits,
        function: name,
        fns,
        uses: &function.uses,
        visiting,
        cache,
        nodes,
        value_steps,
        depth,
        facts: RustValueFacts::default(),
        return_values: Vec::new(),
        value_depth: 0,
    };
    let mut state = RustValueState::default();
    state.values.extend(
        fns.consts
            .iter()
            .map(|(name, value)| (name.clone(), SemanticValue::literal(value.clone()))),
    );
    for parameter in &function.params {
        state.values.insert(
            parameter.clone(),
            SemanticValue::parameter(parameter)
                .with_type(function.param_receiver_types.get(parameter).cloned()),
        );
    }
    if let Some(impl_type) = &function.impl_type {
        let properties = fns
            .classes
            .iter()
            .find(|class| class.name == *impl_type)
            .into_iter()
            .flat_map(|class| class.attr_classes.iter())
            .map(|(field, _)| (field.clone(), SemanticValue::parameter(field)))
            .collect();
        state.values.insert(
            "self".to_string(),
            rust_object_value(impl_type.clone(), properties),
        );
    }
    let tail = analyzer.block(function.body, &mut state);
    if !is_rust_never_value(&tail) && !is_unknown_unit(&tail) {
        analyzer.return_values.push(tail);
    }
    if !analyzer.return_values.is_empty() {
        analyzer.facts.returns = Some(join_branches(analyzer.return_values, value_limits));
    }
    analyzer.visiting.remove(name);
    let facts = std::mem::take(&mut analyzer.facts);
    let returns = facts.returns.clone();
    analyzer.cache.insert(name.to_string(), facts);
    returns
}

struct RustValueAnalyzer<'a, 'b> {
    value_limits: crate::ValueLimits,
    function: &'a str,
    fns: &'a RustFunctions<'a>,
    uses: &'a RustUseResolver,
    visiting: &'b mut HashSet<String>,
    cache: &'b mut HashMap<String, RustValueFacts>,
    nodes: &'b mut u64,
    value_steps: &'b mut u64,
    depth: usize,
    facts: RustValueFacts,
    return_values: Vec<SemanticValue>,
    value_depth: usize,
}

impl RustValueAnalyzer<'_, '_> {
    fn block(&mut self, block: &Block, state: &mut RustValueState) -> SemanticValue {
        let mut tail = SemanticValue::unresolved("unit");
        let mut scoped_bindings = HashMap::new();
        for statement in &block.stmts {
            match statement {
                Stmt::Local(local) => {
                    save_pattern_bindings(
                        &local.pat,
                        state,
                        &mut scoped_bindings,
                        &self.fns.unit_variants,
                    );
                    let Some(init) = &local.init else { continue };
                    let closure = rust_closure_captures(&init.expr, state);
                    let mut command_state =
                        bound_command_chain_appends_arguments(&init.expr, state)
                            .then(|| state.clone());
                    let value = self.expr(&init.expr, state);
                    let value = if is_unresolved_value(&value)
                        && pat_ident(&local.pat).is_some()
                        && let Some((start, end)) =
                            cross_file_value_call_key(&init.expr, self.fns, self.uses)
                    {
                        let symbol = SemanticValue::symbol(self.rust_call_site_scope((start, end)));
                        self.facts.expressions.insert((start, end), symbol.clone());
                        symbol
                    } else {
                        value
                    };
                    let group = self.rust_branch_group(&init.expr);
                    bind_rust_pattern(
                        &local.pat,
                        &value,
                        state,
                        &group,
                        None,
                        &self.fns.unit_variants,
                        self.value_limits,
                    );
                    if let Some(name) = pat_ident(&local.pat) {
                        let command_state = command_state.as_mut().unwrap_or(&mut *state);
                        if let Some(commands) = self.command_candidates(&init.expr, command_state) {
                            invalidate_command_alias_source(&init.expr, &name, state);
                            state.commands.insert(name.clone(), commands);
                        } else {
                            state.commands.remove(&name);
                        }
                        if let Some(captures) = closure {
                            state.closures.insert(name, captures);
                        } else {
                            state.closures.remove(&name);
                        }
                    }
                    if let Some(diverge) = &init.diverge {
                        self.expr(&diverge.1, state);
                    }
                    tail = SemanticValue::unresolved("unit");
                }
                Stmt::Expr(expr, semi) => {
                    tail = self.expr(expr, state);
                    if semi.is_some() {
                        tail = SemanticValue::unresolved("unit");
                    }
                    if is_rust_never_value(&tail) {
                        break;
                    }
                }
                Stmt::Macro(macro_) => {
                    self.rust_macro_value(&macro_.mac, state);
                    tail = SemanticValue::unresolved("unit");
                }
                Stmt::Item(_) => {}
            }
        }
        restore_scope_bindings(state, scoped_bindings);
        tail
    }

    fn expr(&mut self, expr: &Expr, state: &mut RustValueState) -> SemanticValue {
        if over_budget(self.nodes) || self.value_depth >= MAX_VALUE_DEPTH {
            let value = SemanticValue::unresolved("value");
            self.facts.expressions.insert(expr_key(expr), value.clone());
            return value;
        }
        self.value_depth += 1;
        let value = match expr {
            Expr::Lit(literal) => match &literal.lit {
                syn::Lit::Str(value) => SemanticValue::literal(value.value()),
                syn::Lit::Char(value) => SemanticValue::literal(value.value().to_string()),
                syn::Lit::ByteStr(value) => {
                    SemanticValue::literal(String::from_utf8_lossy(&value.value()).into_owned())
                }
                syn::Lit::Int(value) => SemanticValue::literal(value.base10_digits()),
                _ => SemanticValue::unresolved("scalar"),
            },
            Expr::Path(path) => rust_path_expression_value(path, state),
            Expr::Reference(reference) => {
                let value = self.expr(&reference.expr, state);
                if reference.mutability.is_some()
                    && let Some(name) = mutated_base_ident(&reference.expr)
                {
                    invalidate_value_binding(state, &name);
                }
                value
            }
            Expr::Paren(paren) => self.expr(&paren.expr, state),
            Expr::Group(group) => self.expr(&group.expr, state),
            Expr::Try(try_) => peel_rust_wrapper(
                self.expr(&try_.expr, state),
                &["Ok", "Some"],
                self.value_limits,
            ),
            Expr::Await(await_) => self.expr(&await_.base, state),
            Expr::Unary(unary) => self.expr(&unary.expr, state),
            Expr::Cast(cast) => self.expr(&cast.expr, state),
            Expr::Array(array) => rust_collection_value(
                array
                    .elems
                    .iter()
                    .map(|element| self.expr(element, state))
                    .collect(),
            ),
            Expr::Tuple(tuple) => rust_collection_value(
                tuple
                    .elems
                    .iter()
                    .map(|element| self.expr(element, state))
                    .collect(),
            ),
            Expr::Struct(struct_) => self.rust_struct_value(struct_, state),
            Expr::Field(field) => {
                let base = self.expr(&field.base, state);
                let name = match &field.member {
                    syn::Member::Named(name) => name.to_string(),
                    syn::Member::Unnamed(index) => index.index.to_string(),
                };
                rust_property_access(&base, &name, self.value_limits)
            }
            Expr::Index(index) => self.rust_collection_index(index, state),
            Expr::Macro(macro_) => self.rust_macro_value(&macro_.mac, state),
            Expr::Call(call) => self.rust_function_call_value(call, state),
            Expr::MethodCall(call) => self.rust_method_call_value(expr, call, state),
            Expr::Block(block) => {
                let mut inner = state.clone();
                let value = self.block(&block.block, &mut inner);
                *state = inner;
                value
            }
            Expr::Unsafe(block) => {
                let mut inner = state.clone();
                let value = self.block(&block.block, &mut inner);
                *state = inner;
                value
            }
            Expr::If(if_) => self.rust_if_value(if_, state),
            Expr::Match(match_) => self.rust_match_value(match_, state),
            Expr::Assign(assign) => {
                let closure = rust_closure_captures(&assign.right, state);
                let mut command_state = bound_command_chain_appends_arguments(&assign.right, state)
                    .then(|| state.clone());
                let value = self.expr(&assign.right, state);
                if let Expr::Path(path) = &*assign.left
                    && let Some(name) = single_ident(&path.path)
                {
                    state.values.insert(name.clone(), value.clone());
                    let command_state = command_state.as_mut().unwrap_or(&mut *state);
                    if let Some(commands) = self.command_candidates(&assign.right, command_state) {
                        invalidate_command_alias_source(&assign.right, &name, state);
                        state.commands.insert(name.clone(), commands);
                    } else {
                        state.commands.remove(&name);
                    }
                    if let Some(captures) = closure {
                        state.closures.insert(name, captures);
                    } else {
                        state.closures.remove(&name);
                    }
                } else if let Some(name) = mutated_base_ident(&assign.left) {
                    invalidate_value_binding(state, &name);
                }
                value
            }
            Expr::Binary(binary) if is_compound_assignment(&binary.op) => {
                self.expr(&binary.left, state);
                self.expr(&binary.right, state);
                if let Some(name) = mutated_base_ident(&binary.left) {
                    invalidate_value_binding(state, &name);
                }
                SemanticValue::unresolved("mutated_value")
            }
            Expr::Return(return_) => {
                let value = return_
                    .expr
                    .as_deref()
                    .map(|value| self.expr(value, state))
                    .unwrap_or_else(|| SemanticValue::unresolved("unit"));
                if !is_unknown_unit(&value) {
                    self.return_values.push(value);
                }
                rust_never_value()
            }
            Expr::Break(_) | Expr::Continue(_) => rust_never_value(),
            Expr::Loop(loop_) => self.rust_loop_value(loop_, state),
            Expr::ForLoop(loop_) => self.rust_for_loop_value(loop_, state),
            Expr::While(loop_) => self.rust_while_loop_value(loop_, state),
            _ => {
                for child in child_exprs(expr) {
                    self.expr(child, state);
                }
                SemanticValue::unresolved("value")
            }
        }
        .canonicalize_counted(self.value_limits, self.value_steps);
        self.value_depth -= 1;
        self.facts.expressions.insert(expr_key(expr), value.clone());
        value
    }
}

fn rust_path_expression_value(path: &syn::ExprPath, state: &RustValueState) -> SemanticValue {
    if let Some(name) = single_ident(&path.path) {
        return state
            .values
            .get(&name)
            .cloned()
            .unwrap_or_else(|| SemanticValue::unresolved("value"));
    }
    let segments: Vec<_> = path
        .path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    let last = segments.last().cloned().unwrap_or_default();
    if last.chars().next().is_some_and(char::is_uppercase) {
        rust_variant_value(&last, Vec::new())
    } else {
        SemanticValue::unresolved("value")
    }
}

fn invalidate_value_binding(state: &mut RustValueState, name: &str) {
    state
        .values
        .insert(name.to_string(), SemanticValue::unresolved("mutated_value"));
    state.commands.remove(name);
    state.closures.remove(name);
}

pub(super) fn is_unresolved_value(value: &SemanticValue) -> bool {
    matches!(value.kind, SemanticValueKind::Unresolved { .. })
}

fn is_unknown_unit(value: &SemanticValue) -> bool {
    matches!(&value.kind, SemanticValueKind::Unresolved { family, .. } if family == "unit")
}
