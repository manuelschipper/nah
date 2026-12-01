//! Rust branch values and the bindings that reach a join.

use std::collections::{HashMap, HashSet};

use syn::{Expr, Stmt};

use crate::{CallableValue, ObjectIdentity, SemanticValue, SemanticValueKind, join_branches};

use super::command_candidates::{dedup_commands, merge_command_cwds};
use super::pattern_bindings::{
    bind_rust_pattern, bind_unknown_patterns, restore_scope_bindings,
    rust_pattern_match_is_ambiguous, save_pattern_bindings,
};
use super::{RustValueAnalyzer, RustValueState, expr_key};

impl RustValueAnalyzer<'_, '_> {
    /// Join the reachable Rust if branches after restoring pattern bindings.
    pub(super) fn rust_if_value(
        &mut self,
        if_: &syn::ExprIf,
        state: &mut RustValueState,
    ) -> SemanticValue {
        let mut scoped_bindings = HashMap::new();
        let original;
        let mut then_state;
        let matched_pattern;
        let ambiguous_pattern;
        if let Expr::Let(let_) = &*if_.cond {
            let matched = self.expr(&let_.expr, state);
            original = state.clone();
            then_state = original.clone();
            save_pattern_bindings(
                &let_.pat,
                &then_state,
                &mut scoped_bindings,
                &self.fns.unit_variants,
            );
            let group = self.rust_branch_group(&let_.expr);
            matched_pattern = bind_rust_pattern(
                &let_.pat,
                &matched,
                &mut then_state,
                &group,
                None,
                &self.fns.unit_variants,
                self.value_limits,
            );
            ambiguous_pattern = !matched_pattern
                && rust_pattern_match_is_ambiguous(&let_.pat, &matched, &self.fns.unit_variants);
            if ambiguous_pattern {
                bind_unknown_patterns(
                    std::iter::once(&*let_.pat),
                    &mut then_state,
                    &group,
                    None,
                    &self.fns.unit_variants,
                    self.value_limits,
                );
            }
        } else {
            self.expr(&if_.cond, state);
            original = state.clone();
            then_state = original.clone();
            matched_pattern = true;
            ambiguous_pattern = false;
        }
        let then = (matched_pattern || ambiguous_pattern).then(|| {
            let value = self.block(&if_.then_branch, &mut then_state);
            restore_scope_bindings(&mut then_state, scoped_bindings);
            (
                if ambiguous_pattern {
                    SemanticValue::unresolved("if_let")
                } else {
                    value
                },
                then_state,
            )
        });
        let (else_value, else_state) = match &if_.else_branch {
            Some((_, expression)) => {
                let mut else_state = original.clone();
                let value = self.expr(expression, &mut else_state);
                (value, else_state)
            }
            None => (SemanticValue::unresolved("unit"), original),
        };
        if let Some((then_value, then_state)) = then {
            *state = join_rust_branch_states([then_state, else_state], self.value_limits);
            join_live_rust_values([then_value, else_value], self.value_limits)
        } else {
            *state = else_state;
            else_value
        }
    }

    /// Keep the values and state of Rust match arms that reach the join.
    pub(super) fn rust_match_value(
        &mut self,
        match_: &syn::ExprMatch,
        state: &mut RustValueState,
    ) -> SemanticValue {
        let matched = self.expr(&match_.expr, state);
        let group = self.rust_branch_group(&match_.expr);
        let original = state.clone();
        let mut values = Vec::new();
        let mut states = Vec::new();
        for arm in &match_.arms {
            let mut arm_state = original.clone();
            let mut scoped_bindings = HashMap::new();
            save_pattern_bindings(
                &arm.pat,
                &arm_state,
                &mut scoped_bindings,
                &self.fns.unit_variants,
            );
            let matched_pattern = bind_rust_pattern(
                &arm.pat,
                &matched,
                &mut arm_state,
                &group,
                None,
                &self.fns.unit_variants,
                self.value_limits,
            );
            let ambiguous_pattern = !matched_pattern
                && rust_pattern_match_is_ambiguous(&arm.pat, &matched, &self.fns.unit_variants);
            if !matched_pattern && !ambiguous_pattern {
                continue;
            }
            if let Some((_, guard)) = &arm.guard {
                self.expr(guard, &mut arm_state);
            }
            let value = self.expr(&arm.body, &mut arm_state);
            if !is_rust_never_value(&value) {
                values.push(if ambiguous_pattern {
                    SemanticValue::unresolved("match_arm")
                } else {
                    value
                });
                restore_scope_bindings(&mut arm_state, scoped_bindings);
                states.push(arm_state);
            }
        }
        if !states.is_empty() {
            *state = join_rust_branch_states(states, self.value_limits);
        }
        join_live_rust_values(values, self.value_limits)
    }

    /// Identify branch alternatives by the value expression's span in the current function.
    pub(super) fn rust_branch_group(&self, expr: &Expr) -> String {
        format!(
            "__effinterp_rust_branch:{}",
            self.rust_call_site_scope(expr_key(expr))
        )
    }
}

/// Join Rust values that did not diverge.
pub(super) fn join_live_rust_values(
    values: impl IntoIterator<Item = SemanticValue>,
    value_limits: crate::ValueLimits,
) -> SemanticValue {
    let values: Vec<_> = values
        .into_iter()
        .filter(|value| !is_rust_never_value(value))
        .collect();
    if values.is_empty() {
        rust_never_value()
    } else {
        join_branches(values, value_limits)
    }
}

/// Merge branch bindings together with their command and closure facts.
pub(super) fn join_rust_branch_states(
    states: impl IntoIterator<Item = RustValueState>,
    value_limits: crate::ValueLimits,
) -> RustValueState {
    let states: Vec<_> = states.into_iter().collect();
    let mut out = RustValueState::default();
    let names: HashSet<_> = states
        .iter()
        .flat_map(|state| state.values.keys().cloned())
        .collect();
    for name in names {
        let values: Vec<_> = states
            .iter()
            .filter_map(|state| state.values.get(&name).cloned())
            .collect();
        if !values.is_empty() {
            out.values
                .insert(name, join_live_rust_values(values, value_limits));
        }
    }
    for state in states {
        for (name, candidates) in state.commands {
            let target = out.commands.entry(name).or_default();
            target.cwd = if target.values.is_empty() {
                candidates.cwd
            } else {
                merge_command_cwds(target.cwd.take(), candidates.cwd, value_limits)
            };
            target.values.extend(candidates.values);
            target.widened |= candidates.widened;
            dedup_commands(target, value_limits);
        }
        for (name, captures) in state.closures {
            out.closures.entry(name).or_default().extend(captures);
        }
    }
    out
}

/// Recognize aliases that carry Rust branch group and choice evidence.
pub(in crate::lang::rust) fn is_rust_branch(name: &str) -> bool {
    name.starts_with("__effinterp_rust_branch:")
}

pub(super) fn rust_branch_value(name: &str, value: SemanticValue) -> SemanticValue {
    SemanticValue::new(SemanticValueKind::Alias {
        name: name.to_string(),
        value: Box::new(value),
    })
}

/// Scope Rust branch groups to one call site so alternatives from separate calls stay independent.
pub(in crate::lang) fn scope_rust_branch_groups(
    value: &SemanticValue,
    scope: &str,
) -> SemanticValue {
    let mut value = value.clone();
    scope_rust_branch_groups_at(&mut value, scope);
    if let SemanticValueKind::Union(alternatives) = &mut value.kind {
        for (choice, alternative) in alternatives.iter_mut().enumerate() {
            *alternative = rust_branch_value(
                &format!("__effinterp_rust_branch:{scope}:return:{choice}"),
                alternative.clone(),
            );
        }
    }
    value
}

fn scope_rust_branch_groups_at(value: &mut SemanticValue, scope: &str) {
    match &mut value.kind {
        SemanticValueKind::Union(values)
        | SemanticValueKind::Path { parts: values, .. }
        | SemanticValueKind::Join(values) => {
            for value in values {
                scope_rust_branch_groups_at(value, scope);
            }
        }
        SemanticValueKind::Process { argv, cwd, .. } => {
            for value in argv {
                scope_rust_branch_groups_at(value, scope);
            }
            if let Some(value) = cwd {
                scope_rust_branch_groups_at(value, scope);
            }
        }
        SemanticValueKind::Cwd(value) | SemanticValueKind::Exception(value) => {
            scope_rust_branch_groups_at(value, scope);
        }
        SemanticValueKind::Collection {
            elements,
            properties,
        } => {
            for value in elements {
                scope_rust_branch_groups_at(value, scope);
            }
            for value in properties.values_mut() {
                scope_rust_branch_groups_at(value, scope);
            }
        }
        SemanticValueKind::Property { base, .. } => {
            scope_rust_branch_groups_at(base, scope);
        }
        SemanticValueKind::Object(object) => {
            if let ObjectIdentity::Class { constructor, .. } = &mut object.identity {
                for argument in constructor {
                    scope_rust_branch_groups_at(&mut argument.value, scope);
                }
            }
            for value in object.properties.values_mut() {
                scope_rust_branch_groups_at(value, scope);
            }
        }
        SemanticValueKind::Callable(CallableValue::Closure { captures, .. }) => {
            for value in captures.values_mut() {
                scope_rust_branch_groups_at(value, scope);
            }
        }
        SemanticValueKind::Callable(CallableValue::BoundMethod { receiver, .. }) => {
            scope_rust_branch_groups_at(receiver, scope);
        }
        SemanticValueKind::Alias { name, value } => {
            let scoped = name
                .strip_prefix("__effinterp_rust_branch:")
                .and_then(|branch| branch.rsplit_once(':'))
                .map(|(group, choice)| format!("__effinterp_rust_branch:{scope}:{group}:{choice}"));
            if let Some(scoped) = scoped {
                *name = scoped;
            }
            scope_rust_branch_groups_at(value, scope);
        }
        _ => {}
    }
}

pub(super) fn rust_expression_diverges(expr: &Expr) -> bool {
    match expr {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Paren(paren) => rust_expression_diverges(&paren.expr),
        Expr::Group(group) => rust_expression_diverges(&group.expr),
        Expr::Block(block) => block
            .block
            .stmts
            .last()
            .is_some_and(|statement| match statement {
                Stmt::Expr(expr, _) => rust_expression_diverges(expr),
                _ => false,
            }),
        _ => false,
    }
}

pub(super) fn rust_never_value() -> SemanticValue {
    SemanticValue::new(SemanticValueKind::Alias {
        name: "rust_never".to_string(),
        value: Box::new(SemanticValue::unresolved("value")),
    })
}

pub(super) fn is_rust_never_value(value: &SemanticValue) -> bool {
    matches!(&value.kind, SemanticValueKind::Alias { name, .. } if name == "rust_never")
}
