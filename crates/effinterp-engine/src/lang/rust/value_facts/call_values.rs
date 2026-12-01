//! Rust call values and the call sites that supply cross-file results.

use std::collections::{HashMap, HashSet};

use syn::{Expr, Stmt};

use crate::{SemanticValue, SemanticValueKind, substitute_value_counted};

use crate::lang::rust::call_resolution::dispatch_types::PEEL_METHODS;
use crate::lang::rust::call_resolution::{RustFunctions, RustUseResolver, is_effectless_rust_call};
use crate::lang::rust::model::{is_known_api, rust_unwalked_call_value};
use crate::lang::rust::syntax::{
    chain_base_ident, mutated_base_ident, path_segments, single_ident, str_lit,
};

use super::aggregate_values::{
    peel_rust_wrapper, rust_collection_value, rust_shell_words_split_value, rust_split_first_value,
    rust_variant_value,
};
use super::branch_values::{rust_expression_diverges, scope_rust_branch_groups};
use super::closure_captures::rust_closure_captures;
use super::command_candidates::{
    append_command_argument, append_command_arguments, command_marker,
    command_method_preserves_executable_and_argv,
};
use super::path_values::{
    rust_path_constructor_type, rust_path_join, rust_path_parent, rust_path_value_is_trackable,
    rust_path_with_extension, rust_path_with_file_name, rust_std_path_receiver,
};
use super::pattern_bindings::match_preserves_scrutinee;
use super::{
    ExprKey, RustValueAnalyzer, RustValueState, expr_key, infer_rust_value_facts,
    invalidate_value_binding, span_key,
};

impl RustValueAnalyzer<'_, '_> {
    /// Recover Rust function call values using the local return cache and the call's arguments.
    pub(super) fn rust_function_call_value(
        &mut self,
        call: &syn::ExprCall,
        state: &mut RustValueState,
    ) -> SemanticValue {
        let captures: HashSet<_> = call
            .args
            .iter()
            .filter_map(|argument| rust_closure_captures(argument, state))
            .flatten()
            .collect();
        let arguments: Vec<_> = call
            .args
            .iter()
            .map(|argument| self.expr(argument, state))
            .collect();
        for name in captures {
            invalidate_value_binding(state, &name);
        }
        if let Some(captures) = rust_closure_captures(&call.func, state) {
            for name in captures {
                invalidate_value_binding(state, &name);
            }
            return SemanticValue::unresolved("closure_result");
        }
        let Some(segments) = path_segments(&call.func) else {
            return SemanticValue::unresolved("call");
        };
        let resolved = self.uses.resolve_use_path(&segments);
        let last = segments.last().map(String::as_str).unwrap_or_default();
        if matches!(resolved.as_str(), "std::env::var" | "std::env::var_os") {
            return call
                .args
                .first()
                .and_then(str_lit)
                .filter(|name| !name.is_empty())
                .map(|name| SemanticValue::new(SemanticValueKind::Environment(name)))
                .unwrap_or_else(|| SemanticValue::unresolved("environment"));
        }
        if matches!(last, "Ok" | "Err" | "Some") {
            return rust_variant_value(last, arguments);
        }
        if last == "None" {
            return rust_variant_value(last, Vec::new());
        }
        if matches!(last, "from" | "from_ref" | "new")
            && resolved
                .split("::")
                .any(|part| matches!(part, "String" | "Path" | "PathBuf" | "Box" | "Rc" | "Arc"))
        {
            let value = arguments
                .into_iter()
                .next()
                .unwrap_or_else(|| SemanticValue::unresolved("value"));
            return if let Some(ty) = rust_path_constructor_type(&resolved) {
                value.with_type(Some(ty))
            } else {
                value
            };
        }
        if resolved.ends_with("Vec::new") {
            return rust_collection_value(Vec::new());
        }
        if resolved == "shell_words::split" {
            return arguments
                .first()
                .map(|value| rust_shell_words_split_value(value, self.value_limits))
                .unwrap_or_else(|| SemanticValue::unresolved("collection"));
        }
        let local = match segments.as_slice() {
            [name] => Some(name.clone()),
            [typ, method] => Some(format!("{typ}.{method}")),
            _ => None,
        };
        if let Some(local) = local
            && let Some(function) = self.fns.get(&local)
        {
            let returns = infer_rust_value_facts(
                &local,
                self.fns,
                self.uses,
                self.visiting,
                self.cache,
                self.nodes,
                self.value_steps,
                self.depth + 1,
                self.value_limits,
            );
            if let Some(value) = returns {
                let value =
                    scope_rust_branch_groups(&value, &self.rust_call_site_scope(span_key(call)));
                let bindings: HashMap<_, _> =
                    function.params.iter().cloned().zip(arguments).collect();
                return substitute_value_counted(
                    &value,
                    &bindings,
                    self.value_limits,
                    self.value_steps,
                );
            }
        }
        if resolved == "grep_cli::resolve_binary" {
            return rust_variant_value(
                "Ok",
                vec![
                    arguments
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| SemanticValue::unresolved("text")),
                ],
            );
        }
        if last.chars().next().is_some_and(char::is_uppercase) {
            return rust_variant_value(last, arguments);
        }
        SemanticValue::unresolved("call")
    }

    /// Evaluate the Rust receiver and arguments before updating command or path bindings.
    pub(super) fn rust_method_call_value(
        &mut self,
        whole: &Expr,
        call: &syn::ExprMethodCall,
        state: &mut RustValueState,
    ) -> SemanticValue {
        let method = call.method.to_string();
        let mut command_state = matches!(
            method.as_str(),
            "arg" | "args" | "current_dir" | "spawn" | "output" | "status"
        )
        .then(|| state.clone());
        let captures: HashSet<_> = call
            .args
            .iter()
            .filter_map(|argument| rust_closure_captures(argument, state))
            .flatten()
            .collect();
        let receiver = self.expr(&call.receiver, state);
        let arguments: Vec<_> = call
            .args
            .iter()
            .map(|argument| self.expr(argument, state))
            .collect();
        for name in captures {
            invalidate_value_binding(state, &name);
        }
        let commands = command_state
            .as_mut()
            .and_then(|state| self.command_candidates(&call.receiver, state));
        if matches!(method.as_str(), "spawn" | "output" | "status")
            && let Some(commands) = commands.as_ref()
        {
            self.facts
                .commands
                .insert(expr_key(whole), commands.clone());
            return SemanticValue::unresolved("process_result");
        }
        if matches!(method.as_str(), "arg" | "args" | "current_dir")
            && let Some(mut commands) = commands
        {
            if method == "arg" {
                if let Some(argument) = arguments.first() {
                    append_command_argument(&mut commands, argument, self.value_limits);
                }
            } else if method == "args"
                && let Some(argument) = arguments.first()
            {
                append_command_arguments(&mut commands, argument, self.value_limits);
            } else if let Some((argument_expr, argument)) = call.args.first().zip(arguments.first())
            {
                commands.cwd = Some(rust_unwalked_call_value(argument_expr, argument.clone()));
            }
            if let Some(name) = chain_base_ident(&call.receiver)
                && state.commands.contains_key(&name)
            {
                state.commands.insert(name, commands.clone());
            }
            return command_marker(commands);
        }
        match method.as_str() {
            "unwrap" | "expect" | "ok" => {
                peel_rust_wrapper(receiver, &["Ok", "Some"], self.value_limits)
            }
            "map_err" | "clone" | "as_ref" | "as_mut" | "as_str" | "to_owned" | "to_string"
            | "as_path" | "to_path_buf" | "into" | "iter" | "into_iter" => receiver,
            "to_vec" => receiver,
            "split_first" => rust_split_first_value(&receiver, self.value_limits),
            "join" if rust_std_path_receiver(&receiver) => arguments
                .first()
                .map(|argument| rust_path_join(&receiver, argument))
                .unwrap_or_else(|| SemanticValue::unresolved("filesystem")),
            "push" => {
                if let Expr::Path(path) = &*call.receiver
                    && let Some(name) = single_ident(&path.path)
                    && let Some(argument) = arguments.first()
                    && rust_std_path_receiver(&receiver)
                    && rust_path_value_is_trackable(&receiver)
                {
                    state
                        .values
                        .insert(name, rust_path_join(&receiver, argument));
                } else if let Some(name) = mutated_base_ident(&call.receiver) {
                    invalidate_value_binding(state, &name);
                }
                SemanticValue::unresolved("unit")
            }
            "parent" if rust_std_path_receiver(&receiver) => rust_path_parent(&receiver),
            "with_extension" if rust_std_path_receiver(&receiver) => arguments
                .first()
                .map(|extension| rust_path_with_extension(&receiver, extension))
                .unwrap_or_else(|| SemanticValue::unresolved("filesystem")),
            "with_file_name" if rust_std_path_receiver(&receiver) => arguments
                .first()
                .map(|name| rust_path_with_file_name(&receiver, name))
                .unwrap_or_else(|| SemanticValue::unresolved("filesystem")),
            _ => {
                if let Some(name) = mutated_base_ident(&call.receiver)
                    && (!state.commands.contains_key(&name)
                        || !command_method_preserves_executable_and_argv(&method))
                {
                    invalidate_value_binding(state, &name);
                }
                SemanticValue::unresolved("method_result")
            }
        }
    }

    /// Distinguish call sites by source, function and byte span.
    pub(super) fn rust_call_site_scope(&self, (start, end): ExprKey) -> String {
        format!(
            "__effinterp_rust_call:{:016x}:{}:{start}:{end}",
            self.uses.source_id, self.function
        )
    }
}

/// Key a cross-file call result only when every contributing path points to the same call site.
pub(in crate::lang::rust) fn cross_file_value_call_key(
    expr: &Expr,
    fns: &RustFunctions<'_>,
    uses: &RustUseResolver,
) -> Option<ExprKey> {
    match expr {
        Expr::Try(try_) => cross_file_value_call_key(&try_.expr, fns, uses),
        Expr::Paren(paren) => cross_file_value_call_key(&paren.expr, fns, uses),
        Expr::Reference(reference) => cross_file_value_call_key(&reference.expr, fns, uses),
        Expr::MethodCall(call) if PEEL_METHODS.contains(&call.method.to_string().as_str()) => {
            cross_file_value_call_key(&call.receiver, fns, uses)
        }
        Expr::Match(match_) if match_preserves_scrutinee(match_, &fns.unit_variants) => {
            cross_file_value_call_key(&match_.expr, fns, uses)
        }
        Expr::Match(match_) => {
            let mut selected = None;
            for arm in &match_.arms {
                if rust_expression_diverges(&arm.body) {
                    continue;
                }
                let key = cross_file_value_call_key(&arm.body, fns, uses)?;
                if selected.is_some_and(|selected| selected != key) {
                    return None;
                }
                selected = Some(key);
            }
            selected
        }
        Expr::Block(block) => block
            .block
            .stmts
            .last()
            .and_then(|statement| match statement {
                Stmt::Expr(expr, _) => cross_file_value_call_key(expr, fns, uses),
                _ => None,
            }),
        Expr::Call(call) => {
            let segments = path_segments(&call.func)?;
            let resolved = uses.resolve_use_path(&segments);
            let local = match segments.as_slice() {
                [name] => fns.get(name).is_some(),
                [typ, method] => fns.get(&format!("{typ}.{method}")).is_some(),
                _ => false,
            };
            (!local
                && !is_known_api(&resolved)
                && !resolved.starts_with("std::")
                && resolved != "shell_words::split"
                && resolved != "grep_cli::resolve_binary"
                && !is_effectless_rust_call(
                    segments.last().map(String::as_str).unwrap_or_default(),
                ))
            .then(|| expr_key(expr))
        }
        _ => None,
    }
}
