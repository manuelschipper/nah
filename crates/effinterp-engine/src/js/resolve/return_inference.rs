//! JavaScript return expressions and the resource a local call returns.

use effinterp_proto::ResourceExpr;
use oxc_ast::ast::{Argument, Expression, Statement};

use super::JsResourceBindings;
use super::argument_resources::js_fs_resource;
use crate::js::bindings::Bindings;
use crate::js::call_arguments::logical_call_argument;
use crate::js::callable_bindings::resolve_callable;
use crate::js::collect;
use crate::js::expression_values::unparen;
use crate::js::walker::JsWalker;
use crate::summary::{bind_positional, is_resolvable};
use crate::value::unresolved_resource;

/// Gather return expressions in a body, stopping at nested functions and classes.
/// A valueless return sets `saw_bare` and disqualifies return resource inference.
pub(in crate::js) fn collect_js_return_expressions<'a>(
    stmts: &'a [Statement<'a>],
    out: &mut Vec<&'a Expression<'a>>,
    saw_bare: &mut bool,
) {
    for stmt in stmts {
        collect_return_expressions_in_statement(stmt, out, saw_bare);
    }
}

fn collect_return_expressions_in_statement<'a>(
    stmt: &'a Statement<'a>,
    out: &mut Vec<&'a Expression<'a>>,
    saw_bare: &mut bool,
) {
    match stmt {
        Statement::ReturnStatement(r) => match &r.argument {
            Some(e) => out.push(e),
            None => *saw_bare = true,
        },
        Statement::BlockStatement(b) => collect_js_return_expressions(&b.body, out, saw_bare),
        Statement::IfStatement(s) => {
            collect_return_expressions_in_statement(&s.consequent, out, saw_bare);
            if let Some(alt) = &s.alternate {
                collect_return_expressions_in_statement(alt, out, saw_bare);
            }
        }
        Statement::ForStatement(s) => {
            collect_return_expressions_in_statement(&s.body, out, saw_bare)
        }
        Statement::ForInStatement(s) => {
            collect_return_expressions_in_statement(&s.body, out, saw_bare)
        }
        Statement::ForOfStatement(s) => {
            collect_return_expressions_in_statement(&s.body, out, saw_bare)
        }
        Statement::WhileStatement(s) => {
            collect_return_expressions_in_statement(&s.body, out, saw_bare)
        }
        Statement::DoWhileStatement(s) => {
            collect_return_expressions_in_statement(&s.body, out, saw_bare)
        }
        Statement::LabeledStatement(s) => {
            collect_return_expressions_in_statement(&s.body, out, saw_bare)
        }
        Statement::TryStatement(s) => {
            collect_js_return_expressions(&s.block.body, out, saw_bare);
            if let Some(h) = &s.handler {
                collect_js_return_expressions(&h.body.body, out, saw_bare);
            }
            if let Some(f) = &s.finalizer {
                collect_js_return_expressions(&f.body, out, saw_bare);
            }
        }
        Statement::SwitchStatement(s) => {
            for case in &s.cases {
                collect_js_return_expressions(&case.consequent, out, saw_bare);
            }
        }
        // Nested functions and classes are separate scopes.
        _ => {}
    }
}

/// The resource a function returns, expressed under `env` (which binds the
/// function's parameters — to symbolic `Parameter` nodes when summarizing, or
/// to caller arguments when tracking a call). `Some` only when every `return`
/// lowers to the same usable resource; divergent, absent, valueless, or
/// unresolvable returns yield `None`.
pub(in crate::js) fn infer_js_return_resource(
    body: &[Statement],
    runtime_cwd: Option<ResourceExpr>,
    source_cwd: Option<&str>,
    env: &JsResourceBindings,
    bindings: &Bindings,
) -> Option<ResourceExpr> {
    let mut values = Vec::new();
    let mut saw_bare = false;
    collect_js_return_expressions(body, &mut values, &mut saw_bare);
    if saw_bare || values.is_empty() {
        return None;
    }
    let mut resolved: Vec<ResourceExpr> = values
        .iter()
        .map(|e| js_fs_resource(e, runtime_cwd.clone(), source_cwd, env, bindings))
        .collect();
    let first = resolved.remove(0);
    if !is_resolvable(&first) || resolved.iter().any(|r| *r != first) {
        return None;
    }
    Some(first)
}

impl<'a> JsWalker<'_, 'a> {
    /// The resource a variable refers to after `= init`, or None to drop any
    /// stale tracking for it: the return of a call into a local function whose
    /// return resolves, otherwise `init` lowered as a path when that resolves.
    pub(in crate::js) fn tracked_path_resource(
        &self,
        init: &Expression<'a>,
    ) -> Option<ResourceExpr> {
        if let Expression::CallExpression(call) = unparen(init)
            && let Expression::Identifier(id) = unparen(&call.callee)
            && let Some(info) = resolve_callable(
                self.functions,
                &self.callable_env,
                id.name.as_str(),
                call.span,
            )
        {
            return self.call_return_resource(info, &call.arguments);
        }
        let resolved = js_fs_resource(
            init,
            self.runtime_cwd_resource.clone(),
            self.source_cwd,
            &self.param_env,
            self.bindings,
        );
        (!matches!(resolved, ResourceExpr::Unresolved { .. })).then_some(resolved)
    }

    /// Track a return or path relative to the caller before applying its cwd.
    pub(in crate::js) fn tracked_path_without_cwd(
        &self,
        init: &Expression<'a>,
    ) -> Option<ResourceExpr> {
        if let Expression::CallExpression(call) = unparen(init)
            && let Expression::Identifier(id) = unparen(&call.callee)
            && let Some(info) = resolve_callable(
                self.functions,
                &self.callable_env,
                id.name.as_str(),
                call.span,
            )
        {
            return self.call_return_cwd_resource(info, &call.arguments);
        }
        let resolved = js_fs_resource(
            init,
            None,
            self.source_cwd,
            &self.cwd_param_env,
            self.bindings,
        );
        (!matches!(resolved, ResourceExpr::Unresolved { .. })).then_some(resolved)
    }

    /// The resource a call into a local function returns: resolve the caller's
    /// arguments in the current scope, bind them to the callee's parameters
    /// (over the live module bindings), and infer the callee's return under that
    /// environment. None when the return is not a single resolvable resource.
    fn call_return_resource(
        &self,
        info: &collect::FnInfo<'a>,
        args: &[Argument<'a>],
    ) -> Option<ResourceExpr> {
        if info.is_async || info.is_generator {
            return None;
        }
        let arg_exprs: Vec<ResourceExpr> = (0..info.params.len())
            .map(|index| {
                logical_call_argument(args, index)
                    .and_then(|(argument, _)| argument)
                    .map_or(unresolved_resource("filesystem"), |argument| {
                        self.argument_path_resource(argument, None)
                    })
            })
            .collect();
        let mut env = self.module_env.clone();
        for name in &info.param_bindings {
            env.remove(name);
        }
        env.extend(bind_positional(&info.params, &arg_exprs));
        infer_js_return_resource(
            &info.body.statements,
            self.runtime_cwd_resource.clone(),
            self.source_cwd,
            &env,
            self.bindings,
        )
    }

    fn call_return_cwd_resource(
        &self,
        info: &collect::FnInfo<'a>,
        args: &[Argument<'a>],
    ) -> Option<ResourceExpr> {
        if info.is_async || info.is_generator {
            return None;
        }
        let arg_exprs: Vec<ResourceExpr> = (0..info.params.len())
            .map(|index| {
                logical_call_argument(args, index)
                    .and_then(|(argument, _)| argument)
                    .map_or(unresolved_resource("filesystem"), |argument| {
                        js_fs_resource(
                            argument,
                            None,
                            self.source_cwd,
                            &self.cwd_param_env,
                            self.bindings,
                        )
                    })
            })
            .collect();
        let mut env = self.cwd_consts.clone();
        for name in &info.param_bindings {
            env.remove(name);
        }
        env.extend(bind_positional(&info.params, &arg_exprs));
        infer_js_return_resource(
            &info.body.statements,
            None,
            self.source_cwd,
            &env,
            self.bindings,
        )
    }
}
