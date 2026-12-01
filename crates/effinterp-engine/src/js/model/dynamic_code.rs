//! JavaScript source compiled or evaluated by the running interpreter.

use effinterp_proto::{AttrValue, Effect, Modality, Operation, ResourceExpr, Subject};
use oxc_ast::ast::{Argument, CallExpression, Expression};
use oxc_span::Span;

use crate::js::call_arguments::argument_expr;
use crate::js::expression_values::unparen;
use crate::js::resolve;
use crate::js::walker::JsWalker;
use crate::nest::Transition;
use crate::word::Word;

/// `vm` functions that take their first argument as code: the `runIn*`
/// family runs it, `compileFunction` only compiles it.
pub(super) fn is_vm_code_call(module: &str, function: &str) -> bool {
    module == "vm"
        && matches!(
            function,
            "runInThisContext" | "runInNewContext" | "runInContext" | "compileFunction"
        )
}

impl<'a> JsWalker<'_, 'a> {
    /// The source argument of an evaluation. The other arguments supply
    /// data or options, such as the sandbox passed to a vm call.
    pub(in crate::js) fn evaluated_code_arguments<'b>(
        &self,
        call: &'b CallExpression<'a>,
    ) -> Option<&'b [Argument<'a>]> {
        let evaluates = resolve::js_dynamic_exec_kind(&call.callee) == Some("eval")
            || self
                .resolve_effect_callee(&call.callee)
                .is_some_and(|callee| {
                    is_vm_code_call(&callee.module, &callee.function)
                        && callee.function != "compileFunction"
                });
        evaluates.then(|| &call.arguments[..call.arguments.len().min(1)])
    }

    /// Visit literal eval source in its original dialect. A Function call only compiles.
    pub(super) fn model_dynamic_exec_call(&mut self, kind: &str, call: &CallExpression<'a>) {
        // A literal `eval` body is source this frontend can read, so it
        // is entered like any other nested program. Only a string the
        // runtime supplies stays opaque.
        let body = (kind == "eval")
            .then(|| call.arguments.first().and_then(argument_expr))
            .flatten()
            .map(|expr| self.js_expression_word(expr));
        let runs = kind == "eval"
            && self.bindings.is_runtime_code(&call.callee)
            && call
                .arguments
                .first()
                .and_then(argument_expr)
                .is_none_or(|code| self.fetch_response_kind(code).is_none());
        match body.as_ref().and_then(Word::as_literal) {
            Some(source) => self.nest_eval_source(source, call.span, runs.then_some(&call.callee)),
            None if runs => self.record_dynamic_js_code_execution(call.span, kind),
            // `Function(...)` compiles only; a replaced `eval` is unknown,
            // and a `Response` object is not the fetched source.
            None => self.opaque(call.span, kind),
        }
    }

    /// A vm compileFunction call keeps an opaque boundary without running its code.
    pub(super) fn model_vm_code_call(&mut self, function: &str, call: &CallExpression<'a>) {
        if function == "compileFunction" {
            self.opaque(call.span, "vm code");
            return;
        }
        let body = call
            .arguments
            .first()
            .and_then(argument_expr)
            .map(|expr| self.js_expression_word(expr));
        match body.as_ref().and_then(Word::as_literal) {
            Some(source) => self.nest_eval_source(source, call.span, None),
            None => self.record_dynamic_js_code_execution(call.span, "vm code"),
        }
    }

    /// Code the runtime supplies at an `eval`-like sink runs in this process.
    /// The code itself stays unknown, so the sink keeps its dynamic-code
    /// boundary; the execution lets a flow into the code argument, such as a
    /// fetched response body, be seen.
    pub(in crate::js) fn record_dynamic_js_code_execution(&mut self, span: Span, detail: &str) {
        self.opaque(span, detail);
        self.record_js_code_execution(span);
    }

    /// The code arguments of an expression that compiles a function without
    /// running it: `new Function(...)`, `Function(...)` or
    /// `vm.compileFunction(...)`. The code runs where the result is called.
    pub(in crate::js) fn compiled_js_code_arguments<'e>(
        &self,
        expr: &'e Expression<'a>,
    ) -> Option<&'e [oxc_ast::ast::Argument<'a>]> {
        match unparen(expr) {
            Expression::NewExpression(new_expr)
                if self.bindings.is_runtime_code(&new_expr.callee)
                    && resolve::is_js_function_constructor(new_expr)
                    && !self
                        .bindings
                        .dynamic_imports
                        .is_transparent_import_constructor(new_expr) =>
            {
                Some(&new_expr.arguments)
            }
            Expression::CallExpression(call)
                if self.bindings.is_runtime_code(&call.callee)
                    && resolve::js_dynamic_exec_kind(&call.callee) == Some("Function") =>
            {
                Some(&call.arguments)
            }
            Expression::CallExpression(call)
                if self
                    .resolve_effect_callee(&call.callee)
                    .is_some_and(|c| c.module == "vm" && c.function == "compileFunction") =>
            {
                Some(&call.arguments)
            }
            _ => None,
        }
    }

    /// Code reaching `eval`-like sinks runs inside the interpreter process
    /// that runs this program, such as `node`.
    pub(in crate::js) fn record_js_code_execution(&mut self, span: Span) {
        self.record_code_execution(span, self.js_interpreter_resource());
    }

    pub(super) fn record_code_execution(&mut self, span: Span, resource: ResourceExpr) {
        let node = self.span_node(span);
        self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("process.code_execution"),
            resource,
            attributes: [("source".to_string(), AttrValue::String("argument".into()))]
                .into_iter()
                .collect(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node],
        });
    }

    /// Enter source this program evaluates at runtime as a nested program of
    /// the same language and dialect.
    fn nest_eval_source(&mut self, source: &str, span: Span, eval: Option<&Expression<'a>>) {
        let node = self.span_node(span);
        let mut transition = self.after_chdir(
            Transition::file(Subject::Source {
                language: "js".to_string(),
                dialect: Some(self.dialect),
                source: source.to_string(),
                cwd: self.current_js_cwd().map(str::to_string),
                context: Default::default(),
            })
            .source_cwd(self.nest.current_source_cwd().as_deref())
            .runtime_cwd(self.nest.current_runtime_cwd().as_deref())
            .cwd(
                self.builder.current_execution_cwd(),
                self.nest.current_cwd_node(),
            ),
        );
        if let Some(Expression::Identifier(eval)) = eval.map(unparen)
            && self.nest.follows_js_dependencies(self.builder)
        {
            let require_shadowed = eval.reference_id.get().is_some_and(|reference| {
                let scope = self.scoping.get_reference(reference).scope_id();
                self.scoping.find_binding(scope, "require".into()).is_some()
            });
            transition = transition
                .direct_js_eval(self.bindings.require_shadowed || require_shadowed)
                .source_cwd(self.nest.current_source_cwd().as_deref())
                .argv(self.builder.current_execution_argv().to_vec());
        }
        self.nest
            .nest(self.builder, transition, &[node], self.depth);
    }
}
