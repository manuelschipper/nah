use effinterp_proto::ResourceExpr;
use oxc_ast::ast::{Argument, CallExpression, Expression};

use super::JsSummaryVisitor;
use crate::js::bindings::CalleeBinding;
use crate::js::call_arguments::argument_expr;
use crate::js::expression_values::{cooked_template_string, unparen};
use crate::js::resolve;
use crate::module_summary::{CallEdge, CallResult};
use crate::value::unresolved_resource;
use crate::{SemanticValue, ValueArgument, ValueOrigin, merge_arguments, positional_arguments};

impl<'a> JsSummaryVisitor<'_, 'a> {
    /// Record an outgoing call for cross-file resolution: the callee as written
    /// and its arguments resolved in terms of this function's parameters.
    pub(super) fn record_call_edge(&mut self, callee: &Expression<'a>, call: &CallExpression<'a>) {
        let Some(name) = call_edge_callee_name(callee) else {
            self.record_opaque_boundary("call to an unnameable callee");
            return;
        };
        if self.bindings.member_was_reassigned(&name) {
            return;
        }
        let names = self.dynamic_callee_names(&name);
        let dynamic_namespace = names.iter().any(|candidate| candidate != &name);
        let origin = self.origin_for_node(call);
        let args: Vec<_> = call
            .arguments
            .iter()
            .map(|a| self.call_argument_value(a))
            .collect();
        let mut arguments = positional_arguments(args);
        let mut callback_args = self.callback_fn_args(call);
        for (index, argument) in call.arguments.iter().enumerate() {
            let Some(Expression::StaticMemberExpression(member)) =
                argument.as_expression().map(unparen)
            else {
                continue;
            };
            let Expression::Identifier(object) = unparen(&member.object) else {
                continue;
            };
            let Some(producer) = self.returned_objects.get(object.name.as_str()) else {
                continue;
            };
            let function = format!("{producer}.{}", member.property.name.as_str());
            if self.returned_methods.contains(&function) {
                callback_args.push(ValueArgument {
                    name: None,
                    index,
                    value: SemanticValue::callable(function),
                });
            }
        }
        merge_arguments(&mut arguments, callback_args);
        merge_arguments(&mut arguments, self.call_object_arguments(call));
        let receiver = (!dynamic_namespace)
            .then(|| self.call_receiver(callee))
            .flatten();
        let binds = self.pending_binds.take().unwrap_or_default();
        let results = if binds.is_empty() {
            vec![CallResult::new(0, None, Some(origin), None)]
        } else {
            binds
                .into_iter()
                .map(|(index, binding)| {
                    CallResult::new(index, Some(binding), Some(origin.clone()), None)
                })
                .collect()
        };
        let binding = match unparen(callee) {
            Expression::Identifier(id) => self
                .bindings
                .reference_bindings
                .get(&id.span.start)
                .copied(),
            _ => None,
        };
        for name in names {
            self.calls.push(CallEdge {
                condition: None,
                call_site: None,
                callee: name,
                arguments: arguments.clone(),
                awaited: self.dynamic_chained_calls.contains(&call.span.start),
                effects_propagated: false,
                external_inert: None,
                lifecycle_registration: false,
                dynamic_target: matches!(
                    binding,
                    Some(CalleeBinding::Opaque | CalleeBinding::Rebound)
                ),
                callee_span: match binding {
                    Some(CalleeBinding::Function(span)) => Some(span),
                    _ => None,
                },
                receiver: receiver.clone(),
                results: results.clone(),
                writes: Vec::new(),
            });
        }
    }

    /// Reuse the same site ordinal whenever the walk revisits this AST node.
    pub(super) fn origin_for_node<T>(&mut self, node: &T) -> ValueOrigin {
        let key = node as *const T as usize;
        if let Some(origin) = self.site_origins.get(&key) {
            return origin.clone();
        }
        let origin = ValueOrigin::Site {
            file: self.fact_file.clone(),
            function: self.fact_function.clone(),
            ordinal: self.site_ordinal,
            result_index: 0,
        };
        self.site_ordinal += 1;
        self.site_origins.insert(key, origin.clone());
        origin
    }

    /// Prefer proven environment paths before resolving the filesystem resource.
    pub(super) fn call_argument_resource(&self, arg: &Argument<'a>) -> ResourceExpr {
        match argument_expr(arg) {
            Some(expr) => crate::js::source_string::summary_environment_path(
                expr,
                &self.param_env,
                self.process_runtime,
                self.bindings,
            )
            .unwrap_or_else(|| {
                resolve::js_fs_resource(expr, None, None, &self.param_env, self.bindings)
            }),
            None => unresolved_resource("filesystem"),
        }
    }

    /// Preserve source text for literal strings, including cooked templates.
    pub(super) fn call_argument_value(&self, arg: &Argument<'a>) -> SemanticValue {
        match argument_expr(arg).map(unparen) {
            Some(Expression::StringLiteral(value)) => {
                SemanticValue::source_literal(value.value.as_str())
            }
            Some(Expression::TemplateLiteral(value)) if value.expressions.is_empty() => {
                cooked_template_string(value).map_or_else(
                    || SemanticValue::from(self.call_argument_resource(arg)),
                    SemanticValue::source_literal,
                )
            }
            _ => SemanticValue::from(self.call_argument_resource(arg)),
        }
    }
}

/// The callee as written: an identifier name, or a dotted `base.prop` member
/// path. None for a computed or otherwise unnameable callee.
pub(super) fn call_edge_callee_name(expr: &Expression) -> Option<String> {
    match unparen(expr) {
        Expression::Identifier(id) => Some(id.name.as_str().to_string()),
        Expression::StaticMemberExpression(m) => {
            let base = call_edge_callee_name(&m.object)?;
            Some(format!("{base}.{}", m.property.name.as_str()))
        }
        // `cli.command('init').action(init)` — skip the call so the chain
        // still names the method that received the callback.
        Expression::CallExpression(c) => call_edge_callee_name(&c.callee),
        _ => None,
    }
}
