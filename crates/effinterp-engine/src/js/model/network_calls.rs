//! JavaScript HTTP requests, fetch responses, and server listeners.

use effinterp_proto::{Effect, Modality, Operation, ResourceExpr, ResourceIdentity};
use oxc_ast::ast::{CallExpression, Expression};

use crate::SemanticValue;
use crate::js::call_arguments::{argument_expr, logical_call_argument};
use crate::js::expression_values::unparen;
use crate::js::flow_tracking::ResponseKind;
use crate::js::literal_members::object_property;
use crate::js::resolve;
use crate::js::source_string_state::SourceStringState;
use crate::js::walker::JsWalker;
use crate::value::unresolved_resource;

/// Lower a literal network argument, preserving uncertainty when it names no endpoint.
pub(in crate::js) fn network_source_literal(value: &str) -> ResourceExpr {
    let resource = SemanticValue::source_literal(value).lower_resource();
    if matches!(
        resource,
        ResourceExpr::Concrete {
            identity: ResourceIdentity::NetworkEndpoint { .. }
        }
    ) {
        resource
    } else {
        unresolved_resource("network")
    }
}

/// Classify modeled JavaScript HTTP calls by their literal method or request body.
fn js_http_call_operation(function: &str, call: &CallExpression<'_>) -> &'static str {
    let options = match function {
        "fetch" => call.arguments.get(1).and_then(argument_expr),
        "request" => call
            .arguments
            .first()
            .and_then(argument_expr)
            .filter(|expr| matches!(unparen(expr), Expression::ObjectExpression(_)))
            .or_else(|| call.arguments.get(1).and_then(argument_expr)),
        _ => None,
    };
    let uploads = options.is_some_and(|options| {
        object_property(options, "method")
            .and_then(|method| match unparen(method) {
                Expression::StringLiteral(value) => Some(value.value.as_str()),
                _ => None,
            })
            .is_some_and(|method| {
                ["POST", "PUT", "PATCH"]
                    .iter()
                    .any(|write| method.eq_ignore_ascii_case(write))
            })
            || object_property(options, "body").is_some()
    });
    if uploads {
        "network.upload"
    } else {
        "network.request"
    }
}

/// Whether an expression is a `createServer(...)` call — bare or as a member
/// (`http.createServer`, `httpServer.createServer`). Creating a server is what
/// the name says regardless of which module wraps it.
pub(in crate::js) fn is_create_server(expr: &Expression) -> bool {
    let Expression::CallExpression(call) = expr else {
        return false;
    };
    match unparen(&call.callee) {
        Expression::Identifier(id) => id.name.as_str() == "createServer",
        Expression::StaticMemberExpression(m) => m.property.name.as_str() == "createServer",
        _ => false,
    }
}

impl<'a> JsWalker<'_, 'a> {
    /// Model a listener only when the receiver is a known createServer handle.
    pub(super) fn model_server_listen(&mut self, call: &CallExpression<'a>) -> bool {
        if let Expression::StaticMemberExpression(m) = unparen(&call.callee)
            && m.property.name.as_str() == "listen"
            && self.is_server_handle(&m.object)
        {
            let node = self.span_node(call.span);
            self.builder.effect(Effect {
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                id: Default::default(),
                operation: Operation::new("network.listen"),
                resource: unresolved_resource("network"),
                attributes: Default::default(),
                modality: Modality::May,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: effinterp_proto::ExecutionNodeRef(0),
                provenance: vec![node],
            });
            return true;
        }
        false
    }

    /// Whether an expression evaluates to a server handle: a tracked local, or
    /// a direct `<x>.createServer(...)` chain.
    fn is_server_handle(&self, expr: &Expression<'a>) -> bool {
        match unparen(expr) {
            Expression::Identifier(id) => self.server_vars.contains(id.name.as_str()),
            other => is_create_server(other),
        }
    }

    /// Model an HTTP request using the first argument's saved source-string state.
    pub(super) fn model_js_http_call(
        &mut self,
        function: &str,
        call: &CallExpression<'a>,
        argument_states: &[SourceStringState],
    ) {
        let node = self.span_node(call.span);
        let argument = logical_call_argument(&call.arguments, 0);
        let argument_state =
            argument.and_then(|(_, syntax_index)| argument_states.get(syntax_index));
        let resource = match argument.and_then(|(expr, _)| expr) {
            Some(expr) => match self.sink_string_concatenation(expr, "network", argument_state) {
                Some(resource) => resource,
                None => {
                    if self.is_string_concatenation_at(expr, argument_state) {
                        self.unmodeled_dynamic(
                            call.span,
                            "network argument concatenation is not statically bounded",
                        );
                    }
                    match unparen(expr) {
                        Expression::Identifier(id) => argument_state
                            .map_or(&self.source_env, |state| &state.source_env)
                            .get(id.name.as_str())
                            .and_then(|resource| match resource {
                                ResourceExpr::Literal { value } => {
                                    Some(network_source_literal(value))
                                }
                                _ => None,
                            })
                            .unwrap_or_else(|| resolve::js_url_resource(expr)),
                        _ => resolve::js_url_resource(expr),
                    }
                }
            },
            _ => {
                if self.logical_call_argument_has_concatenation(&call.arguments, 0, argument_states)
                {
                    self.unmodeled_dynamic(
                        call.span,
                        "network argument concatenation is not statically bounded",
                    );
                }
                unresolved_resource("network")
            }
        };
        self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(js_http_call_operation(function, call)),
            resource,
            attributes: Default::default(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node],
        });
    }

    /// Whether an expression is a fetch `Response` object: the awaited or
    /// settled result of a `fetch` call, or a local holding one.
    pub(in crate::js) fn fetch_response_kind(&self, expr: &Expression<'a>) -> Option<ResponseKind> {
        match unparen(expr) {
            Expression::AwaitExpression(awaited) => self.fetch_response_kind(&awaited.argument),
            Expression::Identifier(id) => self.response_vars.get(id.name.as_str()).copied(),
            Expression::CallExpression(call) => self
                .resolve_effect_callee(&call.callee)
                .is_some_and(|callee| {
                    callee.function == "fetch"
                        && matches!(
                            callee.module.as_str(),
                            "__global__" | "node-fetch" | "node-fetch-native"
                        )
                })
                .then_some(ResponseKind::Fetch),
            _ => None,
        }
    }
}
