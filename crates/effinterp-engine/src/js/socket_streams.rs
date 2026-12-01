//! Where the bytes a Node `net` connection receives go when the program pipes
//! the socket into a child process: `s = net.connect(port, host)` opens the
//! connection, `sh = child_process.spawn("/bin/sh")` starts a child whose
//! standard input is a pipe, and `s.pipe(sh.stdin)` feeds the connection to
//! that input, so the code the child's shell reads from standard input
//! arrives over the network. The connection and the child are followed
//! through the bindings their calls initialize, and only through bindings
//! the program never writes again; any other use of the socket keeps its
//! ordinary walk.

use effinterp_proto::{
    Effect, ExecutionNodeRef, Modality, Operation, ResourceExpr, ResourceIdentity,
};
use oxc_ast::ast::{ArrayExpressionElement, CallExpression, Expression, IdentifierReference};
use oxc_semantic::SymbolId;

use super::call_arguments::argument_expr;
use super::expression_values::unparen;
use super::literal_members::{
    ObjectPropertyProjection, object_property, object_property_projection,
};
use super::model::object_literals::JsObjectLiteralBindings;
use super::model::subprocess::subprocess_options_index;
use super::walker::JsWalker;
use crate::resource_transfer::TransferBinding;
use crate::value::unresolved_resource;

/// What a call's result, and a binding it initializes, is to this module.
#[derive(Clone)]
pub(super) enum StreamHandle {
    /// A `net` socket, with the `network.connect` effect that opened it.
    Socket(u32),
    /// A child process whose standard input is a pipe: the execution node
    /// its launch created and the effects the launch emitted.
    Child {
        root: ExecutionNodeRef,
        effects: std::ops::Range<usize>,
    },
}

/// Whether `module.function` opens a client connection.
pub(super) fn is_net_connect(module: &str, function: &str) -> bool {
    module == "net" && matches!(function, "connect" | "createConnection")
}

/// Whether the child a `child_process` call returns has a `stdin` pipe.
/// `exec` and `execFile` always pipe it. `spawn` does unless its options
/// say otherwise, so it counts only with no options or literal options
/// whose `stdio` (or its first entry) is absent, `pipe` or `overlapped`.
pub(super) fn returns_piped_child(
    function: &str,
    call: &CallExpression<'_>,
    bindings: &JsObjectLiteralBindings,
) -> bool {
    match function {
        "exec" | "execFile" => true,
        "spawn" => {
            let Some(options) = call.arguments.get(subprocess_options_index(call, bindings)) else {
                return true;
            };
            let Some(options) = argument_expr(options) else {
                return false;
            };
            let piped = |value: &Expression<'_>| match unparen(value) {
                Expression::StringLiteral(mode) => {
                    matches!(mode.value.as_str(), "pipe" | "overlapped")
                }
                Expression::NullLiteral(_) => true,
                Expression::Identifier(name) => name.name == "undefined",
                _ => false,
            };
            match object_property_projection(options, "stdio") {
                ObjectPropertyProjection::Missing => {
                    matches!(unparen(options), Expression::ObjectExpression(_))
                }
                ObjectPropertyProjection::Value(Expression::ArrayExpression(stdio)) => {
                    match stdio.elements.first() {
                        None | Some(ArrayExpressionElement::Elision(_)) => true,
                        Some(ArrayExpressionElement::SpreadElement(_)) => false,
                        Some(first) => first.as_expression().is_some_and(piped),
                    }
                }
                ObjectPropertyProjection::Value(stdio) => piped(stdio),
                ObjectPropertyProjection::Unbounded => false,
            }
        }
        _ => false,
    }
}

impl<'a> JsWalker<'_, 'a> {
    /// `net.connect(port, host)`, `net.connect({port, host})` and their
    /// `createConnection` spellings open a connection to the endpoint; a
    /// path or any other operand leaves it unresolved.
    pub(super) fn net_connect(&mut self, call: &CallExpression<'a>) {
        let endpoint = self.connect_endpoint(call);
        let node = self.span_node(call.span);
        let connection = self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("network.connect"),
            resource: endpoint,
            attributes: Default::default(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node],
        });
        if let Some(connection) = connection {
            self.stream_calls
                .insert(call.span.start, StreamHandle::Socket(connection));
        }
    }

    fn connect_endpoint(&self, call: &CallExpression<'a>) -> ResourceExpr {
        let first = call.arguments.first().and_then(argument_expr);
        let (port, host) = match first.map(unparen) {
            Some(Expression::ObjectExpression(_)) => (
                first.and_then(|options| object_property(options, "port")),
                first.and_then(|options| object_property(options, "host")),
            ),
            _ => (first, call.arguments.get(1).and_then(argument_expr)),
        };
        let port = match port.map(unparen) {
            Some(Expression::NumericLiteral(port)) if port.value.fract() == 0.0 => {
                u16::try_from(port.value as i64).ok()
            }
            _ => None,
        };
        // Node connects to localhost when no host is given.
        let host = match host {
            Some(host) => self
                .js_expression_word(host)
                .as_literal()
                .map(str::to_string),
            None => Some("localhost".to_string()),
        };
        match (port, host) {
            (Some(port), Some(host)) => ResourceExpr::Concrete {
                identity: ResourceIdentity::NetworkEndpoint {
                    host,
                    scheme: None,
                    port: Some(port),
                    path: None,
                },
            },
            _ => unresolved_resource("network"),
        }
    }

    /// Record the child a `child_process` call launched, whose launch
    /// created execution nodes from `first_node` on and emitted the effects
    /// from `first_effect` on.
    pub(super) fn record_child(
        &mut self,
        call: &CallExpression<'a>,
        first_node: usize,
        first_effect: usize,
    ) {
        if first_node < self.builder.execution_count() {
            self.stream_calls.insert(
                call.span.start,
                StreamHandle::Child {
                    root: ExecutionNodeRef(first_node as u32),
                    effects: first_effect..self.builder.effects_len(),
                },
            );
        }
    }

    /// Bind `symbol`, which a declaration initializes with `init`, to the
    /// handle `init` evaluates to: a handle call's result or another such
    /// binding. A binding the program writes again holds whatever was last
    /// written, so it holds none.
    pub(super) fn bind_stream_handle(&mut self, symbol: Option<SymbolId>, init: &Expression<'a>) {
        let Some(symbol) = symbol else {
            return;
        };
        let handle = match unparen(init) {
            Expression::CallExpression(call) => self.stream_calls.get(&call.span.start).cloned(),
            Expression::Identifier(name) => self.stream_binding(name).cloned(),
            _ => None,
        };
        match handle.filter(|_| !self.scoping.symbol_is_mutated(symbol)) {
            Some(handle) => {
                self.stream_vars.insert(symbol, handle);
            }
            None => {
                self.stream_vars.remove(&symbol);
            }
        }
    }

    fn stream_binding(&self, name: &IdentifierReference<'a>) -> Option<&StreamHandle> {
        let symbol = self
            .scoping
            .get_reference(name.reference_id.get()?)
            .symbol_id()?;
        self.stream_vars.get(&symbol)
    }

    /// The connection and the child of `socket.pipe(child.stdin)`.
    pub(super) fn socket_piped_to_child(
        &self,
        call: &CallExpression<'a>,
    ) -> Option<(u32, ExecutionNodeRef, std::ops::Range<usize>)> {
        let Expression::StaticMemberExpression(pipe) = unparen(&call.callee) else {
            return None;
        };
        let Expression::StaticMemberExpression(stdin) =
            unparen(call.arguments.first().and_then(argument_expr)?)
        else {
            return None;
        };
        if pipe.property.name != "pipe" || stdin.property.name != "stdin" {
            return None;
        }
        let handle = |expr: &Expression<'a>| match unparen(expr) {
            Expression::Identifier(name) => self.stream_binding(name),
            _ => None,
        };
        match (handle(&pipe.object)?, handle(&stdin.object)?) {
            (StreamHandle::Socket(connection), StreamHandle::Child { root, effects }) => {
                Some((*connection, *root, effects.clone()))
            }
            _ => None,
        }
    }

    /// Bind the connection to the code each shell or interpreter in the
    /// child's launch reads from the child's own standard input.
    pub(super) fn pipe_socket_to_child(
        &mut self,
        connection: u32,
        root: ExecutionNodeRef,
        effects: std::ops::Range<usize>,
    ) {
        for effect in effects {
            if self.builder.effect_operation(effect) == Some("process.code_execution")
                && matches!(
                    self.builder.effect_string_attribute(effect, "source"),
                    Some("stdin" | "interactive")
                )
                && self
                    .builder
                    .effect_execution(effect)
                    .is_some_and(|execution| self.builder.reads_launch_stdin(root, execution))
            {
                self.builder
                    .transfer_binding(TransferBinding::new(connection, effect as u32));
            }
        }
    }
}
