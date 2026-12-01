//! HTTP requests and network receiver effects, including connected sockets.

use effinterp_proto::{ResourceExpr, ResourceIdentity};
use rustpython_parser::ast::{self, Constant, Expr, Stmt};
use rustpython_parser::text_size::TextRange;

use super::modeled_values::PythonModeledValue;
use super::safe_calls::PythonExactValue;
use super::{PythonWalker, python_call_signature_matches};
use crate::SemanticValue;
use crate::python::call_resolution::python_call_argument;
use crate::python::definitions::collect_returns;
use crate::python::literal_values::int_literal;
use crate::python::resolve::{host_endpoint, net_resource, str_literal};
use crate::summary::substitute_resource_expr;
use crate::value::unresolved_resource;

pub(super) fn python_network_resource(resource: ResourceExpr) -> ResourceExpr {
    match resource {
        resource @ ResourceExpr::Concrete {
            identity: ResourceIdentity::NetworkEndpoint { .. },
        }
        | resource @ ResourceExpr::Parameter { .. } => resource,
        ResourceExpr::Literal { value } => {
            match SemanticValue::source_literal(value).lower_resource() {
                resource @ ResourceExpr::Concrete {
                    identity: ResourceIdentity::NetworkEndpoint { .. },
                } => resource,
                _ => unresolved_resource("network"),
            }
        }
        ResourceExpr::Union { alternatives } => ResourceExpr::Union {
            alternatives: alternatives
                .into_iter()
                .map(python_network_resource)
                .collect(),
        },
        ResourceExpr::Join { parts } => crate::value::sink_typed_join(parts, "network"),
        _ => unresolved_resource("network"),
    }
}

/// The kind of network object a receiver expression evaluates to, so a method
/// call on it can be classified. Constructed via `constructor_kind`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::python) enum PythonNetworkReceiverKind {
    /// A `requests`/`httpx` session or client: methods are HTTP verbs.
    HttpClient,
    /// An `http.client.HTTP(S)Connection`: `.request(method, url)` hits `host`.
    HttpConnection,
    /// A `socket.socket()`: `.connect((host, port))` opens the endpoint.
    Socket,
    /// A `socket.socket(AF_UNIX)`: `.connect(path)` opens a Unix endpoint.
    UnixSocket,
    /// An asyncio event loop (`asyncio.get_running_loop()`):
    /// `.create_connection(...)` opens an endpoint.
    EventLoop,
}

/// A constructed network object bound to a receiver, with the endpoint fixed at
/// construction when known (the host of an `HTTPConnection`); clients and
/// sockets carry the endpoint per-call instead, leaving `host` unresolved.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::python) struct PythonNetworkReceiver {
    kind: PythonNetworkReceiverKind,
    host: ResourceExpr,
}

/// Map a constructor's canonical dotted path to the network object it builds,
/// or None if it constructs nothing we model.
fn constructor_kind(canon: &str) -> Option<PythonNetworkReceiverKind> {
    match canon {
        "requests.Session" | "requests.session" | "httpx.Client" | "httpx.AsyncClient" => {
            Some(PythonNetworkReceiverKind::HttpClient)
        }
        "http.client.HTTPConnection" | "http.client.HTTPSConnection" => {
            Some(PythonNetworkReceiverKind::HttpConnection)
        }
        "socket.socket" => Some(PythonNetworkReceiverKind::Socket),
        "asyncio.get_running_loop" | "asyncio.get_event_loop" | "asyncio.new_event_loop" => {
            Some(PythonNetworkReceiverKind::EventLoop)
        }
        _ => None,
    }
}

/// Classify an HTTP verb into an effect operation: data-bearing verbs upload,
/// everything else is a plain request.
pub(super) fn python_http_operation(verb: &str) -> &'static str {
    match verb.to_ascii_lowercase().as_str() {
        "post" | "put" | "patch" => "network.upload",
        _ => "network.request",
    }
}

impl PythonWalker<'_, '_> {
    /// A network method uses the receiver's constructor kind to select its endpoint.
    pub(super) fn model_network_method(&mut self, call: &ast::ExprCall, span: TextRange) -> bool {
        // A method on a constructed network object such as a requests session
        // or socket is modeled from the receiver kind.
        if let Expr::Attribute(attr) = call.func.as_ref()
            && let Some(receiver) = self.network_receiver(&attr.value)
        {
            let method = attr.attr.as_str();
            let handled = match receiver.kind {
                PythonNetworkReceiverKind::HttpClient => matches!(
                    method,
                    "get"
                        | "post"
                        | "put"
                        | "delete"
                        | "patch"
                        | "head"
                        | "options"
                        | "request"
                        | "send"
                        | "stream"
                ),
                PythonNetworkReceiverKind::HttpConnection => method == "request",
                PythonNetworkReceiverKind::Socket | PythonNetworkReceiverKind::UnixSocket => {
                    method == "connect"
                }
                PythonNetworkReceiverKind::EventLoop => matches!(
                    method,
                    "create_connection"
                        | "create_unix_connection"
                        | "create_server"
                        | "create_unix_server"
                        | "create_datagram_endpoint"
                ),
            };
            if handled {
                self.net_method(&receiver, method, call, span);
                return true;
            }
        }
        false
    }

    pub(super) fn close_socket_receiver(&mut self, call: &ast::ExprCall) {
        // A closed socket is no longer a connection.
        if let Expr::Attribute(attribute) = call.func.as_ref()
            && let Expr::Name(socket) = attribute.value.as_ref()
            && matches!(attribute.attr.as_str(), "close" | "detach")
        {
            self.connected_sockets.remove(socket.id.as_str());
        }
    }

    pub(super) fn model_socket_create_connection(&mut self, call: &ast::ExprCall, span: TextRange) {
        let endpoint = self
            .created_connection(call)
            .unwrap_or_else(|| unresolved_resource("network"));
        let node = self.span_node(span);
        self.emit("network.request", endpoint, &[], node);
    }

    pub(super) fn connect_socket_stdin(&mut self, call: &ast::ExprCall, span: TextRange) {
        let endpoint = python_call_argument(call, 0, "fd").and_then(|fd| self.socket_fileno(fd));
        let node = self.span_node(span);
        self.stdin_connection =
            endpoint.and_then(|endpoint| self.emit("network.connect", endpoint, &[], node));
    }

    fn resolve_net(&self, expr: &Expr) -> ResourceExpr {
        if matches!(expr, Expr::Name(name) if self.widened_vars.contains(name.id.as_str()))
            || self.concatenation_uses_unbounded_binding(expr)
        {
            return unresolved_resource("network");
        }
        let resource = self
            .source_string_resource(expr)
            .unwrap_or_else(|| net_resource(expr));
        let resource = substitute_resource_expr(&resource, &self.var_scope);
        // A function summary cannot type the join until its leading parameter
        // has been replaced by the caller's URL.
        if self.capture.is_some()
            && self.current_function.is_some()
            && matches!(&resource, ResourceExpr::Join { .. })
        {
            resource
        } else {
            python_network_resource(resource)
        }
    }

    /// A module-level HTTP call (`requests.get`, `httpx.post`,
    /// `urllib.request.urlopen`, ...). The verb is the method segment of the
    /// canonical name; for the verb-first `.request(method, url)` and
    /// `.stream(method, url)` the URL is the second argument and the verb the
    /// first literal argument. Either may be passed by keyword.
    pub(super) fn model_python_http_call(
        &mut self,
        name: &str,
        call: &ast::ExprCall,
        span: TextRange,
    ) {
        if name == "urllib.request.urlopen"
            && let Some(argument) = python_call_argument(call, 0, "url")
            && let Some(PythonModeledValue::Request { url, upload }) = self.modeled_value(argument)
        {
            let body = python_call_argument(call, 1, "data")
                .is_some_and(|arg| !matches!(arg, Expr::Constant(c) if c.value == Constant::None));
            let node = self.span_node(span);
            self.emit(
                if upload || body {
                    "network.upload"
                } else {
                    "network.request"
                },
                url,
                &[],
                node,
            );
            return;
        }
        let method = name.rsplit('.').next().unwrap_or(name);
        let (url_expr, verb) = if matches!(method, "request" | "stream") {
            (
                python_call_argument(call, 1, "url"),
                python_call_argument(call, 0, "method").and_then(str_literal),
            )
        } else {
            (python_call_argument(call, 0, "url"), None)
        };
        let resource = url_expr
            .map(|a| self.resolve_net(a))
            .unwrap_or_else(|| unresolved_resource("network"));
        let node = self.span_node(span);
        let operation = if name == "urllib.request.urlopen"
            && python_call_argument(call, 1, "data")
                .is_some_and(|arg| !matches!(arg, Expr::Constant(c) if c.value == Constant::None))
        {
            "network.upload"
        } else {
            python_http_operation(verb.as_deref().unwrap_or(method))
        };
        self.emit(operation, resource, &[], node);
    }

    /// `urllib.request.urlretrieve(url, filename)` downloads `url` and writes it
    /// to `filename`; both endpoints are recorded when literal, and the file
    /// holds exactly the downloaded bytes for whatever later reads it.
    pub(super) fn urlretrieve(&mut self, call: &ast::ExprCall, span: TextRange) {
        let url = call
            .args
            .first()
            .map(|a| self.resolve_net(a))
            .unwrap_or_else(|| unresolved_resource("network"));
        let node = self.span_node(span);
        let download = self.emit("network.download", url, &[], node);
        if let Some(dest) = call.args.get(1) {
            let resource = self.resolve_fs(dest);
            let destination = self.emit("filesystem.write", resource, &[], node);
            self.record_exact_transfer(download, destination);
        }
    }

    /// Resolve a receiver expression to the network object it evaluates to: a
    /// constructor call (`requests.Session()`), or a name bound to one.
    pub(in crate::python) fn network_receiver(&self, expr: &Expr) -> Option<PythonNetworkReceiver> {
        match expr {
            Expr::Call(inner) => {
                if let Some(canon) = self.imports.resolve_callee(&inner.func)
                    && let Some(kind) = constructor_kind(&canon)
                {
                    let kind = if kind == PythonNetworkReceiverKind::Socket
                        && inner
                            .args
                            .first()
                            .or_else(|| {
                                inner.keywords.iter().find_map(|keyword| {
                                    (keyword.arg.as_ref().map(|arg| arg.as_str()) == Some("family"))
                                        .then_some(&keyword.value)
                                })
                            })
                            .and_then(|family| self.imports.resolve_callee(family))
                            .as_deref()
                            == Some("socket.AF_UNIX")
                    {
                        PythonNetworkReceiverKind::UnixSocket
                    } else {
                        kind
                    };
                    let host = match kind {
                        // An HTTP(S)Connection fixes its host (and optional port)
                        // at construction; clients and sockets carry it per-call.
                        PythonNetworkReceiverKind::HttpConnection => self.conn_host(inner),
                        _ => unresolved_resource("network"),
                    };
                    return Some(PythonNetworkReceiver { kind, host });
                }
                // A call into a local helper that returns a constructed network
                // object (`s = build_requests_session()`): adopt its return kind.
                // The endpoint is carried per-call, so the host stays unresolved.
                if let Expr::Name(n) = inner.func.as_ref()
                    && let Some(kind) = self.return_receivers.get(n.id.as_str()).copied()
                {
                    return Some(PythonNetworkReceiver {
                        kind,
                        host: unresolved_resource("network"),
                    });
                }
                None
            }
            Expr::Name(n) => self.sessions.get(n.id.as_str()).cloned(),
            _ => None,
        }
    }

    /// The network-object kind the function returns, when every `return` yields
    /// the same constructed receiver (a `requests.Session()`, a local bound to
    /// one, or a call into another helper that returns one). Conservative: a
    /// bare `return`, no returns, or disagreeing kinds yield None.
    pub(in crate::python) fn infer_network_return_receiver(
        &self,
        body: &[Stmt],
    ) -> Option<PythonNetworkReceiverKind> {
        let mut values = Vec::new();
        let mut saw_bare = false;
        collect_returns(body, &mut values, &mut saw_bare);
        if saw_bare || values.is_empty() {
            return None;
        }
        let first = self.network_receiver(values[0]).map(|r| r.kind)?;
        values[1..]
            .iter()
            .all(|v| self.network_receiver(v).map(|r| r.kind) == Some(first))
            .then_some(first)
    }

    /// The endpoint of an `HTTPConnection(host, port)` constructor.
    fn conn_host(&self, ctor: &ast::ExprCall) -> ResourceExpr {
        match ctor.args.first().and_then(str_literal) {
            Some(host) => host_endpoint(&host, ctor.args.get(1).and_then(int_literal)),
            None => unresolved_resource("network"),
        }
    }

    /// A method call on a constructed network object.
    fn net_method(
        &mut self,
        recv: &PythonNetworkReceiver,
        method: &str,
        call: &ast::ExprCall,
        span: TextRange,
    ) {
        let node = self.span_node(span);
        match recv.kind {
            PythonNetworkReceiverKind::HttpClient => match method {
                "get" | "post" | "put" | "delete" | "patch" | "head" | "options" => {
                    let resource = python_call_argument(call, 0, "url")
                        .map(|a| self.resolve_net(a))
                        .unwrap_or_else(|| unresolved_resource("network"));
                    self.emit(python_http_operation(method), resource, &[], node);
                }
                "request" | "send" | "stream" => {
                    let resource = python_call_argument(call, 1, "url")
                        .map(|a| self.resolve_net(a))
                        .unwrap_or_else(|| unresolved_resource("network"));
                    let verb = python_call_argument(call, 0, "method").and_then(str_literal);
                    self.emit(
                        python_http_operation(verb.as_deref().unwrap_or("request")),
                        resource,
                        &[],
                        node,
                    );
                }
                _ => {}
            },
            PythonNetworkReceiverKind::HttpConnection => {
                if method == "request" {
                    let verb = call.args.first().and_then(str_literal);
                    self.emit(
                        python_http_operation(verb.as_deref().unwrap_or("request")),
                        recv.host.clone(),
                        &[],
                        node,
                    );
                }
            }
            PythonNetworkReceiverKind::Socket => {
                if method == "connect" {
                    let resource = call
                        .args
                        .first()
                        .map(|a| self.socket_addr(a))
                        .unwrap_or_else(|| unresolved_resource("network"));
                    if let Expr::Attribute(attribute) = call.func.as_ref()
                        && let Expr::Name(socket) = attribute.value.as_ref()
                    {
                        self.connected_sockets
                            .insert(socket.id.to_string(), resource.clone());
                    }
                    self.emit("network.request", resource, &[], node);
                }
            }
            PythonNetworkReceiverKind::UnixSocket => {
                if method == "connect" {
                    let resource = call
                        .args
                        .first()
                        .and_then(str_literal)
                        .map(|path| ResourceExpr::Concrete {
                            identity: ResourceIdentity::NetworkEndpoint {
                                host: path,
                                scheme: Some("unix".to_string()),
                                port: None,
                                path: None,
                            },
                        })
                        .unwrap_or_else(|| unresolved_resource("network"));
                    self.emit("network.request", resource, &[], node);
                }
            }
            PythonNetworkReceiverKind::EventLoop => match method {
                "create_connection" | "create_unix_connection" => {
                    self.emit("network.request", unresolved_resource("network"), &[], node);
                }
                "create_server" | "create_unix_server" | "create_datagram_endpoint" => {
                    self.emit("network.listen", unresolved_resource("network"), &[], node);
                }
                _ => {}
            },
        }
    }

    /// The endpoint of the connected socket whose descriptor `expr` is:
    /// `s.fileno()`.
    pub(in crate::python) fn socket_fileno(&self, expr: &Expr) -> Option<ResourceExpr> {
        let Expr::Call(call) = expr else {
            return None;
        };
        let Expr::Attribute(attribute) = call.func.as_ref() else {
            return None;
        };
        let Expr::Name(socket) = attribute.value.as_ref() else {
            return None;
        };
        (attribute.attr.as_str() == "fileno" && call.args.is_empty())
            .then(|| self.connected_sockets.get(socket.id.as_str()).cloned())
            .flatten()
    }

    /// Whether `os.dup2(fd, fd2)` puts a connected socket on descriptor 0.
    /// The target is a literal 0, or the variable of a loop over a literal
    /// sequence holding 0 when the call runs on every pass, as in `for fd in
    /// (0, 1, 2): os.dup2(s.fileno(), fd)`. A loop walked once per value
    /// binds the variable, so only the pass that holds 0 counts.
    pub(super) fn socket_onto_stdin(&self, call: &ast::ExprCall) -> bool {
        let (Some(descriptor), Some(target)) = (
            python_call_argument(call, 0, "fd"),
            python_call_argument(call, 1, "fd2"),
        ) else {
            return false;
        };
        let stdin = match target {
            Expr::Name(name) => {
                self.zero_loop_calls
                    .get(&u32::from(call.range.start()))
                    .map(String::as_str)
                    == Some(name.id.as_str())
                    && match self.var_scope.get(name.id.as_str()) {
                        Some(ResourceExpr::Literal { value }) => value == "0",
                        _ => true,
                    }
            }
            target => int_literal(target) == Some(0),
        };
        stdin && self.socket_fileno(descriptor).is_some()
    }

    /// The endpoint of the socket `socket.create_connection(address)`
    /// returns, already connected; None for any other call.
    pub(in crate::python) fn created_connection(
        &self,
        call: &ast::ExprCall,
    ) -> Option<ResourceExpr> {
        (self.imports.resolve_callee(&call.func).as_deref() == Some("socket.create_connection"))
            .then(|| {
                python_call_argument(call, 0, "address").map_or_else(
                    || unresolved_resource("network"),
                    |address| self.socket_addr(address),
                )
            })
    }

    /// The endpoint of a `socket.connect((host, port))` address tuple.
    fn socket_addr(&self, arg: &Expr) -> ResourceExpr {
        if let Expr::Tuple(t) = arg
            && let Some(host) = t.elts.first().and_then(str_literal)
        {
            return host_endpoint(&host, t.elts.get(1).and_then(int_literal));
        }
        self.resolve_net(arg)
    }

    /// A Request value carries a bounded URL and whether its body or method uploads.
    pub(super) fn modeled_http_request(&self, call: &ast::ExprCall) -> Option<PythonModeledValue> {
        if !python_call_signature_matches(
            call,
            1,
            6,
            &[
                "data",
                "headers",
                "origin_req_host",
                "unverifiable",
                "method",
            ],
        ) || self.exact_value(&call.args[0], 0) != Some(PythonExactValue::Text)
            || !call
                .args
                .iter()
                .chain(call.keywords.iter().map(|kw| &kw.value))
                .all(|arg| self.exact_value(arg, 0).is_some())
        {
            return None;
        }
        let data = python_call_argument(call, 1, "data");
        let has_body =
            data.is_some_and(|arg| !matches!(arg, Expr::Constant(c) if c.value == Constant::None));
        let method = python_call_argument(call, 5, "method");
        let upload = if let Some(method) = method {
            python_http_operation(&str_literal(method)?) == "network.upload" || has_body
        } else {
            has_body
        };
        let url = self.resolve_net(&call.args[0]);
        if matches!(url, ResourceExpr::Unresolved { .. }) {
            return None;
        }
        Some(PythonModeledValue::Request { url, upload })
    }
}
