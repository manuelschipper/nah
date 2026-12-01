use std::collections::HashMap;

use effinterp_proto::ResourceExpr;
use lib_ruby_parser::Node;
use lib_ruby_parser::nodes::Send;

use crate::value::{unresolved_resource, url_endpoint_resource};

use super::super::syntax::{ruby_constant_path, ruby_literal_string};
use super::resource_values::{resolve_ruby_network_resource, ruby_tcp_socket_resource_from_send};
use super::{RubyModelScope, RubyModeledSend, ruby_modeled_effect};

/// The HTTP POST target comes from the first operand. A body adds an upload.
pub(super) fn model_ruby_http_post(s: &Send, scope: &RubyModelScope) -> RubyModeledSend {
    let resource = remote_url(&s.args[..s.args.len().min(1)], scope.env, scope.cwd);
    let mut effects = vec![ruby_modeled_effect(
        "network.request",
        resource.clone(),
        false,
    )];
    if s.args.len() > 1 {
        effects.push(ruby_modeled_effect("network.upload", resource, false));
    }
    RubyModeledSend::effects(effects)
}

/// A TCPSocket constructor connects even if the socket is never passed to a process.
pub(super) fn model_ruby_tcp_socket_connect(s: &Send, scope: &RubyModelScope) -> RubyModeledSend {
    let resource = ruby_tcp_socket_resource_from_send(s, scope.env, scope.cwd);
    RubyModeledSend::effects(vec![ruby_modeled_effect(
        "network.connect",
        resource,
        false,
    )])
}

/// The first operand names the network request target. Unresolved operands stay in the network domain.
pub(super) fn model_ruby_network_request(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> RubyModeledSend {
    let resource = match args.first().and_then(ruby_literal_string) {
        Some(url) => url_endpoint_resource(&url),
        None => match args.first() {
            Some(a) => resolve_ruby_network_resource(a, env, cwd),
            None => unresolved_resource("network"),
        },
    };
    RubyModeledSend::effects(vec![ruby_modeled_effect(
        "network.request",
        resource,
        false,
    )])
}

/// The endpoint whose response body `node` evaluates to: `Net::HTTP.get(URL)`
/// or `Net::HTTP.get(HOST, PATH)`, which return the body string, the `.body`
/// of `Net::HTTP.get_response`, and open-uri's `URI.open(URL).read`,
/// `URI(URL).read` and `URI.parse(URL).read`.
pub(in crate::lang::ruby) fn ruby_remote_response_body(
    node: &Node,
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> Option<ResourceExpr> {
    let Node::Send(send) = node else {
        return None;
    };
    let receiver = send.recv.as_deref();
    let net_http = |call: &Send| {
        (call.recv.as_deref().and_then(ruby_constant_path).as_deref() == Some("Net::HTTP"))
            .then(|| remote_url(&call.args, env, cwd))
    };
    match (send.method_name.as_str(), receiver) {
        ("get", _) => net_http(send),
        ("body", Some(Node::Send(call))) if call.method_name == "get_response" => net_http(call),
        ("read", Some(Node::Send(call)))
            if match (call.method_name.as_str(), call.recv.as_deref()) {
                ("URI", None) => true,
                ("parse", Some(uri)) => ruby_constant_path(uri).as_deref() == Some("URI"),
                // open-uri hands a string that is not an http, https or ftp
                // URL on to `Kernel#open`, which reads a local file.
                ("open", Some(uri)) => {
                    ruby_constant_path(uri).as_deref() == Some("URI")
                        && call
                            .args
                            .first()
                            .and_then(ruby_literal_string)
                            .is_none_or(|arg| {
                                ["http://", "https://", "ftp://"].iter().any(|scheme| {
                                    arg.get(..scheme.len())
                                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
                                })
                            })
                }
                _ => false,
            } =>
        {
            Some(remote_url(&call.args, env, cwd))
        }
        _ => None,
    }
}

/// The endpoint of a URL argument, a `URI(URL)` or `URI.parse(URL)` of one,
/// or Net::HTTP's `HOST, PATH` pair, which it requests over plain HTTP.
fn remote_url(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> ResourceExpr {
    let url = match args {
        [host, path, ..] => ruby_literal_string(host)
            .zip(ruby_literal_string(path))
            .map(|(host, path)| format!("http://{host}{path}")),
        [Node::Send(call)]
            if match (call.method_name.as_str(), call.recv.as_deref()) {
                ("URI", None) => true,
                ("parse", Some(uri)) => ruby_constant_path(uri).as_deref() == Some("URI"),
                _ => false,
            } =>
        {
            return remote_url(&call.args, env, cwd);
        }
        [url] => ruby_literal_string(url),
        [] => None,
    };
    match (url, args.first()) {
        (Some(url), _) => url_endpoint_resource(&url),
        (None, Some(argument)) if args.len() == 1 => {
            resolve_ruby_network_resource(argument, env, cwd)
        }
        _ => unresolved_resource("network"),
    }
}
