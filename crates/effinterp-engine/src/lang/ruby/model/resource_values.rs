use std::collections::HashMap;

use effinterp_proto::{ResourceExpr, ResourceIdentity};
use lib_ruby_parser::Node;
use lib_ruby_parser::nodes::Send;

use crate::summary::contains_unresolved;
use crate::value::{fs_path_resource, sink_typed_join, unresolved_resource, url_endpoint_resource};

use super::super::file_context::RubyFileContext;
use super::super::syntax::{ruby_constant_path, ruby_integer, ruby_literal_string};

/// Ruby expressions keep unbound locals symbolic and distinguish path joins from textual concatenation.
pub(in crate::lang::ruby) fn resolve_ruby_resource_value(
    node: &Node,
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> ResourceExpr {
    match node {
        Node::Send(send)
            if send.recv.is_none() && matches!(send.method_name.as_str(), "format" | "sprintf") =>
        {
            literal_sprintf(send, env, cwd)
                .map(|value| ResourceExpr::Literal { value })
                .unwrap_or_else(|| unresolved_resource("filesystem"))
        }
        Node::Send(send)
            if send.method_name == "to_i"
                && send.args.is_empty()
                && send
                    .recv
                    .as_deref()
                    .and_then(|receiver| ruby_tcp_socket_resource(receiver, env, cwd))
                    .is_some() =>
        {
            ResourceExpr::Literal { value: "3".into() }
        }
        Node::Str(s) => ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath {
                path: s.value.to_string_lossy(),
            },
        },
        Node::Lvar(v) => env
            .get(&v.name)
            .cloned()
            .unwrap_or(ResourceExpr::Parameter {
                name: v.name.clone(),
            }),
        Node::Arg(a) => env
            .get(&a.name)
            .cloned()
            .unwrap_or(ResourceExpr::Parameter {
                name: a.name.clone(),
            }),
        Node::Ivar(v) => env
            .get(&v.name)
            .cloned()
            .unwrap_or(unresolved_resource("filesystem")),
        Node::Const(constant) => ruby_constant_path(node)
            .and_then(|name| env.get(&name).cloned())
            .or_else(|| env.get(&constant.name).cloned())
            .unwrap_or(unresolved_resource("filesystem")),
        Node::Begin(begin) if begin.statements.len() == 1 => {
            resolve_ruby_resource_value(&begin.statements[0], env, cwd)
        }
        Node::Dstr(d) => join_parts(&d.parts, env, cwd),
        Node::Index(ix) if ruby_constant_path(&ix.recv).as_deref() == Some("ARGV") => ix
            .indexes
            .first()
            .and_then(|index| match index {
                Node::Int(index) => index.value.parse::<usize>().ok(),
                _ => None,
            })
            .and_then(|index| env.get(&format!("ARGV[{index}]")))
            .cloned()
            .unwrap_or(unresolved_resource("filesystem")),
        // `ENV['X']` used as a path component.
        Node::Index(ix) if ruby_constant_path(&ix.recv).as_deref() == Some("ENV") => ix
            .indexes
            .first()
            .and_then(ruby_literal_string)
            .filter(|name| !name.is_empty())
            .map(|name| ResourceExpr::Environment { name })
            .unwrap_or(unresolved_resource("filesystem")),
        Node::Send(send)
            if send.recv.is_none() && send.method_name == "__dir__" && send.args.is_empty() =>
        {
            cwd.map(|path| ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath {
                    path: path.to_string(),
                },
            })
            .unwrap_or(ResourceExpr::Parameter {
                name: "cwd".to_string(),
            })
        }
        Node::Send(send)
            if send.recv.as_deref().and_then(ruby_constant_path).as_deref() == Some("ENV")
                && matches!(send.method_name.as_str(), "fetch" | "[]") =>
        {
            send.args
                .first()
                .and_then(ruby_literal_string)
                .filter(|name| !name.is_empty())
                .map(|name| ResourceExpr::Environment { name })
                .unwrap_or(unresolved_resource("filesystem"))
        }
        Node::Send(send)
            if send.recv.as_deref().and_then(ruby_constant_path).as_deref() == Some("Dir")
                && matches!(send.method_name.as_str(), "pwd" | "getwd")
                && send.args.is_empty() =>
        {
            cwd.map(fs_path_resource)
                .unwrap_or(ResourceExpr::Parameter {
                    name: "cwd".to_string(),
                })
        }
        Node::Send(send)
            if send.recv.as_deref().and_then(ruby_constant_path).as_deref() == Some("Dir")
                && send.method_name == "home" =>
        {
            ResourceExpr::Environment {
                name: "HOME".to_string(),
            }
        }
        Node::Send(send)
            if send.recv.as_deref().and_then(ruby_constant_path).as_deref() == Some("File")
                && send.method_name == "realpath" =>
        {
            let [path] = send.args.as_slice() else {
                return unresolved_resource("filesystem");
            };
            let spelling = ruby_literal_string(path).or_else(|| {
                let Node::Send(expand) = path else {
                    return None;
                };
                let [path] = expand.args.as_slice() else {
                    return None;
                };
                (expand.method_name == "expand_path"
                    && expand
                        .recv
                        .as_deref()
                        .and_then(ruby_constant_path)
                        .as_deref()
                        == Some("File"))
                .then(|| ruby_literal_string(path))
                .flatten()
            });
            if spelling.is_none_or(|path| path.split('/').any(|part| part == "..")) {
                return unresolved_resource("filesystem");
            }
            let base = match resolve_ruby_resource_value(path, env, cwd) {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => crate::paths::resolve_fs_path(&path, cwd),
                base => base,
            };
            ResourceExpr::Property {
                base: Box::new(base),
                name: "realpath".into(),
            }
        }
        Node::Send(send)
            if send.recv.as_deref().and_then(ruby_constant_path).as_deref() == Some("File")
                && send.method_name == "expand_path" =>
        {
            let Some(path) = send.args.first() else {
                return unresolved_resource("filesystem");
            };
            if let Some(home) = expand_home(path) {
                return home;
            }
            let base = send
                .args
                .get(1)
                .map(|base| {
                    expand_home(base).unwrap_or_else(|| resolve_ruby_resource_value(base, env, cwd))
                })
                .unwrap_or_else(|| {
                    cwd.map(fs_path_resource)
                        .unwrap_or(ResourceExpr::Parameter {
                            name: "cwd".to_string(),
                        })
                });
            ResourceExpr::Join {
                parts: vec![base, resolve_ruby_resource_value(path, env, cwd)],
            }
        }
        // File.join(a, b) -> Join
        Node::Send(s)
            if s.recv.as_deref().and_then(ruby_constant_path).as_deref() == Some("File")
                && s.method_name == "join" =>
        {
            ResourceExpr::Join {
                parts: s
                    .args
                    .iter()
                    .map(|a| resolve_ruby_resource_value(a, env, cwd))
                    .collect(),
            }
        }
        Node::Send(send)
            if send.recv.as_deref().and_then(ruby_constant_path).as_deref() == Some("Pathname")
                && send.method_name == "new" =>
        {
            send.args
                .first()
                .map(|argument| resolve_ruby_resource_value(argument, env, cwd))
                .unwrap_or_else(|| unresolved_resource("filesystem"))
        }
        Node::Send(send) if send.recv.is_none() && send.method_name == "Pathname" => send
            .args
            .first()
            .map(|argument| resolve_ruby_resource_value(argument, env, cwd))
            .unwrap_or_else(|| unresolved_resource("filesystem")),
        Node::Send(send) if send.method_name == "+" && send.recv.is_some() => {
            let receiver_node = send.recv.as_deref().unwrap();
            let receiver = resolve_ruby_resource_value(receiver_node, env, cwd);
            if contains_unresolved(&receiver) {
                return unresolved_resource("filesystem");
            }
            let mut parts = vec![receiver];
            parts.extend(
                send.args
                    .iter()
                    .map(|argument| resolve_ruby_resource_value(argument, env, cwd)),
            );
            if pathname_expression(receiver_node) {
                ResourceExpr::Join { parts }
            } else {
                text_concat(parts)
            }
        }
        Node::Send(send)
            if matches!(send.method_name.as_str(), "/" | "join") && send.recv.is_some() =>
        {
            let receiver = resolve_ruby_resource_value(send.recv.as_deref().unwrap(), env, cwd);
            if contains_unresolved(&receiver) {
                return unresolved_resource("filesystem");
            }
            let mut parts = vec![receiver];
            parts.extend(
                send.args
                    .iter()
                    .map(|argument| resolve_ruby_resource_value(argument, env, cwd)),
            );
            ResourceExpr::Join { parts }
        }
        Node::Send(send)
            if matches!(
                send.method_name.as_str(),
                "to_s" | "to_path" | "expand_path" | "realpath"
            ) && send.recv.is_some() =>
        {
            resolve_ruby_resource_value(send.recv.as_deref().unwrap(), env, cwd)
        }
        _ => unresolved_resource("filesystem"),
    }
}

/// The endpoint selected by `TCPSocket.open/new(HOST, PORT)`, through a
/// descriptor-producing `to_i` when present.
pub(in crate::lang::ruby) fn ruby_tcp_socket_resource(
    node: &Node,
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> Option<ResourceExpr> {
    let Node::Send(send) = node else {
        return None;
    };
    if send.method_name == "to_i" && send.args.is_empty() {
        return send
            .recv
            .as_deref()
            .and_then(|receiver| ruby_tcp_socket_resource(receiver, env, cwd));
    }
    (send.recv.as_deref().and_then(ruby_constant_path).as_deref() == Some("TCPSocket")
        && matches!(send.method_name.as_str(), "open" | "new"))
    .then(|| ruby_tcp_socket_resource_from_send(send, env, cwd))
}

/// Lower host and port operands after the caller identifies a TCPSocket constructor.
pub(super) fn ruby_tcp_socket_resource_from_send(
    send: &Send,
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> ResourceExpr {
    let host = send.args.first().and_then(ruby_literal_string);
    let port = send.args.get(1).and_then(|node| match node {
        Node::Int(integer) => {
            ruby_integer(&integer.value).and_then(|port| u16::try_from(port).ok())
        }
        _ => None,
    });
    match (host, port) {
        (Some(host), Some(port)) => url_endpoint_resource(&format!("{host}:{port}")),
        (Some(host), None) => url_endpoint_resource(&host),
        (None, _) => send
            .args
            .first()
            .map(|argument| resolve_ruby_network_resource(argument, env, cwd))
            .unwrap_or_else(|| unresolved_resource("network")),
    }
}

fn literal_sprintf(
    send: &Send,
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> Option<String> {
    let format = send.args.first().and_then(ruby_literal_string)?;
    let values = send.args[1..]
        .iter()
        .map(
            |argument| match resolve_ruby_resource_value(argument, env, cwd) {
                ResourceExpr::Literal { value } => Some(value),
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => Some(path),
                _ => None,
            },
        )
        .collect::<Option<Vec<_>>>()?;
    let mut values = values.into_iter();
    let mut rendered = String::new();
    let mut chars = format.chars();
    while let Some(character) = chars.next() {
        if character != '%' {
            rendered.push(character);
            continue;
        }
        match chars.next()? {
            '%' => rendered.push('%'),
            'd' | 's' => rendered.push_str(&values.next()?),
            _ => return None,
        }
    }
    values.next().is_none().then_some(rendered)
}

/// Unqualify only constants declared directly under the enclosing class.
pub(in crate::lang::ruby) fn ruby_constant_bindings(
    ctx: &RubyFileContext,
    class: Option<&str>,
) -> HashMap<String, ResourceExpr> {
    let mut env = ctx.consts.clone();
    let Some(class) = class else {
        return env;
    };
    let prefix = format!("{class}::");
    for (name, value) in &ctx.consts {
        if let Some(name) = name.strip_prefix(&prefix)
            && !name.contains("::")
        {
            env.insert(name.to_string(), value.clone());
        }
    }
    env
}

fn join_parts(
    parts: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> ResourceExpr {
    let resolved: Vec<ResourceExpr> = parts
        .iter()
        .map(|p| resolve_ruby_resource_value(p, env, cwd))
        .collect();
    text_concat(resolved)
}

fn text_concat(mut parts: Vec<ResourceExpr>) -> ResourceExpr {
    match parts.len() {
        0 => return unresolved_resource("filesystem"),
        1 => return parts.pop().unwrap(),
        _ => {}
    }
    let mut text = String::new();
    for part in &parts {
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = part
        else {
            for part in &mut parts {
                if let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } = part
                {
                    *part = ResourceExpr::Literal {
                        value: path.clone(),
                    };
                }
            }
            // Keep textual concatenation distinct from path joining after argument binding.
            parts.insert(
                0,
                ResourceExpr::Literal {
                    value: String::new(),
                },
            );
            return ResourceExpr::Join { parts };
        };
        text.push_str(path);
    }
    fs_path_resource(&text)
}

fn pathname_expression(node: &Node) -> bool {
    match node {
        Node::Begin(begin) if begin.statements.len() == 1 => {
            pathname_expression(&begin.statements[0])
        }
        Node::Send(send)
            if send.recv.as_deref().and_then(ruby_constant_path).as_deref() == Some("Pathname")
                && send.method_name == "new" =>
        {
            true
        }
        Node::Send(send) if send.recv.is_none() && send.method_name == "Pathname" => true,
        Node::Send(send)
            if matches!(
                send.method_name.as_str(),
                "+" | "/" | "join" | "to_path" | "expand_path" | "realpath"
            ) =>
        {
            send.recv.as_deref().is_some_and(pathname_expression)
        }
        _ => false,
    }
}

/// `File.expand_path` reads a leading `~` as the home directory (`HOME`) and
/// `~user` as that user's home, which the engine cannot name.
fn expand_home(node: &Node) -> Option<ResourceExpr> {
    let rest = ruby_literal_string(node)?.strip_prefix('~')?.to_string();
    if !rest.is_empty() && !rest.starts_with('/') {
        return Some(unresolved_resource("filesystem"));
    }
    let home = ResourceExpr::Environment {
        name: "HOME".to_string(),
    };
    let rest = rest.trim_start_matches('/');
    if rest.is_empty() {
        return Some(home);
    }
    Some(ResourceExpr::Join {
        parts: vec![home, fs_path_resource(rest)],
    })
}

/// Resolve a network operand with the same symbolic values as other Ruby resources.
pub(super) fn resolve_ruby_network_resource(
    node: &Node,
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> ResourceExpr {
    ruby_network_sink_resource(resolve_ruby_resource_value(node, env, cwd))
}

/// Retype filesystem-shaped strings at a network sink while preserving symbolic bindings.
pub(in crate::lang::ruby) fn ruby_network_sink_resource(resource: ResourceExpr) -> ResourceExpr {
    match resource {
        resource @ ResourceExpr::Concrete {
            identity: ResourceIdentity::NetworkEndpoint { .. },
        } => resource,
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => url_endpoint_resource(&path),
        ResourceExpr::Join { parts } => sink_typed_join(parts, "network"),
        ResourceExpr::Union { alternatives } => ResourceExpr::Union {
            alternatives: alternatives
                .into_iter()
                .map(ruby_network_sink_resource)
                .collect(),
        },
        resource @ (ResourceExpr::Parameter { .. }
        | ResourceExpr::Environment { .. }
        | ResourceExpr::Literal { .. }) => resource,
        ResourceExpr::Concrete { .. }
        | ResourceExpr::Unresolved { .. }
        | ResourceExpr::Pattern { .. }
        | ResourceExpr::Property { .. } => unresolved_resource("network"),
    }
}
