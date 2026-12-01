use lib_ruby_parser::Node;
use lib_ruby_parser::nodes::Send;

use crate::module_summary::CallEdge;
use crate::{ObjectIdentity, ScopeKey, SemanticValue};

use super::super::call_resolution::resolve_ruby_receiver_method;
use super::super::receiver_types::ruby_receiver_type_name;
use super::super::resource_bindings::ruby_value_arguments;
use super::super::syntax::{ruby_constant_last_segment, ruby_constant_path};
use super::{RubyModelScope, RubyModeledSend};

/// Receiver-less builtin names that never become an inferred user call edge.
/// This runs after same-file definitions and modeled handling (output capture,
/// `require`/`load` imports) have had their turn, so membership does not mean
/// the call has no effect, output flow, or user-defined shadow.
fn builtin_excludes_user_call(name: &str) -> bool {
    matches!(
        name,
        "puts"
            | "print"
            | "p"
            | "pp"
            | "raise"
            | "loop"
            | "sleep"
            | "format"
            | "sprintf"
            | "require"
            | "require_relative"
            | "load"
            | "autoload"
            | "gets"
            | "rand"
            | "srand"
            | "lambda"
            | "proc"
            | "exit"
            | "exit!"
            | "abort"
            | "at_exit"
            | "warn"
            | "freeze"
            | "catch"
            | "throw"
            | "block_given?"
            | "binding"
            | "caller"
            | "__dir__"
            | "__method__"
            | "attr_accessor"
            | "attr_reader"
            | "attr_writer"
            | "private"
            | "public"
            | "protected"
            | "module_function"
            | "private_constant"
            | "include"
            | "extend"
            | "desc"
            | "method_option"
            | "class_option"
            | "map"
            | "no_tasks"
            | "no_commands"
            | "stop_on_unknown_option!"
            | "instance_variable_get"
    )
}

/// Whether a bare method name looks like a user method worth edge-recording.
fn is_user_call_candidate(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && !builtin_excludes_user_call(name)
}

/// A call into user code: build the call edge(s) the composer can dispatch —
/// qualified same-class calls, `Cls.new(...)` constructors, chained
/// `Cls.new(...).m`, `@ivar.m`, and typed/parameter locals.
pub(super) fn model_ruby_call_edges(
    s: &Send,
    recv: Option<String>,
    method: &str,
    scope: &RubyModelScope,
) -> RubyModeledSend {
    let args = ruby_value_arguments(&s.args, scope.env, scope.cwd);
    let edge = |callee: String, receiver: Option<SemanticValue>| {
        RubyModeledSend::Calls(vec![CallEdge {
            callee,
            arguments: args.clone(),
            receiver,
            ..Default::default()
        }])
    };

    // A constant receiver: `Cls.new(...)` constructs; anything else is a
    // class-method (or conflated instance-method) call on that class.
    if let Some(path) = recv {
        let name = ruby_constant_last_segment(&path).to_string();
        if method == "new" {
            let inst = ruby_receiver_type_name(&path, scope.class);
            return edge(
                inst.clone(),
                Some(SemanticValue::object(ObjectIdentity::Class {
                    name: inst,
                    constructor: Vec::new(),
                })),
            );
        }
        return edge(
            format!("{name}.{method}"),
            Some(SemanticValue::object(ObjectIdentity::ModuleBinding {
                scope: ScopeKey::Module { key: String::new() },
                name: path,
            })),
        );
    }

    match s.recv.as_deref() {
        // Receiver-less or explicit self: a sibling method of the enclosing
        // class (qualified so the composer re-enters it for its edges), a
        // top-level def, or — unresolved here — a require-provided function.
        None | Some(Node::Self_(_)) => {
            if let Some(c) = scope.class {
                if let Some(local) = resolve_ruby_receiver_method(scope.ctx, c, method) {
                    return edge(local, None);
                }
                if scope
                    .ctx
                    .method_definition(method)
                    .is_some_and(|definition| definition.class.is_none())
                {
                    return edge(method.to_string(), None);
                }
                if s.recv.is_none() && !is_user_call_candidate(method) {
                    return RubyModeledSend::None;
                }
                return edge(
                    format!("self.{method}"),
                    Some(SemanticValue::object(ObjectIdentity::Receiver)),
                );
            }
            if s.recv.is_none() && !is_user_call_candidate(method) {
                return RubyModeledSend::None;
            }
            if s.recv.is_some() && scope.ctx.method_definition(method).is_none() {
                return RubyModeledSend::None;
            }
            edge(method.to_string(), None)
        }
        // `@ivar.m(...)` — typed by a live/constructor attribute binding.
        Some(Node::Ivar(v)) => {
            let attr = v.name.trim_start_matches('@').to_string();
            let classes = ivar_classes(scope, &attr);
            if !classes.is_empty() {
                return RubyModeledSend::Calls(
                    classes
                        .into_iter()
                        .map(|cls| CallEdge {
                            callee: format!("{cls}.{method}"),
                            arguments: args.clone(),
                            receiver: Some(SemanticValue::object(ObjectIdentity::Class {
                                name: cls,
                                constructor: Vec::new(),
                            })),
                            ..Default::default()
                        })
                        .collect(),
                );
            }
            edge(
                format!("{attr}.{method}"),
                Some(SemanticValue::object(ObjectIdentity::ReceiverProperty(
                    attr,
                ))),
            )
        }
        // A local: constructor-typed (`x = Cls.new; x.m`) or a parameter.
        Some(Node::Lvar(v)) => {
            if let Some(classes) = scope.vars.get(&v.name) {
                return RubyModeledSend::Calls(
                    classes
                        .iter()
                        .map(|cls| CallEdge {
                            callee: format!("{}.{method}", v.name),
                            arguments: args.clone(),
                            receiver: Some(SemanticValue::object(ObjectIdentity::Class {
                                name: cls.clone(),
                                constructor: Vec::new(),
                            })),
                            ..Default::default()
                        })
                        .collect(),
                );
            }
            if scope.env.contains_key(&v.name) {
                return edge(
                    format!("{}.{method}", v.name),
                    Some(SemanticValue::object(ObjectIdentity::Parameter {
                        name: v.name.clone(),
                        fallback: None,
                    })),
                );
            }
            RubyModeledSend::None
        }
        // Chained construction: `Cls.new(...).m(...)`, `clsref.new.m`, or a
        // factory `.new.m` that dispatches through template-base classes.
        Some(Node::Send(inner)) if inner.method_name == "new" => {
            if let Some(cls) = inner.recv.as_deref().and_then(ruby_constant_path) {
                let inst = ruby_receiver_type_name(&cls, scope.class);
                return edge(
                    format!("{inst}.{method}"),
                    Some(SemanticValue::object(ObjectIdentity::Class {
                        name: inst,
                        constructor: Vec::new(),
                    })),
                );
            }
            if let Some(Node::Lvar(v)) = inner.recv.as_deref()
                && let Some(cls) = scope.class_refs.get(&v.name)
            {
                return edge(
                    format!("{cls}.{method}"),
                    Some(SemanticValue::object(ObjectIdentity::Class {
                        name: cls.clone(),
                        constructor: Vec::new(),
                    })),
                );
            }
            RubyModeledSend::None
        }
        // `engine.start` — a same-class getter whose return class is known.
        Some(Node::Send(inner)) => {
            let bare =
                inner.recv.is_none() || matches!(inner.recv.as_deref(), Some(Node::Self_(_)));
            if bare
                && let Some(c) = scope.class
                && let Some(ret) = scope.ctx.returns.get(&format!("{c}.{}", inner.method_name))
            {
                return edge(
                    format!("{ret}.{method}"),
                    Some(SemanticValue::object(ObjectIdentity::Class {
                        name: ret.clone(),
                        constructor: Vec::new(),
                    })),
                );
            }
            RubyModeledSend::None
        }
        _ => RubyModeledSend::None,
    }
}

fn ivar_classes(scope: &RubyModelScope, attr: &str) -> Vec<String> {
    if let Some(classes) = scope.ivars.get(attr) {
        return classes.clone();
    }
    let Some(class) = scope.class else {
        return Vec::new();
    };
    let mut classes = Vec::new();
    if let Some(entry) = scope.ctx.classes.iter().find(|entry| entry.name == class) {
        for (_, cls) in entry.attr_classes.iter().filter(|(name, _)| name == attr) {
            if !classes.contains(cls) {
                classes.push(cls.clone());
            }
        }
    }
    classes
}
