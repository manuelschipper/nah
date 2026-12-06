//! Ruby Send dispatch shared by the live walk and summary capture.

mod call_edges;
pub(super) mod code_evaluation;
pub(super) mod decoded_values;
pub(super) mod environment_calls;
mod file_permissions;
mod filesystem_calls;
pub(super) mod network_calls;
pub(super) mod proc_dispatch;
pub(super) mod process_spawn;
pub(super) mod resource_values;

use std::collections::HashMap;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, Domain, Effect, ExecutionRealm, Modality, Operation,
    ResourceExpr,
};
use lib_ruby_parser::Node;
use lib_ruby_parser::nodes::Send;

use crate::SemanticValue;
use crate::builder::KNOWN_DOMAINS;
use crate::module_summary::CallEdge;
use crate::resource_transfer::TransferBinding;
use crate::summary::has_text_concat;

use self::call_edges::model_ruby_call_edges;
use self::code_evaluation::model_ruby_code_evaluation;
use self::decoded_values::RubyDecodedLocals;
use self::environment_calls::model_ruby_env_call;
use self::filesystem_calls::{
    model_rake_filesystem_call, model_ruby_dir_call, model_ruby_file_call,
    model_ruby_fileutils_call, model_ruby_io_file_call, model_ruby_pathname_call,
    model_ruby_yaml_file_call,
};
use self::network_calls::{
    model_ruby_http_post, model_ruby_network_request, model_ruby_tcp_socket_connect,
};
use self::process_spawn::{model_ruby_open3, model_ruby_spawn};
use super::call_resolution::{resolve_ruby_receiver_method, resolve_same_file_ruby_call};
use super::file_context::RubyFileContext;
use super::module_load::ruby_module_load_boundary;
use super::syntax::{ruby_constant_path, ruby_literal_string};

/// What a `Send` resolves to.
#[derive(Clone)]
pub(super) enum RubyModeledSend {
    Effects {
        effects: Vec<Effect>,
        /// Source-to-destination transfer pairings among `effects`, by slot.
        transfers: Vec<TransferBinding>,
        /// A fact about `effects` the call leaves unknown.
        boundary: Option<Boundary>,
    },
    Boundary(Boundary),
    /// A reached builtin load; its boundary is needed only if the feature is not modeled.
    ModuleLoad(Option<Boundary>),
    LiteralEval(String),
    /// `eval` of a web response body: the endpoint the code is fetched from.
    RemoteEval(ResourceExpr),
    /// A decoder's result runs as code in Ruby or as a command string.
    DecodedCode(&'static str),
    /// A shell command string to nest as a nested Shell subject.
    ShellSpawn {
        source: ResourceExpr,
        cwd: Option<ResourceExpr>,
        stdout: Option<ResourceExpr>,
    },
    /// Argv words to nest as a nested Exec subject. Unbound names stay
    /// parameters so the call site can substitute them.
    ExecSpawn {
        argv: Vec<ResourceExpr>,
        cwd: Option<ResourceExpr>,
        /// The file an `out:` option sends the child's stdout to.
        stdout: Option<ResourceExpr>,
    },
    /// A spawn whose command was not statically recoverable; carries the
    /// executable name when the argv head was literal.
    SpawnUnresolved(Option<String>),
    /// User-code call edges to record (and follow, where resolvable).
    Calls(Vec<CallEdge>),
    None,
}

/// Modeling context: parameter bindings, the enclosing class, the file's
/// definitions, and constructor-typed locals.
pub(super) struct RubyModelScope<'a> {
    pub(super) env: &'a HashMap<String, ResourceExpr>,
    pub(super) cwd: Option<&'a str>,
    pub(super) class: Option<&'a str>,
    pub(super) ctx: &'a RubyFileContext,
    pub(super) vars: &'a HashMap<String, Vec<String>>,
    pub(super) class_refs: &'a HashMap<String, String>,
    pub(super) ivars: &'a HashMap<String, Vec<String>>,
    pub(super) remote_bodies: &'a HashMap<String, ResourceExpr>,
    pub(super) decoded_locals: &'a RubyDecodedLocals,
}

/// Send effects lower resources here, leaving textual joins for call-site binding.
pub(super) fn ruby_modeled_effect(op: &str, resource: ResourceExpr, recursive: bool) -> Effect {
    let mut attributes = std::collections::BTreeMap::new();
    if recursive {
        attributes.insert(
            "recursive".to_string(),
            effinterp_proto::AttrValue::Bool(true),
        );
    }
    let mut effect = Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new(op),
        resource,
        attributes,
        modality: Modality::May,
        execution: effinterp_proto::ExecutionNodeRef(0),
        condition: None,
        realm: ExecutionRealm::Host,
        provenance: vec![],
    };
    if !has_text_concat(&effect.resource) {
        let value = SemanticValue::from(&effect.resource);
        crate::lower_effect_value(&mut effect, &value);
    }
    effect
}

impl RubyModeledSend {
    /// Modeled effects with no transfer pairing.
    fn effects(effects: Vec<Effect>) -> Self {
        Self::Effects {
            effects,
            transfers: Vec::new(),
            boundary: None,
        }
    }
}

/// Dispatch one Ruby method call. Same-file definitions can shadow builtin modeling.
pub(super) fn model_ruby_send(s: &Send, scope: &RubyModelScope) -> RubyModeledSend {
    let method = s.method_name.as_str();
    let recv = s.recv.as_deref().and_then(ruby_constant_path);
    if matches!(s.recv.as_deref(), None | Some(Node::Self_(_)))
        && (scope
            .class
            .is_some_and(|class| resolve_ruby_receiver_method(scope.ctx, class, method).is_some())
            || scope.ctx.method_definition(method).is_some())
    {
        return model_ruby_call_edges(s, recv, method, scope);
    }
    if super::load_path::inert_call(s)
        || scope
            .ctx
            .load_path
            .inert
            .contains(&(s.expression_l.begin, s.expression_l.end))
    {
        return RubyModeledSend::None;
    }

    if s.recv.is_none() && matches!(method, "require" | "require_relative" | "load") {
        return RubyModeledSend::ModuleLoad(ruby_module_load_boundary(s));
    }

    if s.recv.is_none() && scope.ctx.rake_dsl && scope.ctx.method_definition(method).is_none() {
        match method {
            "task" | "namespace" | "file" | "directory" => return RubyModeledSend::None,
            "sh" | "ruby" => return model_ruby_spawn(&s.args, scope, false),
            _ => {}
        }
        if let Some(modeled) = model_rake_filesystem_call(s, scope) {
            return modeled;
        }
    }

    if let Some(modeled) = model_ruby_code_evaluation(s, recv.as_deref(), scope) {
        return modeled;
    }

    if matches!(method, "send" | "__send__" | "public_send") {
        let selected = s.args.first().and_then(|argument| match argument {
            Node::Sym(symbol) => symbol.name.to_string().ok(),
            other => ruby_literal_string(other),
        });
        if let Some(selected) = selected {
            let mut direct = s.clone();
            direct.method_name = selected.clone();
            direct.args.remove(0);
            if let RubyModeledSend::Calls(edges) =
                model_ruby_call_edges(&direct, recv.clone(), &selected, scope)
                && edges
                    .iter()
                    .all(|edge| resolve_same_file_ruby_call(scope.ctx, edge).is_some())
            {
                return RubyModeledSend::Calls(edges);
            }
            // Only a proven constant receiver can select a builtin API. Do not
            // recursively interpret reflection selectors as API names.
            if scope.ctx.literal_builtins
                && recv.is_some()
                && !matches!(selected.as_str(), "send" | "__send__" | "public_send")
                && let modeled @ (RubyModeledSend::Effects { .. }
                | RubyModeledSend::ShellSpawn { .. }
                | RubyModeledSend::DecodedCode(_)
                | RubyModeledSend::ExecSpawn { .. }
                | RubyModeledSend::SpawnUnresolved(_)) = model_ruby_send(&direct, scope)
            {
                return modeled;
            }
        }
    }

    // Dynamic dispatch we cannot follow.
    if matches!(
        method,
        "eval"
            | "send"
            | "__send__"
            | "instance_eval"
            | "define_method"
            | "public_send"
            | "const_get"
    ) {
        return RubyModeledSend::Boundary(ruby_dynamic_code_boundary(method));
    }

    // Kernel / Process spawns (receiver-less, `Kernel.`/`Process.` prefixed,
    // or backtick).
    if (s.recv.is_none() || matches!(recv.as_deref(), Some("Kernel") | Some("Process")))
        && matches!(method, "system" | "exec" | "spawn" | "`")
    {
        return model_ruby_spawn(&s.args, scope, false);
    }

    match recv.as_deref() {
        Some("TCPSocket") if matches!(method, "open" | "new") => {
            return model_ruby_tcp_socket_connect(s, scope);
        }
        Some("File") => return model_ruby_file_call(s, scope),
        Some("IO") if method == "popen" => {
            return model_ruby_spawn(&s.args, scope, true);
        }
        Some("IO") => return model_ruby_io_file_call(s, scope),
        Some("FileUtils") => return model_ruby_fileutils_call(s, scope),
        Some("Dir") => return model_ruby_dir_call(s, scope),
        Some("YAML") => return model_ruby_yaml_file_call(s, scope),
        Some("PTY") if method == "spawn" => {
            return model_ruby_spawn(&s.args, scope, false);
        }
        Some("Open3") => return model_ruby_open3(s, scope),
        Some("ENV") => return model_ruby_env_call(s),
        Some("Net::HTTP") if method == "post" => return model_ruby_http_post(s, scope),
        Some("Net::HTTP") if matches!(method, "get" | "get_response" | "start") => {
            return model_ruby_network_request(&s.args, scope.env, scope.cwd);
        }
        Some("URI") | Some("Kernel") if method == "open" => {
            return model_ruby_network_request(&s.args, scope.env, scope.cwd);
        }
        Some("Kernel") => return RubyModeledSend::None,
        _ => {}
    }

    if let Some(modeled) = model_ruby_pathname_call(s, scope) {
        return modeled;
    }
    model_ruby_call_edges(s, recv, method, scope)
}

/// Unresolved Ruby execution or reflection can affect any effect domain.
pub(super) fn ruby_dynamic_code_boundary(method: &str) -> Boundary {
    Boundary {
        reason: BoundaryReason::UNMODELED_DYNAMIC_CODE,
        class: BoundaryClass::Unresolved,
        scope: effinterp_proto::BoundaryScope::Invocation,
        affected_resource: None,
        callee: Some(effinterp_proto::CalleeReference {
            module: "ruby".to_string(),
            symbol: method.to_string(),
        }),
        domains: KNOWN_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
        provenance: vec![],
        limit: None,
        detail: Some(format!("dynamic {method}")),
    }
}

/// A full proc or receiver candidate set leaves possible dispatch beyond the cap.
pub(super) fn ruby_callback_candidate_limit_boundary() -> Boundary {
    Boundary {
        reason: BoundaryReason::DYNAMIC_DISPATCH,
        class: BoundaryClass::Unresolved,
        scope: effinterp_proto::BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: KNOWN_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
        provenance: vec![],
        limit: Some("max_callback_values".to_string()),
        detail: Some("ruby callback or receiver candidate limit exceeded".to_string()),
    }
}
