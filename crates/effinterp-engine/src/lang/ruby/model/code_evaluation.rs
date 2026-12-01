use effinterp_proto::{Effect, ResourceExpr};
use lib_ruby_parser::Node;
use lib_ruby_parser::nodes::Send;

use super::super::syntax::ruby_literal_string;
use super::decoded_values::ruby_value_is_decoded;
use super::network_calls::ruby_remote_response_body;
use super::process_spawn::ruby_executable_resource;
use super::{RubyModelScope, RubyModeledSend, ruby_modeled_effect};

/// Model Ruby code evaluation when the source is recoverable or its origin is known.
pub(super) fn model_ruby_code_evaluation(
    s: &Send,
    recv: Option<&str>,
    scope: &RubyModelScope,
) -> Option<RubyModeledSend> {
    let method = s.method_name.as_str();
    if method == "eval"
        && (s.recv.is_none() || recv == Some("Kernel"))
        && s.args.len() == 1
        && scope.ctx.literal_builtins
        && let Some(source) = s.args.first().and_then(ruby_literal_string)
    {
        return Some(RubyModeledSend::LiteralEval(source));
    }

    // `eval(CODE [, binding, file, line])`, `binding.eval(CODE)`, and
    // `instance_eval`/`class_eval`/`module_eval` of a string all run CODE
    // (Kernel#eval, Binding#eval, BasicObject#instance_eval, Module#class_eval).
    let evaluates = match method {
        "eval" => match s.recv.as_deref() {
            None => true,
            Some(Node::Send(call)) => {
                call.method_name == "binding" && call.recv.is_none() && call.args.is_empty()
            }
            Some(_) => matches!(recv, Some("Kernel" | "TOPLEVEL_BINDING")),
        },
        "instance_eval" | "class_eval" | "module_eval" => true,
        _ => false,
    };
    if evaluates
        && let Some(code) = s.args.first()
        && let Some(url) = match code {
            Node::Lvar(local) => scope.remote_bodies.get(&local.name).cloned(),
            other => ruby_remote_response_body(other, scope.env, scope.cwd),
        }
    {
        return Some(RubyModeledSend::RemoteEval(url));
    }
    if evaluates
        && s.args
            .first()
            .is_some_and(|code| ruby_value_is_decoded(code, scope.decoded_locals))
    {
        return Some(RubyModeledSend::DecodedCode("eval"));
    }
    None
}

/// The request an `eval` of a web response body sends, then the evaluation
/// of that body in this interpreter; slot 0 transfers into slot 1.
pub(in crate::lang::ruby) fn ruby_remote_eval_effects(url: ResourceExpr) -> Vec<Effect> {
    let mut execution = ruby_modeled_effect(
        "process.code_execution",
        ruby_executable_resource(None),
        false,
    );
    execution.attributes.insert(
        "source".to_string(),
        effinterp_proto::AttrValue::String("argument".to_string()),
    );
    vec![
        ruby_modeled_effect("network.request", url, false),
        execution,
    ]
}

/// The decoder's output transfers into the interpreter or command that runs it.
pub(in crate::lang::ruby) fn ruby_decoded_code_effects() -> (Effect, Effect) {
    let mut decode = ruby_modeled_effect(
        "process.stream_transform",
        ruby_executable_resource(None),
        false,
    );
    decode.request_assurance = effinterp_proto::RequestAssurance::Exact;
    decode.attributes.insert(
        "transform".to_string(),
        effinterp_proto::AttrValue::String("decode".to_string()),
    );
    let mut execution = ruby_modeled_effect(
        "process.code_execution",
        ruby_executable_resource(None),
        false,
    );
    execution.attributes.insert(
        "source".to_string(),
        effinterp_proto::AttrValue::String("argument".to_string()),
    );
    (decode, execution)
}
