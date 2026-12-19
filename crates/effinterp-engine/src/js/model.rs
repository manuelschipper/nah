//! Modeled Node.js and JavaScript runtime APIs.
//!
//! The execution walk and repository summaries share the API classifiers.
//! The live models here record effects and flow in the execution walk.

mod argument_words;
mod decoded_bytes;
mod dynamic_code;
pub(super) mod filesystem_calls;
pub(super) mod network_calls;
pub(super) mod object_literals;
pub(super) mod process_environment;
pub(super) mod quiet_calls;
pub(super) mod runtime_bindings;
pub(super) mod subprocess;
mod working_directory;

use effinterp_proto::{Effect, Modality, Operation, ResourceExpr};
use oxc_ast::ast::{CallExpression, Expression};

use self::dynamic_code::is_vm_code_call;
use self::filesystem_calls::{
    acts_on_bun_file_receiver, external_fs_call_effects, has_fs_call_model, runtime_fs_function,
};
use super::expression_values::unparen;
use super::resolve::{self, JsModuleCall};
use super::socket_streams::{is_net_connect, returns_piped_child};
use super::source_string_state::SourceStringState;
use super::walker::JsWalker;
use crate::value::unresolved_resource;

/// Indexed `source_env` members recovered as exec argv. Past this count the
/// remaining words become one `Unknown` so a truncated tail is not dropped
/// silently.
const TRACKED_ARGV_INDEX_LIMIT: usize = 32;
const MAX_KNOWN_PROMISE_DEPTH: u32 = 8;
const MAX_JSON_LITERAL_DEPTH: usize = 64;

/// The effects a call into a modeled external JS module performs, for
/// cross-file composition: a repo-file re-export chain may end at an external
/// module (zx's `export const fs = wrap('fs', _fs)`), and the composer then
/// needs the modeled effect for `<module>.<function>` at the original call
/// site. `args` are the caller's already-lowered argument resources. None when
/// the module/function pair is not modeled — the caller must stay loud.
pub fn js_external_effects(
    module: &str,
    function: &str,
    args: &[ResourceExpr],
) -> Option<Vec<Effect>> {
    match module {
        "fs" | "fs/promises" => external_fs_call_effects(function, args),
        "child_process" => matches!(
            function,
            "exec" | "execSync" | "execFile" | "execFileSync" | "spawn" | "spawnSync" | "fork"
        )
        .then(|| {
            vec![external_call_effect(
                "process.exec",
                unresolved_resource("process"),
            )]
        }),
        "node-fetch" | "node-fetch-native" | "__global__" => (function == "fetch").then(|| {
            vec![external_call_effect(
                "network.request",
                unresolved_resource("network"),
            )]
        }),
        _ => None,
    }
}

fn external_call_effect(operation: &str, resource: ResourceExpr) -> Effect {
    Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes: Default::default(),
        modality: Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance: Vec::new(),
    }
}

/// Classify a resolved API call for both the execution walk and repository summaries.
pub(super) fn has_js_call_model(module: &str, function: &str, call: &CallExpression<'_>) -> bool {
    match module {
        "fs" | "fs/promises" => has_fs_call_model(function, call),
        "child_process" => matches!(
            function,
            "exec" | "execSync" | "execFile" | "execFileSync" | "spawn" | "spawnSync" | "fork"
        ),
        "tinyexec" | "execa" => matches!(function, "x" | "exec" | "execa" | "execaSync"),
        "deno" | "bun" => match runtime_fs_function(module, function) {
            // The path is the argument of the `Bun.file(path)` receiver.
            Some(_) if acts_on_bun_file_receiver(module, function) => true,
            Some(function) => has_js_call_model("fs", function, call),
            None => matches!(
                function,
                "Command.output" | "Command.outputSync" | "Command.spawn" | "spawn" | "spawnSync"
            ),
        },
        "http" | "https" => matches!(function, "request" | "get"),
        "__global__" | "node-fetch" | "node-fetch-native" => function == "fetch",
        _ => false,
    }
}

impl<'a> JsWalker<'_, 'a> {
    /// Whether this callee resolves to a modeled effect API or dynamic-exec
    /// (which `model_js_api_call` already handled), so it needs no unresolved marker.
    pub(super) fn is_modeled_js_call(&self, call: &CallExpression<'a>) -> bool {
        if resolve::js_dynamic_exec_kind(&call.callee).is_some()
            || self.proven_chdir(call).is_some()
            || self.socket_piped_to_child(call).is_some()
        {
            return true;
        }
        self.resolve_effect_callee(&call.callee).is_some_and(|c| {
            has_js_call_model(&c.module, &c.function, call)
                || is_vm_code_call(&c.module, &c.function)
                || is_net_connect(&c.module, &c.function)
        })
    }

    /// Model a call after its arguments have been evaluated, using each argument's saved state.
    pub(super) fn model_js_api_call(
        &mut self,
        call: &CallExpression<'a>,
        argument_states: &[SourceStringState],
    ) {
        if self.model_decode_call(call) {
            return;
        }
        if let Some(kind) = resolve::js_dynamic_exec_kind(&call.callee) {
            self.model_dynamic_exec_call(kind, call);
            return;
        }
        if let Some(path) = self.proven_chdir(call) {
            self.enter_directory(path, call.span);
            return;
        }
        if self.model_process_env_assign(call) {
            return;
        }
        if self.model_server_listen(call) {
            return;
        }
        if let Some((connection, root, launch)) = self.socket_piped_to_child(call) {
            self.pipe_socket_to_child(connection, root, launch);
            return;
        }
        let Some(callee) = self.resolve_effect_callee(&call.callee) else {
            return;
        };
        if is_net_connect(&callee.module, &callee.function) {
            self.net_connect(call);
            return;
        }
        if is_vm_code_call(&callee.module, &callee.function) {
            self.model_vm_code_call(&callee.function, call);
            return;
        }
        if !has_js_call_model(&callee.module, &callee.function, call) {
            return;
        }
        match callee.module.as_str() {
            "fs" | "fs/promises" => self.model_js_fs_call(&callee.function, call, argument_states),
            "child_process" => {
                let (first_node, first_effect) =
                    (self.builder.execution_count(), self.builder.effects_len());
                self.model_child_process_call(&callee.function, call);
                if returns_piped_child(&callee.function, call, &self.object_literal_vars) {
                    self.record_child(call, first_node, first_effect);
                }
            }
            // Popular subprocess packages with an execFile-shaped API
            // (`x(cmd, args)` / `execa(cmd, args)`).
            "tinyexec" | "execa"
                if matches!(
                    callee.function.as_str(),
                    "x" | "exec" | "execa" | "execaSync"
                ) =>
            {
                self.model_child_process_call("execFile", call)
            }
            "http" | "https" if matches!(callee.function.as_str(), "request" | "get") => {
                self.model_js_http_call(&callee.function, call, argument_states)
            }
            "__global__" if callee.function == "fetch" => {
                self.model_js_http_call("fetch", call, argument_states)
            }
            "deno" | "bun" => self.model_deno_or_bun_call(&callee, call, argument_states),
            "node-fetch" | "node-fetch-native" if callee.function == "fetch" => {
                self.model_js_http_call("fetch", call, argument_states)
            }
            _ => {}
        }
    }

    /// Deno and Bun file and subprocess APIs. File calls share the `fs` model;
    /// `Bun.file(path).delete()` deletes the receiver's path.
    fn model_deno_or_bun_call(
        &mut self,
        callee: &JsModuleCall,
        call: &CallExpression<'a>,
        argument_states: &[SourceStringState],
    ) {
        if let Some(function) = runtime_fs_function(&callee.module, &callee.function) {
            match unparen(&call.callee) {
                Expression::StaticMemberExpression(member)
                    if acts_on_bun_file_receiver(&callee.module, &callee.function) =>
                {
                    if let Expression::CallExpression(file) = unparen(&member.object) {
                        self.model_js_fs_call(function, file, &[]);
                    }
                }
                _ => self.model_js_fs_call(function, call, argument_states),
            }
            return;
        }
        self.runtime_subprocess_call(&callee.function, call);
    }
}
