use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, Effect,
    ExecutionRealm, Modality, Operation, ResourceExpr, ResourceIdentity,
};
use oxc_ast::ast::{CallExpression, Expression};

use super::JsSummaryVisitor;
use super::call_edges::call_edge_callee_name;
use crate::js::call_arguments::argument_expr;
use crate::js::expression_values::unparen;
use crate::js::model::filesystem_calls::{
    FsTransferSource, fs_dest_operation, fs_operation, fs_recursive_options, fs_transfer,
};
use crate::js::model::has_js_call_model;
use crate::js::model::network_calls::network_source_literal;
use crate::js::model::object_literals::js_call_option_true;
use crate::js::model::process_environment::{object_assigns_process_env, object_env_keys};
use crate::js::model::quiet_calls::{is_inert_callee, is_inert_module_call};
use crate::js::model::runtime_bindings::js_callee_base_name;
use crate::js::model::subprocess::{
    ShellOption, shell_command_source, subprocess_options_index, subprocess_shell_option,
};
use crate::js::resolve;
use crate::models::common::Attrs;
use crate::resource_transfer::TransferBinding;
use crate::value::unresolved_resource;

impl<'a> JsSummaryVisitor<'_, 'a> {
    /// Modeled calls contribute direct effects. Other nameable calls can become call edges.
    pub(super) fn capture_call(&mut self, call: &CallExpression<'a>) {
        // A loader use is no call edge: `LoadSites` records the module it
        // loads, or a dependency gap.
        if self.bindings.dynamic_imports.is_quiet_import_call(call)
            || (self.bindings.loader_uses).contains_key(&(call.span.start, call.span.end))
        {
            return;
        }
        let callee = unparen(&call.callee);

        if let Some(kind) = resolve::js_dynamic_exec_kind(callee) {
            self.record_opaque_boundary(&format!("dynamic code execution ({kind})"));
            return;
        }
        if object_assigns_process_env(call) {
            if !self.process_runtime {
                self.unsupported_process_receiver();
                return;
            }
            for argument in call.arguments.iter().skip(1) {
                let Some(keys) = argument
                    .as_expression()
                    .and_then(|source| object_env_keys(source, &self.object_literal_vars))
                else {
                    self.unknown_env_effect("environment.write", false);
                    continue;
                };
                for key in keys {
                    match key {
                        Some(name) => self.env_effect("environment.write", &name, false),
                        None => self.unknown_env_effect("environment.write", false),
                    }
                }
            }
            return;
        }

        // A call resolving to a known binding: a modeled effect API contributes
        // effects; an inert module (`path.join`, including `require('path').join`)
        // is dropped; any other resolved import is a cross-file call edge.
        // Resolution precedes the inert-callee check so `require('fs').rm` is
        // not dropped just because `require` itself is inert.
        if let Some(mc) = resolve::resolve_js_api_callee(callee, self.bindings)
            && !(mc.module == "__global__"
                && mc.function == "fetch"
                && self.local_names.contains("fetch"))
        {
            if is_inert_module_call(&mc.module, &mc.function, call) {
                return;
            }
            if !has_js_call_model(&mc.module, &mc.function, call) {
                self.record_call_edge(callee, call);
                return;
            }
            match mc.module.as_str() {
                "fs" | "fs/promises" => self.fs_effects(&mc.function, call),
                "child_process" => self.subprocess_effect(&mc.function, call),
                // Popular subprocess packages with an execFile-shaped API.
                "tinyexec" | "execa"
                    if matches!(mc.function.as_str(), "x" | "exec" | "execa" | "execaSync") =>
                {
                    self.subprocess_effect("execFile", call)
                }
                "http" | "https" if matches!(mc.function.as_str(), "request" | "get") => {
                    self.network_effect(call)
                }
                "http" | "https" => {}
                "__global__" if mc.function == "fetch" => self.network_effect(call),
                "node-fetch" | "node-fetch-native" if mc.function == "fetch" => {
                    self.network_effect(call)
                }
                _ => self.record_call_edge(callee, call),
            }
            return;
        }

        // Inert built-ins (`console.log`, `require`, `getBuiltinModule`) have
        // no external effect and are not cross-file calls.
        if (is_inert_callee(callee) || resolve::is_get_builtin_module(callee))
            && !js_callee_base_name(callee).is_some_and(|name| {
                self.local_names.contains(name) || self.bindings.declared.contains(name)
            })
        {
            return;
        }

        // Not a known binding: a local-function call, an unknown global, or a
        // method on a local object. Record it as a call edge if it is nameable.
        if call_edge_callee_name(callee).is_some() {
            self.record_call_edge(callee, call);
        } else {
            // A computed or otherwise unnameable callee cannot be linked.
            self.record_opaque_boundary("call to an unnameable callee");
        }
    }

    fn fs_effects(&mut self, function: &str, call: &CallExpression<'a>) {
        let Some((operation, append)) = fs_operation(function) else {
            return;
        };
        let Some(target) = call.arguments.first() else {
            return;
        };
        let resource = self.call_argument_resource(target);
        let mut attributes = BTreeMap::new();
        if append {
            attributes.insert("append".to_string(), AttrValue::Bool(true));
        }
        let recursive = fs_recursive_options(function).is_some_and(|index| {
            js_call_option_true(call, index, "recursive", &self.object_literal_vars)
        });
        let dest_operation = fs_dest_operation(function);
        if recursive && dest_operation.is_none() {
            attributes.insert("recursive".to_string(), AttrValue::Bool(true));
        }
        let first_slot = self.push_effect(operation, resource.clone(), attributes);
        // A copy pairs its source content read; a rename pairs the source
        // entry delete the `filesystem.move` layer stands for.
        let source_slot = match fs_transfer(function) {
            Some(FsTransferSource::ContentRead) => first_slot,
            Some(FsTransferSource::EntryDelete) => {
                self.push_effect("filesystem.delete", resource, BTreeMap::new())
            }
            None => None,
        };
        if let Some(op) = dest_operation
            && let Some(dest) = call.arguments.get(1)
        {
            let resource = self.call_argument_resource(dest);
            let attributes = if recursive {
                BTreeMap::from([("recursive".to_string(), AttrValue::Bool(true))])
            } else {
                BTreeMap::new()
            };
            let destination_slot = self.push_effect(op, resource, attributes);
            self.record_transfer(source_slot, destination_slot);
        }
    }

    fn network_effect(&mut self, call: &CallExpression<'a>) {
        let resource = match call.arguments.first().and_then(argument_expr) {
            Some(expr) => match unparen(expr) {
                Expression::Identifier(id) => self
                    .source_literals
                    .get(id.name.as_str())
                    .map(|value| network_source_literal(value))
                    .unwrap_or_else(|| resolve::js_url_resource(expr)),
                _ => resolve::js_url_resource(expr),
            },
            _ => unresolved_resource("network"),
        };
        self.push_effect("network.request", resource, BTreeMap::new());
    }

    /// An empty environment key is recorded as an unresolved variable.
    pub(super) fn env_effect(&mut self, operation: &str, name: &str, unset: bool) {
        if name.is_empty() {
            self.unknown_env_effect(operation, unset);
            return;
        }
        self.push_effect(
            operation,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable {
                    name: name.to_string(),
                },
            },
            unset
                .then(|| ("unset".to_string(), AttrValue::Bool(true)))
                .into_iter()
                .collect(),
        );
    }

    /// Keep the environment operation even when its key is unresolved.
    pub(super) fn unknown_env_effect(&mut self, operation: &str, unset: bool) {
        self.push_effect(
            operation,
            unresolved_resource("environment"),
            unset
                .then(|| ("unset".to_string(), AttrValue::Bool(true)))
                .into_iter()
                .collect(),
        );
    }

    /// A function that spawns a subprocess: the spawned command is not composed
    /// into the summary (that is the execution frontend's job), so record an
    /// explicit boundary rather than fabricate or drop the effect.
    fn subprocess_effect(&mut self, function: &str, call: &CallExpression<'a>) {
        // The exec itself is a process effect (matching the Python summarizer);
        // the spawned command's own effects stay uncomposed, hence the boundary.
        // The first argument is the program when it is a string (`exec("git")`).
        let shell_source = matches!(
            function,
            "execFile" | "execFileSync" | "spawn" | "spawnSync"
        )
        .then(|| {
            subprocess_shell_option(
                call,
                subprocess_options_index(call, &self.object_literal_vars),
                &self.object_literal_vars,
                &|_| None,
            )
        })
        .filter(|shell| *shell != ShellOption::Disabled)
        .map(|_| shell_command_source(call));
        if matches!(shell_source, Some(None)) {
            self.record_opaque_boundary("child_process shell with non-literal command");
            return;
        }
        let resource = if let Some(Some(source)) = shell_source {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::Process {
                    executable: source,
                    path: None,
                    argv: Vec::new(),
                    cwd: None,
                },
            }
        } else {
            call.arguments
                .first()
                .and_then(argument_expr)
                .map(resolve::js_process_resource)
                .unwrap_or(unresolved_resource("process"))
        };
        self.push_effect("process.exec", resource.clone(), Attrs::new());
        self.boundaries.push(Boundary {
            reason: BoundaryReason::UNCOMPOSED_SUBPROCESS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: Some(resource),
            callee: None,
            domains: effinterp_proto::DOMAINS
                .iter()
                .map(|d| Domain::new(*d))
                .collect(),
            provenance: Vec::new(),
            limit: None,
            detail: Some("subprocess spawned inside a summarized function".to_string()),
        });
    }

    /// Push one effect and report its slot, so a transfer emitter can pair the
    /// endpoints it just produced.
    fn push_effect(
        &mut self,
        operation: &str,
        resource: ResourceExpr,
        attributes: Attrs,
    ) -> Option<u32> {
        // Provenance is filled where the summary is applied at a call site
        // (`dependency_calls::apply_function`, or repository composition).
        self.effects.push(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource,
            attributes,
            modality: Modality::May,
            realm: ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: Vec::new(),
        });
        Some(self.effects.len() as u32 - 1)
    }

    fn record_transfer(&mut self, source: Option<u32>, destination: Option<u32>) {
        let (Some(source), Some(destination)) = (source, destination) else {
            return;
        };
        let binding = TransferBinding::new(source, destination);
        if !self.transfers.contains(&binding) {
            self.transfers.push(binding);
        }
    }

    /// Emit at most one environment boundary per summary visitor.
    pub(super) fn unsupported_process_receiver(&mut self) {
        if self.unsupported_process_receiver_reported {
            return;
        }
        self.unsupported_process_receiver_reported = true;
        self.boundaries.push(Boundary {
            reason: BoundaryReason::PARTIAL_ANALYSIS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new("environment")],
            provenance: Vec::new(),
            limit: None,
            detail: Some("process receiver is not runtime-backed".to_string()),
        });
    }
}
