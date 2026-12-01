//! Command lookup and process signals from Python's standard library.

use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};
use rustpython_parser::ast::{self, Expr};
use rustpython_parser::text_size::TextRange;

use super::safe_calls::PythonExactValue;
use super::{MAX_WHICH_SEARCH_PATHS, PythonWalker, python_call_signature_matches};
use crate::python::call_resolution::{self, python_call_argument};
use crate::python::resolve::{self, str_literal};

impl PythonWalker<'_, '_> {
    /// Command lookup reads PATH unless the request supplies a path or a direct filename.
    pub(super) fn model_shutil_which(
        &mut self,
        name: &str,
        call: &ast::ExprCall,
        span: TextRange,
        node: ProvenanceRef,
    ) -> bool {
        if !python_call_signature_matches(call, 1, 1, &["mode", "path"]) {
            return false;
        }
        if !self.python_operands_safe(call)
            || self.exact_value(&call.args[0], 0) != Some(PythonExactValue::Text)
        {
            return false;
        }
        let command = match &call.args[0] {
            Expr::Name(name) => match self.var_scope.get(name.id.as_str()) {
                Some(ResourceExpr::Literal { value }) => Some(value.clone()),
                _ => None,
            },
            argument => str_literal(argument),
        };
        let direct = command
            .as_ref()
            .is_some_and(|command| command.contains('/'));
        if !direct
            && !call
                .keywords
                .iter()
                .any(|kw| kw.arg.as_ref().is_some_and(|name| name.as_str() == "path"))
        {
            self.emit(
                "environment.read",
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable {
                        name: "PATH".into(),
                    },
                },
                &[],
                node,
            );
        }
        if direct {
            self.fs_op(call, 0, "filesystem.read", &[("metadata", true)], span);
        } else if let Some(command) = command
            && let Some(paths) = python_call_argument(call, 2, "path").and_then(str_literal)
            && paths.split(':').count() <= MAX_WHICH_SEARCH_PATHS
        {
            if paths.is_empty() {
                return true;
            }
            for directory in paths.split(':') {
                let candidate = if directory.is_empty() {
                    command.clone()
                } else {
                    format!("{directory}/{command}")
                };
                let resource = crate::paths::resolve_fs_path(&candidate, self.cwd.as_deref());
                self.emit("filesystem.read", resource, &[("metadata", true)], node);
            }
        } else {
            self.emit_unresolved_call(
                name,
                effinterp_proto::BoundaryReason::EXTERNAL_UNMODELED,
                effinterp_proto::BoundaryClass::Unmodeled,
                &["filesystem"],
                span,
                call_resolution::python_callee_reference(name),
            );
        }
        true
    }

    /// A signal effect can precede an opaque call when its operands lack exact evidence.
    pub(super) fn model_os_signal(&mut self, call: &ast::ExprCall, node: ProvenanceRef) -> bool {
        if !python_call_signature_matches(call, 2, 2, &[]) {
            return false;
        }
        self.emit(
            "process.signal",
            resolve::symbolic_resource(&call.args[0], "process"),
            &[],
            node,
        );
        if call
            .args
            .iter()
            .any(|arg| self.exact_value(arg, 0).is_none())
        {
            return false;
        }
        true
    }
}
