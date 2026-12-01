//! Calls through an exact ctypes C library handle.

use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};
use rustpython_parser::ast::{self, Constant, Expr};
use rustpython_parser::text_size::TextRange;

use super::PythonWalker;
use super::filesystem_calls::chmod_grants;
use crate::python::call_resolution::python_call_argument;
use crate::python::resolve::str_literal;

/// `CDLL(None)` is the process C library. A libc soname is the same library.
fn libc_handle(expr: &Expr) -> bool {
    match expr {
        Expr::Constant(constant) => match &constant.value {
            Constant::None => true,
            Constant::Str(name) => {
                let name = name.rsplit('/').next().unwrap_or(name);
                matches!(
                    name,
                    "c" | "libc"
                        | "libc.so"
                        | "libc.so.6"
                        | "libc.so.1"
                        | "libc.dylib"
                        | "libSystem.B.dylib"
                ) || name.starts_with("libc.so.")
            }
            _ => false,
        },
        _ => false,
    }
}

impl PythonWalker<'_, '_> {
    /// `ctypes.CDLL(None).chmod` and `.system` are libc once the library
    /// argument is `None` or a libc soname and the path or command is known.
    /// An unknown argument keeps a boundary and does not also become an
    /// unresolved attribute call. A different library is left to the walker.
    pub(super) fn model_ctypes_libc(&mut self, call: &ast::ExprCall, span: TextRange) -> bool {
        let Expr::Attribute(attribute) = call.func.as_ref() else {
            return false;
        };
        let function = attribute.attr.as_str();
        if !matches!(function, "chmod" | "system") {
            return false;
        }
        let Expr::Call(loader) = attribute.value.as_ref() else {
            return false;
        };
        let Some(name) = self.imports.resolve_callee(&loader.func) else {
            return false;
        };
        if !matches!(name.as_str(), "ctypes.CDLL" | "ctypes.cdll.LoadLibrary") {
            return false;
        }
        let Some(library) = python_call_argument(loader, 0, "name") else {
            return false;
        };
        if !libc_handle(library) {
            return false;
        }
        let node = self.span_node(span);
        match function {
            "chmod" => self.ctypes_chmod(call, node),
            "system" => self.ctypes_system(call, node),
            _ => {}
        }
        true
    }

    fn ctypes_chmod(&mut self, call: &ast::ExprCall, node: ProvenanceRef) {
        let Some(path) = call.args.first().and_then(|path| self.ctypes_path(path)) else {
            self.opaque_boundary("ctypes chmod path is not a literal", node);
            return;
        };
        let grants = chmod_grants(call.args.get(1));
        let effect = self.emit("filesystem.metadata", path, &grants, node);
        self.set_effect_action(effect, "chmod");
    }

    fn ctypes_system(&mut self, call: &ast::ExprCall, node: ProvenanceRef) {
        let Some(command) = call
            .args
            .first()
            .and_then(|command| self.ctypes_command(command))
        else {
            self.opaque_boundary("ctypes system command is not a literal", node);
            return;
        };
        self.defer_or_nest_shell(
            ResourceExpr::Literal { value: command },
            self.cwd.clone(),
            self.chdir.clone(),
            self.cwd_node,
            node,
            None,
            "ctypes system command is not a literal",
        );
    }

    fn ctypes_path(&self, expr: &Expr) -> Option<ResourceExpr> {
        if let Expr::Constant(constant) = expr
            && let Constant::Bytes(bytes) = &constant.value
        {
            let text = std::str::from_utf8(bytes).ok()?;
            return Some(crate::paths::resolve_fs_path(text, self.cwd.as_deref()));
        }
        // A name or other expression is not the path libc receives. Resolving
        // it would record an unbound name instead of this call's own boundary.
        if str_literal(expr).is_none() && self.known_string(expr).is_none() {
            return None;
        }
        let resource = self.resolve_fs(expr);
        matches!(
            resource,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { .. }
            }
        )
        .then_some(resource)
    }

    fn ctypes_command(&self, expr: &Expr) -> Option<String> {
        if let Some(text) = str_literal(expr).or_else(|| self.known_string(expr)) {
            return Some(text);
        }
        if let Expr::Constant(constant) = expr
            && let Constant::Bytes(bytes) = &constant.value
        {
            return String::from_utf8(bytes.clone()).ok();
        }
        None
    }
}
