//! Fresh tempfile names and the expressions that expose them as paths.

use effinterp_proto::{ProvenanceRef, ResourceExpr};
use rustpython_parser::ast::{self, Expr};

use super::modeled_values::PythonModeledValue;
use super::{PythonWalker, python_call_signature_matches};
use crate::python::call_resolution::python_call_argument;
use crate::python::literal_values::int_literal;
use crate::python::resolve::str_literal;

impl PythonWalker<'_, '_> {
    /// A fresh tempfile create can leave cleanup to the ordinary call walk.
    pub(super) fn model_tempfile_create(
        &mut self,
        name: &str,
        call: &ast::ExprCall,
        node: ProvenanceRef,
    ) -> bool {
        let Some(resource) = self.temporary_resource(call, name) else {
            return false;
        };
        // A temporary name is one no file held: the create cannot reach
        // an existing file. The effect says so (`fresh_name`) in a function
        // summary too; a summary's effects are not yet plan effects, so only
        // a direct call marks the host write.
        if let Some(slot) = self.emit("filesystem.create", resource, &[("fresh_name", true)], node)
            && self.capture.is_none()
        {
            self.builder.note_fresh_create(slot);
        }
        // Cleanup remains visible, including destructor-driven cleanup.
        if matches!(
            name,
            "tempfile.TemporaryDirectory" | "tempfile.NamedTemporaryFile"
        ) {
            return false;
        }
        true
    }

    pub(super) fn temporary_resource(
        &self,
        call: &ast::ExprCall,
        name: &str,
    ) -> Option<ResourceExpr> {
        let named = name == "tempfile.NamedTemporaryFile";
        let (suffix_index, prefix_index, dir_index) = if named { (4, 5, 6) } else { (0, 1, 2) };
        let (max, keywords, positional): (usize, &[&str], &[&str]) = match name {
            "tempfile.mkdtemp" => (
                3,
                &["suffix", "prefix", "dir"],
                &["suffix", "prefix", "dir"],
            ),
            "tempfile.mkstemp" => (
                4,
                &["suffix", "prefix", "dir", "text"],
                &["suffix", "prefix", "dir", "text"],
            ),
            "tempfile.TemporaryDirectory" => (
                3,
                &["suffix", "prefix", "dir", "ignore_cleanup_errors", "delete"],
                &["suffix", "prefix", "dir"],
            ),
            "tempfile.NamedTemporaryFile" => (
                8,
                &[
                    "mode",
                    "buffering",
                    "encoding",
                    "newline",
                    "suffix",
                    "prefix",
                    "dir",
                    "delete",
                    "errors",
                    "delete_on_close",
                ],
                &[
                    "mode",
                    "buffering",
                    "encoding",
                    "newline",
                    "suffix",
                    "prefix",
                    "dir",
                    "delete",
                ],
            ),
            _ => return None,
        };
        if !python_call_signature_matches(call, 0, max, keywords)
            || call.keywords.iter().any(|kw| {
                kw.arg
                    .as_ref()
                    .is_some_and(|key| positional[..call.args.len()].contains(&key.as_str()))
            })
        {
            return None;
        }
        if named
            && let Some(mode) = python_call_argument(call, 0, "mode")
            && !str_literal(mode).is_some_and(|mode| {
                matches!(
                    mode.as_str(),
                    "r" | "rb"
                        | "r+"
                        | "r+b"
                        | "rb+"
                        | "w"
                        | "wb"
                        | "w+"
                        | "w+b"
                        | "wb+"
                        | "a"
                        | "ab"
                        | "a+"
                        | "a+b"
                        | "ab+"
                        | "x"
                        | "xb"
                        | "x+"
                        | "x+b"
                        | "xb+"
                )
            })
        {
            return None;
        }
        if !call
            .args
            .iter()
            .chain(call.keywords.iter().map(|kw| &kw.value))
            .all(|arg| self.exact_value(arg, 0).is_some())
        {
            return None;
        }
        let literal = |index, key, default: &str| -> Option<String> {
            python_call_argument(call, index, key)
                .map(str_literal)
                .unwrap_or_else(|| Some(default.to_string()))
        };
        let prefix = literal(prefix_index, "prefix", "tmp")?;
        let suffix = literal(suffix_index, "suffix", "")?;
        // Keep only a bounded name component; metacharacters must not widen a generated name.
        if prefix
            .chars()
            .chain(suffix.chars())
            .any(|c| matches!(c, '/' | '*' | '?' | '[' | ']'))
        {
            return None;
        }
        let root = python_call_argument(call, dir_index, "dir")
            .map(|arg| self.resolve_fs(arg))
            .unwrap_or_else(|| ResourceExpr::Environment {
                name: "TMPDIR".into(),
            });
        let pattern = ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath {
                glob: format!("{prefix}*{suffix}"),
                narrowing: Default::default(),
            },
        };
        Some(ResourceExpr::Join {
            parts: vec![root, pattern],
        })
    }

    pub(super) fn modeled_temporary_path(&self, expr: &Expr) -> Option<ResourceExpr> {
        if let Expr::Subscript(subscript) = expr
            && int_literal(&subscript.slice) == Some(1)
            && let Some(PythonModeledValue::Temporary { resource, kind }) =
                self.modeled_value(&subscript.value)
            && kind == "tempfile.mkstemp"
        {
            return Some(resource);
        }
        if let Expr::Attribute(attr) = expr
            && attr.attr.as_str() == "name"
            && let Some(PythonModeledValue::Temporary { resource, kind }) =
                self.modeled_value(&attr.value)
            && matches!(
                kind.as_str(),
                "tempfile.NamedTemporaryFile" | "tempfile.TemporaryDirectory"
            )
        {
            return Some(resource);
        }
        None
    }

    pub(in crate::python) fn temporary_context_resource(
        &self,
        expr: &Expr,
    ) -> Option<ResourceExpr> {
        match self.modeled_value(expr)? {
            PythonModeledValue::Temporary { resource, kind }
                if kind == "tempfile.TemporaryDirectory" =>
            {
                Some(resource)
            }
            _ => None,
        }
    }
}
