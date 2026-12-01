//! Filesystem effects of Python os, shutil and glob calls.

use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};
use rustpython_parser::ast;
use rustpython_parser::ast::Expr;
use rustpython_parser::text_size::TextRange;

use super::safe_calls::PythonExactValue;
use super::{PythonWalker, python_call_signature_matches};
use crate::python::call_resolution::{keyword_bool, python_call_argument};
use crate::python::literal_values::int_literal;
use crate::python::resolve::str_literal;
use crate::value::unresolved_resource;

/// The world-write, setuid and setgid bits an integer-literal chmod mode sets.
/// A mode that is not a literal states none of them.
pub(super) fn chmod_grants(mode: Option<&Expr>) -> Vec<(&'static str, bool)> {
    let Some(mode) = mode.and_then(int_literal) else {
        return Vec::new();
    };
    crate::permission_mode::granted(crate::permission_mode::numeric(mode.into()))
        .map(|name| (name, true))
        .collect()
}

impl PythonWalker<'_, '_> {
    /// A filesystem op on the argument at `index`. The returned slot lets a
    /// transfer emitter pair the endpoint it just produced.
    pub(in crate::python) fn fs_op(
        &mut self,
        call: &ast::ExprCall,
        index: usize,
        operation: &str,
        attrs: &[(&str, bool)],
        span: TextRange,
    ) -> Option<u32> {
        let arg = call.args.get(index)?;
        let lowered_concatenation = self.lowered_concatenation(arg).is_some();
        let resource = match self.data_file_key(arg) {
            Some(path) => crate::paths::resolve_fs_path(&path, self.cwd.as_deref()),
            None => self.resolve_fs(arg),
        };
        let node = self.span_node(span);
        if matches!(resource, ResourceExpr::Unresolved { .. }) && !lowered_concatenation {
            self.opaque_boundary("filesystem argument is not statically bounded", node);
        }
        let effect = self.emit(operation, resource, attrs, node);
        if operation == "filesystem.read"
            && !attrs.iter().any(|(name, on)| *name == "metadata" && *on)
        {
            self.set_effect_string_attribute(effect, "access_purpose", "program_input");
        }
        effect
    }

    /// A proven rename moves the source entry: no source content read
    /// is invented. `filesystem.move` stays the semantic layer.
    /// Like `mv`, a rename takes the whole entry: a directory's tree.
    pub(super) fn model_os_rename(&mut self, call: &ast::ExprCall, span: TextRange) {
        self.fs_op(call, 0, "filesystem.move", &[("recursive", true)], span);
        let source = self.fs_op(call, 0, "filesystem.delete", &[], span);
        let destination = self.fs_op(call, 1, "filesystem.write", &[], span);
        self.set_effect_string_attribute(destination, "disclosure", "contents");
        self.record_exact_transfer(source, destination);
    }

    /// A hard link creates a second name for the source inode, so keep
    /// the same metadata source and exact relation as `ln`. A symbolic
    /// link records only its kind on the new directory entry.
    pub(super) fn model_os_link(&mut self, name: &str, call: &ast::ExprCall, span: TextRange) {
        let symbolic = name == "os.symlink";
        let destination = self.fs_op(call, 1, "filesystem.create", &[("symlink", symbolic)], span);
        if !symbolic
            && call.args.first().is_some_and(|source| {
                matches!(
                    self.resolve_fs(source),
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { .. }
                    }
                )
            })
        {
            let source = self.fs_op(call, 0, "filesystem.read", &[("metadata", true)], span);
            self.record_exact_transfer(source, destination);
        }
    }

    /// A copy reads the source and writes the destination; the source
    /// entry survives, so there is no source delete.
    pub(super) fn model_shutil_copy(&mut self, call: &ast::ExprCall, span: TextRange) {
        let source = self.fs_op(call, 0, "filesystem.read", &[], span);
        let destination = self.fs_op(call, 1, "filesystem.write", &[], span);
        self.set_effect_string_attribute(destination, "disclosure", "contents");
        self.record_exact_transfer(source, destination);
    }

    /// `shutil.move` is a general move utility: it may rename the entry
    /// or copy the content and delete the source. The entry mutation is
    /// paired, and the possible copy read is paired as the content
    /// relation without being required by the move itself.
    pub(super) fn model_shutil_move(&mut self, call: &ast::ExprCall, span: TextRange) {
        self.fs_op(call, 0, "filesystem.move", &[], span);
        let read = self.fs_op(call, 0, "filesystem.read", &[], span);
        let deleted = self.fs_op(call, 0, "filesystem.delete", &[], span);
        let destination = self.fs_op(call, 1, "filesystem.write", &[], span);
        self.set_effect_string_attribute(destination, "disclosure", "contents");
        self.record_exact_transfer(deleted, destination);
        self.record_exact_transfer(read, destination);
    }

    pub(super) fn model_path_metadata_probe(
        &mut self,
        call: &ast::ExprCall,
        span: TextRange,
    ) -> bool {
        if !python_call_signature_matches(call, 1, 1, &[]) {
            return false;
        }
        self.fs_op(call, 0, "filesystem.read", &[("metadata", true)], span);
        if !matches!(
            self.exact_value(&call.args[0], 0),
            Some(PythonExactValue::Text | PythonExactValue::Bytes)
        ) && !self.is_path_value(&call.args[0])
        {
            return false;
        }
        true
    }

    /// Lazy directory traversal emits a read only when the iterator runs.
    pub(super) fn model_directory_traversal(
        &mut self,
        name: &str,
        call: &ast::ExprCall,
        span: TextRange,
        node: ProvenanceRef,
    ) -> bool {
        let keywords: &[&str] = if name == "os.walk" {
            &["topdown", "followlinks"]
        } else {
            &["recursive", "include_hidden", "root_dir"]
        };
        if !python_call_signature_matches(call, 1, 1, keywords) {
            return false;
        }
        // Shared glob patterns exclude hidden segments. Do not claim
        // that they cover Python's include_hidden traversal.
        if call.keywords.iter().any(|kw| {
            kw.arg
                .as_ref()
                .is_some_and(|name| name.as_str() == "include_hidden")
        }) && keyword_bool(call, "include_hidden") != Some(false)
        {
            return false;
        }
        if call
            .keywords
            .iter()
            .any(|kw| self.exact_value(&kw.value, 0).is_none())
        {
            return false;
        }
        // iglob and walk execute only through an iteration protocol.
        if name != "glob.glob" && !self.executes_deferred_call(span) {
            return false;
        }
        let resource = if name == "os.walk" {
            self.resolve_fs(&call.args[0])
        } else if let Some(pattern) = str_literal(&call.args[0]) {
            let root = match python_call_argument(call, 1, "root_dir") {
                Some(argument) => {
                    let Some(root) = str_literal(argument) else {
                        return false;
                    };
                    Some(root)
                }
                None => self.cwd.clone(),
            };
            ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath {
                    glob: if pattern.starts_with('/') {
                        pattern
                    } else {
                        format!("{}/{pattern}", root.as_deref().unwrap_or("."))
                    },
                    narrowing: Default::default(),
                },
            }
        } else {
            return false;
        };
        self.emit(
            "filesystem.read",
            resource,
            &[(
                "recursive",
                name == "os.walk" || keyword_bool(call, "recursive") == Some(true),
            )],
            node,
        );
        if self.exact_value(&call.args[0], 0).is_none() {
            return false;
        }
        true
    }

    /// `os.chdir(path)` moves the rest of the program, and every child it
    /// starts, into `path`. A function summary cannot carry the target to its
    /// callers, so inside one the directory becomes unknown, and stays unknown
    /// for the walk that continues after it.
    pub(super) fn os_chdir(&mut self, call: &ast::ExprCall, span: TextRange) {
        let node = self.span_node(span);
        let resource = match call.args.first() {
            Some(path) if self.capture.is_none() => self.resolve_fs(path),
            _ => unresolved_resource("filesystem"),
        };
        self.cwd = match &resource {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Some(path.clone()),
            _ => {
                self.opaque_boundary("os.chdir target is not statically bounded", node);
                None
            }
        };
        self.cwd_node = Some(node);
        self.chdir = Some(resource);
    }
}
