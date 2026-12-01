//! File-backed archive calls and writes of request-supplied archive bytes.

use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};
use rustpython_parser::ast::{self, Expr};
use rustpython_parser::text_size::TextRange;

use super::modeled_values::PythonModeledValue;
use super::safe_calls::PythonExactValue;
use super::{PythonWalker, python_call_signature_matches};
use crate::python::call_resolution::python_call_argument;
use crate::python::resolve::str_literal;

impl PythonWalker<'_, '_> {
    /// File tar extraction carries the archive path only for a whole-archive selection.
    pub(super) fn model_file_tar_extraction(
        &mut self,
        call: &ast::ExprCall,
        span: TextRange,
    ) -> bool {
        if let Expr::Attribute(method) = call.func.as_ref()
            && method.attr.as_str() == "extractall"
            && let Some(PythonModeledValue::TarFile(archive)) =
                self.file_tar_receiver(&method.value)
            && python_call_signature_matches(call, 0, 2, &["path", "members", "filter"])
        {
            let node = self.span_node(span);
            let read = self.emit("filesystem.read", archive.clone(), &[], node);
            let directory = python_call_argument(call, 0, "path");
            let whole = call.args.len() <= 1
                && call
                    .keywords
                    .iter()
                    .all(|kw| kw.arg.as_ref().is_some_and(|name| name.as_str() == "path"));
            self.emit_archive_extraction(directory, whole.then_some(&archive), read, node);
            return true;
        }
        false
    }

    pub(super) fn model_file_tar_add(&mut self, call: &ast::ExprCall, span: TextRange) -> bool {
        let Expr::Attribute(method) = call.func.as_ref() else {
            return false;
        };
        if !matches!(method.attr.as_str(), "add" | "close") {
            return false;
        }
        let Some(PythonModeledValue::TarWriter(archive)) = self.file_tar_receiver(&method.value)
        else {
            return false;
        };
        match (
            method.attr.as_str(),
            call.args.as_slice(),
            call.keywords.as_slice(),
        ) {
            ("add", [source], []) => {
                let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } = self.resolve_fs(source)
                else {
                    return false;
                };
                let Some(spelling) = self.known_string(source) else {
                    return false;
                };
                // Aside from its leading slash, tarfile preserves the
                // supplied name, including any relative components.
                if spelling.split('/').any(|part| matches!(part, "." | "..")) {
                    return false;
                }
                let node = self.span_node(span);
                let write = self.emit("filesystem.write", archive, &[], node);
                self.set_effect_string_attribute(write, "archive_input_path", &path);
                self.set_effect_string_attribute(
                    write,
                    "archive_input_name",
                    spelling.trim_start_matches('/').trim_end_matches('/'),
                );
                true
            }
            ("close", [], []) => {
                self.modeled_values.retain(|_, value| !matches!(value, PythonModeledValue::TarWriter(path) if *path == archive));
                true
            }
            _ => false,
        }
    }

    pub(super) fn model_file_tar_open(&mut self, call: &ast::ExprCall, span: TextRange) -> bool {
        match self.file_tar_archive(call) {
            Some(PythonModeledValue::TarFile(archive)) => {
                let node = self.span_node(span);
                self.emit("filesystem.read", archive, &[], node);
                true
            }
            Some(PythonModeledValue::TarWriter(_)) => true,
            _ => false,
        }
    }

    pub(super) fn model_unpack_archive(&mut self, call: &ast::ExprCall, span: TextRange) -> bool {
        let Some(filename) = python_call_argument(call, 0, "filename") else {
            return false;
        };
        let archive = self.resolve_fs(filename);
        let node = self.span_node(span);
        let read = self.emit("filesystem.read", archive.clone(), &[], node);
        let directory = python_call_argument(call, 1, "extract_dir");
        let default_format = call.args.len() <= 2
            && call.keywords.iter().all(|kw| {
                kw.arg
                    .as_ref()
                    .is_some_and(|name| matches!(name.as_str(), "filename" | "extract_dir"))
            });
        self.emit_archive_extraction(directory, default_format.then_some(&archive), read, node);
        true
    }

    /// ZIP open can emit a file effect while leaving receiver behavior opaque.
    pub(super) fn model_zipfile_open(&mut self, call: &ast::ExprCall, span: TextRange) -> bool {
        if !python_call_signature_matches(call, 1, 2, &["mode"])
            || (call.args.len() == 2 && !call.keywords.is_empty())
        {
            return false;
        }
        if !matches!(
            self.exact_value(&call.args[0], 0),
            Some(PythonExactValue::Text | PythonExactValue::Bytes)
        ) && !self.exact_path_receiver(&call.args[0], 0)
        {
            return false;
        }
        let mode = python_call_argument(call, 1, "mode")
            .map(str_literal)
            .unwrap_or_else(|| Some("r".into()));
        let Some(mode) = mode else {
            return false;
        };
        let operation = match mode.as_str() {
            "r" => "filesystem.read",
            "w" | "x" => "filesystem.write",
            "a" => "filesystem.write",
            _ => return false,
        };
        self.fs_op(call, 0, operation, &[], span);
        if mode == "a" {
            self.fs_op(call, 0, "filesystem.read", &[], span);
        }
        if self.exact_value(&call.args[0], 0).is_none() {
            return false;
        }
        true
    }

    pub(super) fn file_tar_receiver(&self, expr: &Expr) -> Option<PythonModeledValue> {
        match expr {
            Expr::Name(name) => self.modeled_values.get(name.id.as_str()).cloned(),
            Expr::Call(call)
                if self.imports.resolve_callee(&call.func).as_deref() == Some("tarfile.open") =>
            {
                self.file_tar_archive(call)
            }
            _ => None,
        }
    }

    fn file_tar_archive(&self, call: &ast::ExprCall) -> Option<PythonModeledValue> {
        if !python_call_signature_matches(call, 0, 2, &["name", "mode"]) {
            return None;
        }
        let name = python_call_argument(call, 0, "name")?;
        let mode = python_call_argument(call, 1, "mode")
            .map(|mode| self.known_string(mode))
            .unwrap_or_else(|| Some("r".into()))?;
        if mode == "r" || mode.starts_with("r:") || mode.starts_with("r|") {
            return Some(PythonModeledValue::TarFile(self.resolve_fs(name)));
        }
        if matches!(mode.as_str(), "w" | "w:")
            && self.capture.is_none()
            && self
                .nest
                .resolver
                .is_some_and(|resolver| resolver.records_archive_writes())
        {
            let path = self.resolve_fs(name);
            if matches!(
                path,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { .. }
                }
            ) {
                return Some(PythonModeledValue::TarWriter(path));
            }
        }
        None
    }

    fn emit_archive_extraction(
        &mut self,
        directory: Option<&Expr>,
        archive: Option<&ResourceExpr>,
        read: Option<u32>,
        node: ProvenanceRef,
    ) {
        let directory = directory.map_or_else(
            || crate::paths::resolve_fs_path(".", self.cwd.as_deref()),
            |directory| self.resolve_fs(directory),
        );
        // `extractall` makes the directory it extracts into.
        crate::models::note_extracted_entries(self.builder, &directory, None, true);
        let write = self.emit(
            "filesystem.write",
            crate::models::extraction_scope(directory),
            &[
                ("recursive", true),
                (crate::models::common::ARCHIVE_MEMBERS, true),
            ],
            node,
        );
        self.record_transfer(read, write);
        if let Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        }) = archive
        {
            self.set_effect_string_attribute(write, "extracts_archive", path);
        }
    }

    /// Mark `write` when `data` is bytes the request's own code spells that
    /// hold a compressed or archived stream (`crate::embedded_archive`). A
    /// script on disk, such as an installer that unpacks its bundled
    /// archive, is the user's code and is not marked.
    pub(in crate::python) fn mark_embedded_archive(
        &mut self,
        write: Option<u32>,
        data: &Expr,
        whole: bool,
    ) {
        let node = self.span_node(rustpython_parser::ast::Ranged::range(data));
        let inline = self.builder.source_from_subject(Some(node));
        let collect = whole
            && self
                .nest
                .resolver
                .is_some_and(|resolver| resolver.records_archive_writes());
        if (inline || collect)
            && let Some(bytes) = self.memory_bytes(data)
        {
            if inline && let Some(format) = crate::embedded_archive::format(&bytes) {
                self.set_effect_string_attribute(write, crate::embedded_archive::ATTRIBUTE, format);
            }
            if collect && let Some(write) = write {
                crate::embedded_archive::retain_write(
                    self.builder,
                    self.nest,
                    write as usize,
                    &bytes,
                );
            }
        }
    }
}
