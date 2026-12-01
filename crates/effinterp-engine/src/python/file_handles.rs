//! Python file handles.
//! A write through a tracked handle refers to the original open effect, so its bytes can be attached there.

use effinterp_proto::{AttrValue, ProvenanceRef, ResourceExpr, ResourceIdentity};
use rustpython_parser::ast;
use rustpython_parser::ast::{Constant, Expr, Ranged};
use rustpython_parser::text_size::TextRange;

use super::PythonWalker;
use super::call_resolution::python_call_argument;
use super::resolve::str_literal;

pub(super) fn default_utf8_encoding(encoding: Option<&Expr>) -> bool {
    encoding.is_none_or(|value| {
        matches!(value, Expr::Constant(value) if value.value == Constant::None)
            || str_literal(value)
                .is_some_and(|encoding| matches!(encoding.as_str(), "utf-8" | "utf8"))
    })
}

fn plain_text_open_signature(call: &ast::ExprCall, mode_index: usize) -> bool {
    let keywords: &[&str] = if mode_index == 0 {
        &["mode", "encoding"]
    } else {
        &["file", "mode", "encoding"]
    };
    super::model::python_call_signature_matches(call, 0, mode_index + 1, keywords)
        && !call
            .keywords
            .iter()
            .any(|keyword| match keyword.arg.as_deref() {
                Some("file") => !call.args.is_empty(),
                Some("mode") => call.args.len() > mode_index,
                _ => false,
            })
        && default_utf8_encoding(python_call_argument(call, mode_index + 2, "encoding"))
}

/// Formatting options preserve the serialized members only when their values
/// are literal and their separators/indentation still produce valid JSON.
pub(super) fn json_dump_formatting(keywords: &[ast::Keyword]) -> bool {
    keywords.iter().all(
        |keyword| match keyword.arg.as_ref().map(|name| name.as_str()) {
            Some("indent") => matches!(&keyword.value, Expr::Constant(value)
                if matches!(&value.value, Constant::None | Constant::Int(_) | Constant::Bool(_))
                    || matches!(&value.value, Constant::Str(text)
                        if text.chars().all(|ch| matches!(ch, ' ' | '\t' | '\r' | '\n')))),
            Some("sort_keys") => matches!(&keyword.value, Expr::Constant(value)
                if matches!(value.value, Constant::Bool(_))),
            Some("separators") => {
                let values = match &keyword.value {
                    Expr::Tuple(tuple) => &tuple.elts,
                    Expr::List(list) => &list.elts,
                    _ => return false,
                };
                values.len() == 2
                    && values.iter().zip([",", ":"]).all(|(value, separator)| {
                        str_literal(value).is_some_and(|text| {
                            text.trim_matches([' ', '\t', '\r', '\n']) == separator
                        })
                    })
            }
            _ => false,
        },
    )
}

/// Only literal JSON data is admitted, so capturing a dump cannot hide calls
/// that evaluate its dictionary keys, values, or output file arguments.
pub(super) fn json_literal(
    expr: &Expr,
    depth: usize,
    exact_integers: bool,
) -> Option<serde_json::Value> {
    if depth >= 64 {
        return None;
    }
    match expr {
        Expr::Constant(constant) => match &constant.value {
            Constant::None => Some(serde_json::Value::Null),
            Constant::Bool(value) => Some((*value).into()),
            Constant::Str(value) => Some(value.clone().into()),
            Constant::Int(value) => serde_json::from_str::<serde_json::Value>(&value.to_string())
                .ok()
                .filter(|number| !exact_integers || number.is_i64() || number.is_u64()),
            Constant::Float(value) => serde_json::Number::from_f64(*value).map(Into::into),
            _ => None,
        },
        Expr::UnaryOp(unary)
            if exact_integers && matches!(unary.op, ast::UnaryOp::UAdd | ast::UnaryOp::USub) =>
        {
            let Expr::Constant(constant) = unary.operand.as_ref() else {
                return None;
            };
            let negate = unary.op == ast::UnaryOp::USub;
            match &constant.value {
                Constant::Int(value) => {
                    let value = if negate {
                        (-value).to_string()
                    } else {
                        value.to_string()
                    };
                    serde_json::from_str::<serde_json::Value>(&value)
                        .ok()
                        .filter(|number| number.is_i64() || number.is_u64())
                }
                Constant::Float(value) => {
                    serde_json::Number::from_f64(if negate { -*value } else { *value })
                        .map(Into::into)
                }
                _ => None,
            }
        }
        Expr::Dict(dict) => dict
            .keys
            .iter()
            .zip(&dict.values)
            .map(|(key, value)| {
                Some((
                    str_literal(key.as_ref()?)?,
                    json_literal(value, depth + 1, exact_integers)?,
                ))
            })
            .collect::<Option<serde_json::Map<_, _>>>()
            .map(Into::into),
        Expr::List(list) => list
            .elts
            .iter()
            .map(|value| json_literal(value, depth + 1, exact_integers))
            .collect::<Option<Vec<_>>>()
            .map(Into::into),
        _ => None,
    }
}

/// How an `os.open` descriptor writes: not at all, from the start of the
/// file, or only at its end.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OsOpenWrite {
    None,
    Replace,
    Append,
}

#[derive(Clone, Copy)]
pub(super) enum OpenedFile {
    Binary(u32),
    TextRead(u32),
    TextUpdate {
        slot: u32,
        append: bool,
        before: usize,
    },
    TextWrite {
        slot: u32,
        append: bool,
        before: usize,
    },
}

impl PythonWalker<'_, '_> {
    /// `open(path, mode)` / `io.open(...)` — read/write/append from the mode.
    pub(super) fn builtin_open(&mut self, call: &ast::ExprCall, span: TextRange) {
        if super::call_arguments::repeats_positional_argument(call, &["file", "mode"]) {
            return;
        }
        let Some(path) = python_call_argument(call, 0, "file") else {
            return;
        };
        let resource = self.resolve_fs(path);
        let node = self.span_node(span);
        if matches!(resource, ResourceExpr::Unresolved { .. })
            && self.lowered_concatenation(path).is_none()
        {
            self.opaque_boundary("filesystem argument is not statically bounded", node);
        }
        // Builtin `open(path, mode)` — the mode is the second positional arg.
        self.open_by_mode(call, 1, resource, node);
    }

    /// Bind `name` to the file object `value` evaluates to: a call, whose
    /// write `name.write(data)` marks once the walk records it in
    /// `opened_files` (a binary-mode `open`, `io.open` or `Path.open`), or a
    /// name already bound to one (`g = f`).
    pub(super) fn bind_write_handle(&mut self, name: &str, value: &Expr) {
        let call = match value {
            Expr::Call(call) => Some(call.range),
            Expr::Name(other) => self.write_handles.get(other.id.as_str()).copied(),
            _ => None,
        };
        if let Some(call) = call {
            self.write_handles.insert(name.to_string(), call);
        }
    }

    /// The write effect of the binary-mode file object `receiver` names:
    /// an `open(...)` call itself or a name bound to one.
    fn handle_write(&self, receiver: &Expr) -> Option<u32> {
        let call = match receiver {
            Expr::Call(call) => call.range,
            Expr::Name(name) => *self.write_handles.get(name.id.as_str())?,
            _ => return None,
        };
        match self.opened_files.get(&call)? {
            OpenedFile::Binary(write) => Some(*write),
            _ => None,
        }
    }

    /// A modeled receiver leaf skips the receiver's argument walk. Walk a
    /// computed path explicitly before modeling the write it names.
    pub(super) fn model_chained_file_write(
        &mut self,
        call: &ast::ExprCall,
        span: TextRange,
    ) -> bool {
        if let Expr::Attribute(attribute) = call.func.as_ref()
            && attribute.attr.as_str() == "write"
            && let Expr::Call(open) = attribute.value.as_ref()
            && matches!(open.func.as_ref(), Expr::Attribute(method) if method.attr.as_str() == "open" && self.is_path_method_receiver("open", &method.value))
            && let [data] = call.args.as_slice()
            && call.keywords.is_empty()
            && self.model_plain_text_open_write(open, data, span)
        {
            return true;
        }
        if let Expr::Attribute(attribute) = call.func.as_ref()
            && attribute.attr.as_str() == "write"
            && let Expr::Call(open) = attribute.value.as_ref()
            && let Some(path) = python_call_argument(open, 0, "file")
            && open
                .args
                .iter()
                .chain(open.keywords.iter().map(|keyword| &keyword.value))
                .all(|argument| {
                    std::ptr::eq(argument, path)
                        || matches!(argument, Expr::Constant(_))
                        || self.known_string(argument).is_some()
                })
            && call.args.len() == 1
            && call.keywords.is_empty()
            && matches!(
                self.imports.resolve_callee(&open.func).as_deref(),
                Some("open" | "io.open")
            )
            && let Some(mode) =
                python_call_argument(open, 1, "mode").and_then(|mode| self.known_string(mode))
            && mode.contains(['w', 'a', 'x', '+'])
            && let Some(data) = call.args.first()
            && let content = self.known_string(data)
            && (content.is_some() || self.memory_bytes(data).is_some())
        {
            let mut resource = self.resolve_fs(path);
            if self.known_string(path).is_none() {
                if !matches!(
                    self.resolve_host_path(resource.clone(), &mut Vec::new()),
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { .. }
                    }
                ) {
                    return false;
                }
                if self.capture.is_none() {
                    self.flow_expr(path);
                    resource = self.resolve_fs(path);
                }
            }
            let node = self.span_node(span);
            let write = self.emit(
                "filesystem.write",
                resource,
                &[
                    ("truncate", mode.contains(['w', 'x'])),
                    ("append", mode.contains('a')),
                ],
                node,
            );
            match content {
                Some(content)
                    if self.capture.is_none()
                        && (matches!(mode.as_str(), "a" | "at" | "ta")
                            || matches!(mode.as_str(), "w" | "wt" | "tw")
                                && open.args.len() == 2
                                && open.keywords.is_empty()) =>
                {
                    if let Some(write) = write {
                        self.predict_text_file_write(write, data, &content, mode.contains('a'));
                    }
                }
                Some(content) => {
                    self.set_effect_string_attribute(write, "written_content", &content)
                }
                // A text-mode file object rejects bytes.
                None if mode.contains('b') => self.mark_embedded_archive(
                    write,
                    data,
                    matches!(mode.as_str(), "wb" | "bw" | "xb" | "bx"),
                ),
                None => {}
            }
            return true;
        }
        if let Expr::Attribute(attribute) = call.func.as_ref()
            && attribute.attr.as_str() == "write"
            && let Expr::Call(open) = attribute.value.as_ref()
            && let [data] = call.args.as_slice()
            && call.keywords.is_empty()
        {
            return self.model_plain_text_open_write(open, data, span);
        }
        false
    }

    /// The write of a newly opened text handle, before any intervening
    /// file operation can change its destination or position.
    pub(super) fn model_plain_text_open_write(
        &mut self,
        open: &ast::ExprCall,
        data: &Expr,
        span: TextRange,
    ) -> bool {
        if self.capture.is_some() {
            return false;
        }
        let (path, mode_index) = if matches!(
            self.imports.resolve_callee(&open.func).as_deref(),
            Some("open" | "io.open")
        ) && let Some(path) = python_call_argument(open, 0, "file")
        {
            (path, 1)
        } else if let Expr::Attribute(method) = open.func.as_ref()
            && method.attr.as_str() == "open"
            && self.is_path_method_receiver("open", &method.value)
        {
            (method.value.as_ref(), 0)
        } else {
            return false;
        };
        if !plain_text_open_signature(open, mode_index) {
            return false;
        }
        let Some(mode) = python_call_argument(open, mode_index, "mode").and_then(str_literal)
        else {
            return false;
        };
        let append = match mode.as_str() {
            "a" | "at" | "ta" => true,
            "w" | "wt" | "tw" => false,
            _ => return false,
        };
        let content = match data {
            Expr::Name(_) => self.known_string(data),
            _ => str_literal(data),
        };
        let resource = self.resolve_fs(path);
        let Some(destination) = self.concrete_text_path(resource) else {
            return false;
        };
        // The receiver has already truncated the file when write's data
        // expression runs. Only a saved read can describe the old contents.
        let before = self.builder.source_write_count();
        let edit = if content.is_none() && !append {
            self.text_edit_fragment(data, &destination, before, false)
        } else {
            None
        };
        if content.is_none() && edit.is_none() {
            return false;
        }
        self.flow_expr(path);
        let resource = self.resolve_fs(path);
        let edit = edit.filter(|_| self.builder.source_write_count() == before);
        let node = self.span_node(span);
        if let Some(write) = self.emit(
            "filesystem.write",
            resource,
            &[("append", append), ("truncate", !append)],
            node,
        ) {
            if let Some(content) = content {
                self.predict_text_file_write(write, data, &content, append);
            } else if let Some((fragment, spelled)) = edit
                && self.builder.effect_resource(write as usize) == Some(&destination)
            {
                self.note_text_edit(write, data, &fragment, spelled);
            }
        }
        true
    }

    pub(super) fn predict_text_file_write(
        &mut self,
        write: u32,
        data: &Expr,
        content: &str,
        append: bool,
    ) {
        let data_node = self.span_node(data.range());
        let spelled = str_literal(data).is_some() && self.text_from_subject(data_node);
        self.builder.predict_written_content(
            write,
            content.as_bytes(),
            append,
            spelled,
            |resource, path| self.nest.source_mutation_may_alias(resource, path),
        );
    }

    pub(super) fn text_from_subject(&self, node: ProvenanceRef) -> bool {
        self.builder.source_from_subject(Some(node))
            && (self.builder.current_execution().0 == 0
                || self
                    .builder
                    .request_computation(self.builder.current_execution_evidence())
                    .is_some())
    }

    pub(super) fn update_write_handles(&mut self, call: &ast::ExprCall) {
        // `f.write(data)` on a binary file object, bound or chained; a
        // closed one writes nothing.
        if let Expr::Attribute(attribute) = call.func.as_ref()
            && let [data] = call.args.as_slice()
            && attribute.attr.as_str() == "write"
            && let Some(write) = self.handle_write(&attribute.value)
        {
            self.mark_embedded_archive(Some(write), data, false);
        }
        if let Expr::Attribute(attribute) = call.func.as_ref()
            && let Expr::Name(handle) = attribute.value.as_ref()
            && attribute.attr.as_str() == "close"
        {
            self.write_handles.remove(handle.id.as_str());
        }
    }

    /// Emit read/write effects on `resource` from an open-style call's mode
    /// argument (positional `mode_index` or the `mode=` keyword, defaulting to
    /// "r"). Shared by the builtin `open` and `pathlib.Path(p).open(mode)`,
    /// whose mode arguments sit at different positions. A mode that is
    /// neither a literal nor a name bound to one decides nothing about the
    /// access, so it leaves a boundary instead of a guessed read.
    pub(super) fn open_by_mode(
        &mut self,
        call: &ast::ExprCall,
        mode_index: usize,
        resource: ResourceExpr,
        node: ProvenanceRef,
    ) {
        let mode = match python_call_argument(call, mode_index, "mode") {
            None => "r".to_string(),
            Some(mode) => match self.known_string(mode) {
                Some(mode) => mode,
                None => {
                    self.opaque_boundary("open mode is not statically bounded", node);
                    return;
                }
            },
        };
        let write = mode.contains(['w', 'a', 'x', '+']);
        let read = mode.contains('r') || mode.contains('+');
        let plain_text = self.capture.is_none()
            && (mode_index == 0
                || matches!(
                    self.imports.resolve_callee(&call.func).as_deref(),
                    Some("open" | "io.open")
                ))
            && plain_text_open_signature(call, mode_index);
        let before = self.builder.source_write_count();
        if read {
            let read = self.emit_request(
                "filesystem.read",
                resource.clone(),
                [(
                    "access_purpose".into(),
                    AttrValue::String("program_input".into()),
                )]
                .into(),
                node,
                None,
            );
            if let Some(read) = read
                && plain_text
                && matches!(mode.as_str(), "r" | "rt" | "tr")
            {
                self.opened_files
                    .insert(call.range, OpenedFile::TextRead(read));
            }
        }
        if write {
            let attrs: &[(&str, bool)] = if mode.contains('a') {
                &[("append", true)]
            } else {
                &[]
            };
            let write = self.emit("filesystem.write", resource, attrs, node);
            // Binary handles can store archive bytes. A text update handle
            // can supply a fragment after a proved whole read and rewind.
            if let Some(write) = write {
                if mode.contains('b') {
                    self.opened_files
                        .insert(call.range, OpenedFile::Binary(write));
                } else if plain_text {
                    let opened = match mode.as_str() {
                        "r+" | "rt+" | "r+t" | "a+" | "at+" | "a+t" => OpenedFile::TextUpdate {
                            slot: write,
                            append: mode.contains('a'),
                            before,
                        },
                        "a" | "at" | "ta" | "w" | "wt" | "tw" => OpenedFile::TextWrite {
                            slot: write,
                            append: mode.contains('a'),
                            before,
                        },
                        _ => return,
                    };
                    self.opened_files.insert(call.range, opened);
                }
            }
        }
    }

    /// The file `open(P).read()` reads whole, in a read mode: the source an
    /// `exec` of it runs.
    pub(super) fn whole_file_read(&self, expr: &Expr) -> Option<ResourceExpr> {
        let Expr::Call(read) = expr else {
            return None;
        };
        let Expr::Attribute(method) = read.func.as_ref() else {
            return None;
        };
        let Expr::Call(open) = method.value.as_ref() else {
            return None;
        };
        let mode = open.args.get(1).map(str_literal);
        (method.attr.as_str() == "read"
            && read.args.is_empty()
            && read.keywords.is_empty()
            && matches!(
                self.imports.resolve_callee(&open.func).as_deref(),
                Some("open" | "io.open")
            )
            && open.args.len() <= 2
            && open.keywords.iter().all(|keyword| {
                keyword
                    .arg
                    .as_ref()
                    .is_some_and(|arg| arg.as_str() == "encoding")
            })
            && mode.is_none_or(|mode| matches!(mode.as_deref(), Some("r" | "rt" | "rb"))))
        .then(|| open.args.first().map(|path| self.resolve_fs(path)))
        .flatten()
    }

    /// `os.open(path, flags)`: the access mode and creation flags decide
    /// whether the descriptor reads, writes, or both.
    pub(super) fn os_open(&mut self, call: &ast::ExprCall, span: TextRange) {
        let Some(path) = call.args.first() else {
            return;
        };
        let resource = self.resolve_fs(path);
        let node = self.span_node(span);
        if matches!(resource, ResourceExpr::Unresolved { .. })
            && self.lowered_concatenation(path).is_none()
        {
            self.opaque_boundary("filesystem argument is not statically bounded", node);
        }
        let Some((read, write)) =
            python_call_argument(call, 1, "flags").and_then(|flags| self.os_open_access(flags))
        else {
            self.opaque_boundary("os.open flags are not statically bounded", node);
            return;
        };
        if read {
            let read = self.emit("filesystem.read", resource.clone(), &[], node);
            self.set_effect_string_attribute(read, "access_purpose", "program_input");
        }
        if write != OsOpenWrite::None {
            let append: &[(&str, bool)] = if write == OsOpenWrite::Append {
                &[("append", true)]
            } else {
                &[]
            };
            self.emit("filesystem.write", resource, append, node);
        }
    }

    /// Whether `os.open` flags read and how they write, from `os.O_*` names
    /// joined by `|`. `O_RDONLY` is zero, so read is the absence of a write
    /// access mode; creating or truncating counts as a write.
    fn os_open_access(&self, flags: &Expr) -> Option<(bool, OsOpenWrite)> {
        let mut names = Vec::new();
        let mut pending = vec![flags];
        while let Some(expr) = pending.pop() {
            match expr {
                Expr::BinOp(ast::ExprBinOp {
                    left,
                    op: ast::Operator::BitOr,
                    right,
                    ..
                }) => pending.extend([left.as_ref(), right.as_ref()]),
                _ => names.push(self.imports.resolve_callee(expr)?),
            }
        }
        let mut access = None;
        let mut write = OsOpenWrite::None;
        for name in &names {
            match name.strip_prefix("os.")? {
                "O_RDONLY" => access = access.or(Some((true, false))),
                "O_WRONLY" => access = Some((false, true)),
                "O_RDWR" => access = Some((true, true)),
                "O_APPEND" => write = OsOpenWrite::Append,
                "O_CREAT" | "O_TRUNC" | "O_EXCL" if write == OsOpenWrite::None => {
                    write = OsOpenWrite::Replace;
                }
                "O_CREAT" | "O_TRUNC" | "O_EXCL" => {}
                "O_CLOEXEC" | "O_NOFOLLOW" | "O_NONBLOCK" | "O_NOCTTY" | "O_SYNC" | "O_DSYNC"
                | "O_DIRECTORY" | "O_BINARY" | "O_NOINHERIT" => {}
                _ => return None,
            }
        }
        let (read, writes) = access.unwrap_or((true, false));
        match write {
            OsOpenWrite::None if writes => write = OsOpenWrite::Replace,
            // Appending needs a write access mode.
            OsOpenWrite::Append if !writes => write = OsOpenWrite::None,
            _ => {}
        }
        Some((read, write))
    }

    pub(super) fn json_dump_to_open(
        &mut self,
        call: &ast::ExprCall,
        open: &ast::ExprCall,
        span: TextRange,
    ) -> bool {
        if self.imports.resolve_callee(&call.func).as_deref() == Some("json.dump")
            && call.args.len() == 2
            && json_dump_formatting(&call.keywords)
            && let Some(fields) = json_literal(&call.args[0], 0, false)
            && matches!(
                self.imports.resolve_callee(&open.func).as_deref(),
                Some("open" | "io.open")
            )
            && open
                .args
                .iter()
                .chain(open.keywords.iter().map(|keyword| &keyword.value))
                .all(|argument| {
                    matches!(argument, Expr::Constant(_)) || self.known_string(argument).is_some()
                })
            && let Some(path) = python_call_argument(open, 0, "file")
            && self.known_string(path).is_some()
            && python_call_argument(open, 1, "mode")
                .and_then(|mode| self.known_string(mode))
                .is_some_and(|mode| matches!(mode.as_str(), "w" | "wt" | "x" | "xt"))
        {
            let resource = self.resolve_fs(path);
            let node = self.span_node(span);
            let write = self.emit("filesystem.write", resource, &[("truncate", true)], node);
            self.set_effect_string_attribute(write, "written_json_fields", &fields.to_string());
            return true;
        }
        false
    }
}
