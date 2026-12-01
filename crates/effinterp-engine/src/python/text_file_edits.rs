//! Literal fragments written around or in place of text read from the same file.

use std::collections::HashSet;
use std::rc::Rc;

use effinterp_proto::{ResourceExpr, ResourceIdentity};
use rustpython_parser::ast::{self, ConversionFlag, Expr, Ranged, Stmt};
use rustpython_parser::text_size::TextRange;

use super::PythonWalker;
use super::call_resolution::python_call_argument;
use super::file_handles::{OpenedFile, default_utf8_encoding};
use super::literal_values::int_literal;
use super::model::{PythonModeledValue, python_call_signature_matches};
use super::resolve::str_literal;

#[derive(Clone, PartialEq, Eq)]
struct FileTextOrigin {
    path: String,
    /// The file mutations already recorded when Python read the text.
    read_at: usize,
}

/// A whole-file text value, optionally with one contiguous literal edit.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::python) struct FileText {
    origin: FileTextOrigin,
    fragment: String,
    position: EditPosition,
    spelled: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditPosition {
    Prefix,
    Suffix,
    Replacement,
}

#[derive(Default)]
struct TextParts {
    source: Option<FileTextOrigin>,
    fragment: String,
    spelled: bool,
    prefix: bool,
}

impl TextParts {
    fn literal(&mut self, text: &str, spelled: bool, limit: u64) -> Option<()> {
        if text.is_empty() {
            return Some(());
        }
        if (self.source.is_some() && self.prefix)
            || self.fragment.len().saturating_add(text.len()) as u64 > limit
        {
            return None;
        }
        self.spelled &= spelled;
        self.fragment.push_str(text);
        Some(())
    }

    fn whole_file(&mut self, origin: FileTextOrigin) -> Option<()> {
        if self.source.is_some() {
            return None;
        }
        self.prefix = !self.fragment.is_empty();
        self.source = Some(origin);
        Some(())
    }
}

fn handle_method<'a>(expr: &'a Expr, name: &ast::Identifier, method: &str) -> Option<&'a [Expr]> {
    let Expr::Call(call) = expr else { return None };
    let Expr::Attribute(attribute) = call.func.as_ref() else {
        return None;
    };
    (attribute.attr.as_str() == method
        && call.keywords.is_empty()
        && matches!(attribute.value.as_ref(), Expr::Name(receiver) if receiver.id == *name))
    .then_some(call.args.as_slice())
}

fn preceding_open<'a>(
    body: &'a [Stmt],
    index: usize,
    context_open: Option<(&'a ast::ExprCall, &'a ast::ExprName)>,
) -> Option<(&'a ast::ExprCall, &'a ast::ExprName)> {
    let Some(previous) = index.checked_sub(1) else {
        return context_open;
    };
    let Stmt::Assign(open) = &body[previous] else {
        return None;
    };
    let ([Expr::Name(handle)], Expr::Call(call)) = (open.targets.as_slice(), open.value.as_ref())
    else {
        return None;
    };
    Some((call, handle))
}

impl PythonWalker<'_, '_> {
    /// The origin of a valid zero-offset text seek on this handle.
    fn zero_offset_seek_origin(&self, expr: &Expr, handle: &ast::Identifier) -> Option<u16> {
        let [offset, whence @ ..] = handle_method(expr, handle, "seek")? else {
            return None;
        };
        if int_literal(offset) != Some(0) {
            return None;
        }
        match whence {
            [] => Some(0),
            [origin] => int_literal(origin)
                .or_else(|| match self.imports.resolve_callee(origin).as_deref() {
                    Some("os.SEEK_SET" | "io.SEEK_SET") => Some(0),
                    Some("os.SEEK_CUR" | "io.SEEK_CUR") => Some(1),
                    Some("os.SEEK_END" | "io.SEEK_END") => Some(2),
                    _ => None,
                })
                .filter(|origin| *origin <= 2),
            _ => None,
        }
    }

    /// The first unbounded read starts at zero on a fresh text handle, or
    /// after an explicit rewind on an append handle opened at EOF.
    pub(super) fn record_bound_text_read(
        &mut self,
        body: &[Stmt],
        index: usize,
        context_open: Option<(&ast::ExprCall, &ast::ExprName)>,
    ) {
        let Stmt::Assign(read) = &body[index] else {
            return;
        };
        let [Expr::Name(target)] = read.targets.as_slice() else {
            return;
        };
        let Some((_, _, _, slot, true)) = self.read_handle(body, index, context_open, read, target)
        else {
            return;
        };
        let Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        }) = self.builder.effect_resource(slot as usize)
        else {
            return;
        };
        self.modeled_values.insert(
            target.id.to_string(),
            PythonModeledValue::FileText(Rc::new(FileText {
                origin: FileTextOrigin {
                    path: path.clone(),
                    read_at: self.builder.source_write_count(),
                },
                fragment: String::new(),
                position: EditPosition::Suffix,
                spelled: true,
            })),
        );
    }

    /// Find the fresh handle and say whether the read starts at the beginning.
    fn read_handle<'a>(
        &self,
        body: &'a [Stmt],
        index: usize,
        context_open: Option<(&'a ast::ExprCall, &'a ast::ExprName)>,
        read: &ast::StmtAssign,
        target: &ast::ExprName,
    ) -> Option<(usize, &'a ast::ExprCall, &'a ast::ExprName, u32, bool)> {
        let (first, rewind) = match index.checked_sub(1).map(|previous| &body[previous]) {
            Some(Stmt::Expr(seek)) => (index - 1, Some(&*seek.value)),
            _ => (index, None),
        };
        let (open, handle) = preceding_open(body, first, context_open)?;
        let (slot, from_start) = match *self.opened_files.get(&open.range)? {
            OpenedFile::TextRead(slot) if rewind.is_none() => (slot, true),
            OpenedFile::TextUpdate { slot, append, .. } => (
                slot,
                match rewind {
                    Some(seek) => self.zero_offset_seek_origin(seek, &handle.id)? == 0,
                    None => !append,
                },
            ),
            _ => return None,
        };
        (target.id != handle.id && handle_method(&read.value, &handle.id, "read") == Some(&[]))
            .then_some((first, open, handle, slot, from_start))
    }

    /// Attach known text to the effect of a fresh writer, or the fragment of
    /// a whole-file edit to the update handle that read it. An append handle
    /// writes at EOF regardless of the read position.
    pub(super) fn record_bound_text_edit(
        &mut self,
        body: &[Stmt],
        index: usize,
        opened: Option<(&ast::ExprCall, &ast::ExprName)>,
        (overwritten_handle, overwritten_text): (Option<TextRange>, Option<String>),
    ) {
        if self.opened_files.is_empty() {
            return;
        }
        let (write, result) = match &body[index] {
            Stmt::Expr(write) => (write.value.as_ref(), None),
            Stmt::Assign(assign) => match assign.targets.as_slice() {
                [Expr::Name(name)] => (assign.value.as_ref(), Some(&name.id)),
                _ => return,
            },
            _ => return,
        };
        let Expr::Call(call) = write else {
            return;
        };
        let (Expr::Attribute(method), [data]) = (call.func.as_ref(), call.args.as_slice()) else {
            return;
        };
        let Expr::Name(receiver) = method.value.as_ref() else {
            return;
        };
        if method.attr.as_str() != "write" || !call.keywords.is_empty() {
            return;
        }
        let overwritten_receiver = result == Some(&receiver.id);
        let handle_open = if overwritten_receiver {
            overwritten_handle
        } else {
            self.write_handles.get(receiver.id.as_str()).copied()
        };
        let alias = |name: &ast::Identifier| {
            handle_open.is_some_and(|open| {
                *name == receiver.id || self.write_handles.get(name.as_str()) == Some(&open)
            })
        };
        let current = self.builder.source_write_count();
        let mut handle_at_statement = &receiver.id;
        let mut rebound = HashSet::new();
        let first = body[..index]
            .iter()
            .rposition(|stmt| {
                if let Stmt::Assign(assign) = stmt
                    && let ([Expr::Name(target)], Expr::Name(source)) =
                        (assign.targets.as_slice(), assign.value.as_ref())
                {
                    // The write's receiver names the source as it stood at
                    // this copy, even if that source was rebound later.
                    if &target.id == handle_at_statement {
                        handle_at_statement = &source.id;
                        rebound.insert(&target.id);
                        return false;
                    }
                    if alias(&target.id) && alias(&source.id) && !rebound.contains(&source.id) {
                        rebound.insert(&target.id);
                        return false;
                    }
                }
                let Some((target, source)) =
                    self.unrelated_local_assignment(stmt, handle_at_statement)
                else {
                    return true;
                };
                // A source rebound later could have held a different value here.
                if source.is_some_and(|name| rebound.contains(name)) {
                    return true;
                }
                rebound.insert(target);
                false
            })
            .map_or(0, |index| index + 1);
        let writer = preceding_open(body, first, opened).and_then(|(open, handle)| {
            let (slot, before, append) = match *self.opened_files.get(&open.range)? {
                OpenedFile::TextWrite {
                    slot,
                    before,
                    append,
                } => (slot, before, append),
                OpenedFile::TextUpdate {
                    slot,
                    before,
                    append: true,
                } => (slot, before, true),
                _ => return None,
            };
            // The open must be the only recorded mutation before the write.
            (handle_open == Some(open.range)
                && handle_at_statement == &handle.id
                && current == before + 1)
                .then_some((first, open.range, &handle.id, slot, before, append))
        });
        let update = || {
            let previous = index.checked_sub(1)?;
            let (read_index, seek) = match &body[previous] {
                Stmt::Expr(seek) => (previous.checked_sub(1)?, Some(&*seek.value)),
                _ => (previous, None),
            };
            let Stmt::Assign(read) = &body[read_index] else {
                return None;
            };
            let [Expr::Name(old)] = read.targets.as_slice() else {
                return None;
            };
            let (first, open, handle, slot, from_start) =
                self.read_handle(body, read_index, opened, read, old)?;
            let OpenedFile::TextUpdate { append, .. } = *self.opened_files.get(&open.range)? else {
                return None;
            };
            let positioned = (from_start || append)
                && seek.map_or(append, |seek| {
                    self.zero_offset_seek_origin(seek, &handle.id)
                        .is_some_and(|origin| origin == 0 || append)
                });
            (positioned && receiver.id == handle.id)
                .then_some((first, open.range, &handle.id, slot, current, append))
        };
        let fresh = writer.is_some();
        let Some((first, open, handle, slot, before, append)) = writer.or_else(update) else {
            return;
        };
        self.opened_files.remove(&open);
        let can_close =
            if overwritten_receiver && !self.write_handles.values().any(|range| *range == open) {
                // The result replaces the last reference to this writer.
                // Inside a managed context, the context itself closes it.
                opened.is_some_and(|(call, _)| call.range == open) || self.walk_depth == 0
            } else {
                self.writer_closes(&body[index + 1..], handle, open, first == 0)
            };
        if !can_close {
            return;
        }
        if fresh {
            let content = match data {
                Expr::Name(data) if result == Some(&data.id) => overwritten_text,
                Expr::Name(_) => self.known_string(data),
                _ => str_literal(data),
            };
            if let Some(content) = content
                && matches!(
                    self.builder.effect_resource(slot as usize),
                    Some(ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { .. },
                    })
                )
            {
                self.predict_text_file_write(slot, data, &content, append);
                return;
            }
            if append {
                return;
            }
        }
        if append && let Some(text) = str_literal(data) {
            self.note_text_edit(slot, data, &text, true);
            return;
        }
        let Some(destination) = self.builder.effect_resource(slot as usize).cloned() else {
            return;
        };
        if let Some((fragment, spelled)) =
            self.text_edit_fragment(data, &destination, before, false)
        {
            self.note_text_edit(slot, data, &fragment, spelled);
        }
    }

    pub(super) fn overwritten_text_write_inputs(
        &self,
        stmt: &Stmt,
    ) -> (Option<TextRange>, Option<String>) {
        let Stmt::Assign(assign) = stmt else {
            return (None, None);
        };
        let ([Expr::Name(target)], Expr::Call(call)) =
            (assign.targets.as_slice(), assign.value.as_ref())
        else {
            return (None, None);
        };
        let (Expr::Attribute(method), [argument]) = (call.func.as_ref(), call.args.as_slice())
        else {
            return (None, None);
        };
        if method.attr.as_str() != "write" || !call.keywords.is_empty() {
            return (None, None);
        }
        let handle = match method.value.as_ref() {
            Expr::Name(receiver) if receiver.id == target.id => {
                self.write_handles.get(receiver.id.as_str()).copied()
            }
            _ => None,
        };
        let text = match argument {
            Expr::Name(data) if data.id == target.id => self.known_string(argument),
            _ => None,
        };
        (handle, text)
    }

    fn unrelated_local_assignment<'a>(
        &self,
        stmt: &'a Stmt,
        handle: &ast::Identifier,
    ) -> Option<(&'a ast::Identifier, Option<&'a ast::Identifier>)> {
        let Stmt::Assign(assign) = stmt else {
            return None;
        };
        let [Expr::Name(target)] = assign.targets.as_slice() else {
            return None;
        };
        if target.id == *handle {
            return None;
        }
        let source = match assign.value.as_ref() {
            Expr::Constant(_) => None,
            Expr::Name(name)
                if name.id != *handle && self.known_string(&assign.value).is_some() =>
            {
                Some(&name.id)
            }
            _ => return None,
        };
        Some((&target.id, source))
    }

    fn writer_closes(
        &self,
        tail: &[Stmt],
        handle: &ast::Identifier,
        open: TextRange,
        context: bool,
    ) -> bool {
        for stmt in tail {
            if self
                .unrelated_local_assignment(stmt, handle)
                .is_some_and(|(name, _)| self.write_handles.get(name.as_str()) != Some(&open))
            {
                continue;
            }
            let Stmt::Expr(stmt) = stmt else { return false };
            if let Expr::Call(call) = stmt.value.as_ref()
                && let Expr::Attribute(method) = call.func.as_ref()
                && let Expr::Name(name) = method.value.as_ref()
                && self.write_handles.get(name.id.as_str()) == Some(&open)
                && handle_method(&stmt.value, &name.id, "close") == Some(&[])
            {
                return true;
            }
            if handle_method(&stmt.value, handle, "truncate") == Some(&[])
                || matches!(stmt.value.as_ref(), Expr::Call(call) if self.safe_python_call(call))
            {
                continue;
            }
            return false;
        }
        context || self.walk_depth == 0
    }

    /// Recover a whole text read's path when binding its value or using it
    /// directly. The read's bytes are never needed.
    fn whole_text_file(&mut self, expr: &Expr) -> Option<FileTextOrigin> {
        let Expr::Call(read) = expr else {
            return None;
        };
        let Expr::Attribute(method) = read.func.as_ref() else {
            return None;
        };
        let path = match method.attr.as_str() {
            "read_text"
                if self.is_path_method_receiver("read_text", &method.value)
                    && python_call_signature_matches(read, 0, 1, &["encoding"])
                    && read.args.len() + read.keywords.len() <= 1
                    && default_utf8_encoding(python_call_argument(read, 0, "encoding")) =>
            {
                self.resolve_fs(&method.value)
            }
            "read" if read.args.is_empty() && read.keywords.is_empty() => {
                let Expr::Call(open) = method.value.as_ref() else {
                    return None;
                };
                if !matches!(
                    self.imports.resolve_callee(&open.func).as_deref(),
                    Some("open" | "io.open")
                ) || !python_call_signature_matches(open, 1, 2, &["mode", "encoding"])
                    || (open.args.len() == 2
                        && open
                            .keywords
                            .iter()
                            .any(|kw| kw.arg.as_deref() == Some("mode")))
                    || !default_utf8_encoding(python_call_argument(open, 3, "encoding"))
                    || !python_call_argument(open, 1, "mode").is_none_or(|mode| {
                        matches!(str_literal(mode).as_deref(), Some("r" | "rt" | "tr"))
                    })
                {
                    return None;
                }
                self.resolve_fs(&open.args[0])
            }
            _ => return None,
        };
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = self.concrete_text_path(path)?
        else {
            return None;
        };
        Some(FileTextOrigin {
            path,
            read_at: self.builder.source_write_count(),
        })
    }

    pub(super) fn concrete_text_path(&mut self, path: ResourceExpr) -> Option<ResourceExpr> {
        let path = self.resolve_host_path(path, &mut Vec::new());
        matches!(
            path,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { .. }
            }
        )
        .then_some(path)
    }

    /// The read must still describe the file just before the writer changes it.
    /// An already-open writer can only use a saved read of those bytes.
    pub(super) fn text_edit_fragment(
        &mut self,
        data: &Expr,
        destination: &ResourceExpr,
        before_write: usize,
        allow_inline_read: bool,
    ) -> Option<(String, bool)> {
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = destination
        else {
            return None;
        };
        let text = self.file_text(data, allow_inline_read)?;
        (text.origin.path == *path
            && !text.fragment.is_empty()
            && text.origin.read_at <= before_write
            && !self.builder.source_written_in(
                text.origin.read_at..before_write,
                path,
                |resource, path| self.nest.source_mutation_may_alias(resource, path),
            ))
        .then(|| (text.fragment.clone(), text.spelled))
    }

    pub(super) fn file_text(
        &mut self,
        data: &Expr,
        allow_inline_read: bool,
    ) -> Option<Rc<FileText>> {
        if self.capture.is_some() {
            return None;
        }
        if let Expr::Name(name) = data
            && let Some(PythonModeledValue::FileText(text)) =
                self.modeled_values.get(name.id.as_str())
        {
            return Some(text.clone());
        }
        if !matches!(data, Expr::Call(_) | Expr::BinOp(_) | Expr::JoinedStr(_)) {
            return None;
        }
        if let Expr::Call(call) = data
            && let Expr::Attribute(method) = call.func.as_ref()
            && method.attr.as_str() == "replace"
            && call.keywords.is_empty()
        {
            let (from, to) = match call.args.as_slice() {
                [from, to] => (from, to),
                [from, to, count] if int_literal(count).is_some_and(|value| value > 0) => {
                    (from, to)
                }
                _ => return None,
            };
            let text = self.file_text_read(&method.value, allow_inline_read)?;
            let search = self.known_string(from)?;
            let fragment = self.known_string(to)?;
            if search.is_empty()
                || fragment.is_empty()
                || search == fragment
                || fragment.len() as u64 > self.nest.limits.max_source_bytes
            {
                return None;
            }
            return Some(Rc::new(FileText {
                origin: text,
                fragment,
                position: EditPosition::Replacement,
                spelled: str_literal(to).is_some(),
            }));
        }
        let mut parts = TextParts {
            spelled: true,
            ..TextParts::default()
        };
        self.collect_text_edit(data, &mut parts, allow_inline_read, 0)?;
        Some(Rc::new(FileText {
            origin: parts.source?,
            fragment: parts.fragment,
            position: if parts.prefix {
                EditPosition::Prefix
            } else {
                EditPosition::Suffix
            },
            spelled: parts.spelled,
        }))
    }

    fn file_text_read(&mut self, expr: &Expr, allow_inline_read: bool) -> Option<FileTextOrigin> {
        if let Expr::Name(name) = expr
            && let Some(PythonModeledValue::FileText(text)) =
                self.modeled_values.get(name.id.as_str())
        {
            return text.fragment.is_empty().then(|| text.origin.clone());
        }
        allow_inline_read
            .then(|| self.whole_text_file(expr))
            .flatten()
    }

    fn collect_text_edit(
        &mut self,
        expr: &Expr,
        parts: &mut TextParts,
        allow_inline_read: bool,
        depth: usize,
    ) -> Option<()> {
        if depth >= self.nest.limits.value_limits().max_depth {
            return None;
        }
        let mut collect =
            |child| self.collect_text_edit(child, parts, allow_inline_read, depth + 1);
        match expr {
            Expr::BinOp(binary) if binary.op == ast::Operator::Add => {
                collect(&binary.left)?;
                collect(&binary.right)?;
                return Some(());
            }
            Expr::JoinedStr(joined) => {
                for part in &joined.values {
                    match part {
                        Expr::FormattedValue(field)
                            if field.conversion == ConversionFlag::None
                                && field.format_spec.is_none() =>
                        {
                            collect(&field.value)?;
                        }
                        Expr::Constant(_) => collect(part)?,
                        _ => return None,
                    }
                }
                return Some(());
            }
            Expr::Call(call) => {
                if call.keywords.is_empty()
                    && let Expr::Attribute(method) = call.func.as_ref()
                    && method.attr.as_str() == "join"
                    && str_literal(&method.value).as_deref() == Some("")
                    && let [items] = call.args.as_slice()
                    && let Some(items) = super::literal_values::sequence_expr_elements(items)
                {
                    for item in items {
                        collect(item)?;
                    }
                    return Some(());
                }
            }
            _ => {}
        }
        let limit = self.nest.limits.max_source_bytes;
        if let Expr::Name(name) = expr
            && let Some(PythonModeledValue::FileText(text)) =
                self.modeled_values.get(name.id.as_str())
        {
            if text.position == EditPosition::Replacement {
                return None;
            }
            if text.position == EditPosition::Prefix {
                parts.literal(&text.fragment, text.spelled, limit)?;
            }
            parts.whole_file(text.origin.clone())?;
            if text.position == EditPosition::Suffix {
                parts.literal(&text.fragment, text.spelled, limit)?;
            }
            return Some(());
        }
        if let Some(origin) = self.file_text_read(expr, allow_inline_read) {
            return parts.whole_file(origin);
        }
        let text = self.known_string(expr)?;
        parts.literal(&text, str_literal(expr).is_some(), limit)
    }

    pub(super) fn note_text_edit(
        &mut self,
        write: u32,
        data: &Expr,
        fragment: &str,
        spelled: bool,
    ) {
        let node = self.span_node(data.range());
        let spelled = spelled && self.text_from_subject(node);
        self.builder.note_written_fragment(write, fragment, spelled);
    }
}
