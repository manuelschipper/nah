//! Documents a Python program loads or dumps, including one string a
//! key lookup on `json.load(open(FILE))` or `yaml.safe_load(open(FILE))`
//! selects (`crate::data_file`). Such a value is the path a delete takes
//! (`shutil.rmtree(json.load(open('cfg.json'))['out'])`), and a program
//! that only prints one is the exact text a shell substitution or pipe
//! reads from it (`PlanBuilder::record_printed_text`).

use rustpython_parser::ast::{self, Expr, Ranged, Stmt};
use serde_json::{Number, Value, value::RawValue};

use super::PythonWalker;
use super::file_handles::{OpenedFile, json_dump_formatting, json_literal};
use super::model::python_call_signature_matches;
use super::resolve::str_literal;
use crate::builder::WrittenSource;
use crate::data_file::{DataFormat, key_value};
use crate::nest::SourceResolution;
use crate::paths::resolve_fs_path;
use crate::{SourceNamespace, SourcePurpose};
use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity};

const MAX_DUMP_BYTES: usize = 8192;
const MAX_DUMP_UPDATES: usize = 16;

fn format_name(format: DataFormat) -> &'static str {
    match format {
        DataFormat::Json => "json",
        DataFormat::Yaml => "yaml",
    }
}

fn dump_literal(expr: &Expr) -> Option<Value> {
    (usize::from(expr.range().len()) <= MAX_DUMP_BYTES)
        .then(|| json_literal(expr, 0, true))
        .flatten()
}

/// Validate the JSON grammar before translating values into Python's
/// number model. In particular an integer that overflows u64 or i64
/// cannot be recovered by letting the JSON parser round it to f64.
fn loaded_json_value(raw: &RawValue, depth: usize) -> Option<Value> {
    if depth >= 64 {
        return None;
    }
    let text = raw.get();
    match text.as_bytes().first()? {
        b'{' => serde_json::from_str::<std::collections::BTreeMap<String, &RawValue>>(text)
            .ok()?
            .into_iter()
            .map(|(key, value)| Some((key, loaded_json_value(value, depth + 1)?)))
            .collect::<Option<serde_json::Map<_, _>>>()
            .map(Value::Object),
        b'[' => serde_json::from_str::<Vec<&RawValue>>(text)
            .ok()?
            .into_iter()
            .map(|value| loaded_json_value(value, depth + 1))
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        b'-' | b'0'..=b'9' if text.contains(['.', 'e', 'E']) => {
            Number::from_f64(text.parse().ok()?).map(Value::Number)
        }
        b'-' => text.parse::<i64>().ok().map(Value::from),
        b'0'..=b'9' => text.parse::<u64>().ok().map(Value::from),
        _ => serde_json::from_str(text).ok(),
    }
}

impl PythonWalker<'_, '_> {
    /// The path a key lookup on a data file this program opens by a literal
    /// name selects, read as the host and the plan's earlier writes leave
    /// the file. A summary runs where it is called, when the file may hold
    /// other bytes, so a summarized body recovers nothing; nor does a load
    /// through a `json` or `yaml` module the program's own search path
    /// shadows.
    pub(super) fn data_file_key(&mut self, expr: &Expr) -> Option<String> {
        if self.capture.is_some() {
            return None;
        }
        let mut keys = Vec::new();
        let mut current = expr;
        while let Expr::Subscript(subscript) = current {
            keys.push(str_literal(&subscript.slice)?);
            current = &subscript.value;
        }
        keys.reverse();
        if keys.is_empty() {
            return None;
        }
        let (format, path) = self.data_load(current)?;
        if let WrittenSource::JsonFields(document) = self.builder.written_data_source(
            &path,
            |resource, path| self.nest.source_mutation_may_alias(resource, path),
            format_name(format),
        ) {
            return key_value(&document, DataFormat::Json, &keys);
        }
        // A file that cannot be read leaves no evidence: the call keeps its
        // own unresolved value.
        if !self
            .nest
            .host_source_readable(self.builder, &path, SourcePurpose::InvocationInput)
        {
            return None;
        }
        let SourceResolution::Source { source, .. } = self.nest.resolve_source_file(
            self.builder,
            &path,
            SourcePurpose::InvocationInput,
            "python",
        ) else {
            return None;
        };
        key_value(&source, format, &keys)
    }

    fn data_load(&mut self, expr: &Expr) -> Option<(DataFormat, String)> {
        let Expr::Call(load) = expr else { return None };
        let (format, module) = match self.imports.resolve_callee(&load.func)?.as_str() {
            "json.load" => (DataFormat::Json, "json"),
            "yaml.safe_load" => (DataFormat::Yaml, "yaml"),
            _ => return None,
        };
        let ([Expr::Call(open)], []) = (load.args.as_slice(), load.keywords.as_slice()) else {
            return None;
        };
        if self.imports.resolve_callee(&open.func).as_deref() != Some("open")
            || !open.keywords.is_empty()
        {
            return None;
        }
        let path = match open.args.as_slice() {
            [path] => str_literal(path)?,
            [path, mode] if matches!(str_literal(mode).as_deref(), Some("r" | "rt")) => {
                str_literal(path)?
            }
            _ => return None,
        };
        if !self.standard_module_unshadowed(module) {
            return None;
        }
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = resolve_fs_path(&path, self.cwd.as_deref())
        else {
            return None;
        };
        Some((format, path))
    }

    /// A truncating open followed by a complete dump supplies a typed
    /// document. The ordinary walk still handles evaluation and open effects.
    pub(super) fn record_data_dump(
        &mut self,
        statement: &Stmt,
        preceding: &[Stmt],
        context: Option<(&ast::ExprCall, &ast::ExprName, bool)>,
    ) {
        let Stmt::Expr(statement) = statement else {
            return;
        };
        let Expr::Call(call) = statement.value.as_ref() else {
            return;
        };
        let [data, stream] = call.args.as_slice() else {
            return;
        };
        let open = match (context, stream) {
            (None, Expr::Call(open)) => open,
            (Some((open, binding, _)), Expr::Name(stream)) if binding.id == stream.id => open,
            _ => return,
        };
        let Some(OpenedFile::TextWrite {
            slot,
            before,
            append: false,
        }) = self.opened_files.get(&open.range).copied()
        else {
            return;
        };
        let slot = match self.builder.source_write_count().checked_sub(before) {
            Some(1) => slot as usize,
            // The existing with-statement model emits a write with the
            // JSON members after the initial truncation.
            Some(2) if context.is_some_and(|(_, _, legacy)| legacy) => {
                self.builder.effects_len() - 1
            }
            _ => return,
        };
        let format = match self.imports.resolve_callee(&call.func).as_deref() {
            Some("json.dump")
                if python_call_signature_matches(
                    call,
                    2,
                    2,
                    &["indent", "sort_keys", "separators"],
                ) && json_dump_formatting(&call.keywords) =>
            {
                DataFormat::Json
            }
            Some("yaml.dump" | "yaml.safe_dump")
                if call.keywords.is_empty() && self.standard_module_unshadowed("yaml") =>
            {
                DataFormat::Yaml
            }
            _ => return,
        };
        let document = dump_literal(data).or_else(|| {
            let Expr::Name(name) = data else { return None };
            if context.is_some_and(|(_, binding, _)| binding.id == name.id)
                || !matches!(
                    self.imports.resolve_callee(&open.func).as_deref(),
                    Some("open" | "io.open")
                )
                || !open.args.iter().chain(open.keywords.iter().map(|keyword| &keyword.value))
                    .all(|argument| matches!(argument, Expr::Constant(_))
                        || matches!(argument, Expr::Name(_) if self.known_string(argument).is_some()))
            {
                return None;
            }
            self.rewritten_document(name, preceding, before)
        });
        let Some(document) = document else { return };
        let text = document.to_string();
        if text.len() > MAX_DUMP_BYTES {
            return;
        }
        self.builder.extend_effect_evidence(
            slot,
            [
                (
                    "python_dump_format".into(),
                    AttrValue::String(format_name(format).into()),
                ),
                ("written_data_document".into(), AttrValue::String(text)),
            ],
        );
    }

    /// A binding written just above the dump, followed only by literal
    /// member assignments to that binding, cannot escape or be rebound.
    fn rewritten_document(
        &mut self,
        name: &ast::ExprName,
        preceding: &[Stmt],
        before: usize,
    ) -> Option<Value> {
        let mut updates = Vec::new();
        for stmt in preceding.iter().rev().take(MAX_DUMP_UPDATES + 1) {
            let Stmt::Assign(assign) = stmt else {
                return None;
            };
            match assign.targets.as_slice() {
                [Expr::Subscript(key)] if matches!(&*key.value, Expr::Name(target) if target.id == name.id) =>
                {
                    updates.push((str_literal(&key.slice)?, dump_literal(&assign.value)?));
                }
                [Expr::Name(target)] if target.id == name.id => {
                    let mut document = dump_literal(&assign.value)
                        .or_else(|| self.json_document_before_open(&assign.value, before))?;
                    for (key, value) in updates.into_iter().rev() {
                        document.as_object_mut()?.insert(key, value);
                    }
                    return Some(document);
                }
                _ => return None,
            }
        }
        None
    }

    fn json_document_before_open(&mut self, expr: &Expr, before: usize) -> Option<Value> {
        let (format, path) = self.data_load(expr)?;
        if format != DataFormat::Json {
            return None;
        }
        let source = self.builder.with_source_writes_before(before, |builder| {
            self.nest
                .resolve_data_file(builder, &path, SourceNamespace::Host)
        });
        let SourceResolution::Source { source, .. } = source else {
            return None;
        };
        if source.len() > MAX_DUMP_BYTES {
            return None;
        }
        loaded_json_value(serde_json::from_str(&source).ok()?, 0)
    }

    /// Record the exact text a program prints when all it does is import
    /// modules and print one data-file key: that path and a newline.
    pub(super) fn record_printed_data_key(&mut self, suite: &[Stmt]) {
        let Some((last, imports)) = suite.split_last() else {
            return;
        };
        if !imports
            .iter()
            .all(|statement| matches!(statement, Stmt::Import(_)))
        {
            return;
        }
        let Stmt::Expr(ast::StmtExpr { value, .. }) = last else {
            return;
        };
        let Expr::Call(print) = value.as_ref() else {
            return;
        };
        let ([printed], []) = (print.args.as_slice(), print.keywords.as_slice()) else {
            return;
        };
        if self.imports.resolve_callee(&print.func).as_deref() != Some("print")
            || !self.prints_to_stdout(print)
        {
            return;
        }
        if let Some(path) = self.data_file_key(printed) {
            self.builder.record_printed_text(format!("{path}\n"));
        }
    }
}
