//! Exact, straight-line file decoding for a Python exec operand.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{ResourceExpr, ResourceIdentity};
use rustpython_parser::ast::{self, Expr, Ranged, Stmt};
use rustpython_parser::text_size::TextRange;

use crate::SourcePurpose;
use crate::embedded_archive::{decode_base64, decode_hex};
use crate::nest::SourceResolution;
use crate::paths::resolve_fs_path;
use crate::python::argv::launch_word;
use crate::python::literal_values::int_literal;
use crate::python::resolve::{PythonImportNames, str_literal};
use crate::python::{PythonExecNamespace, PythonWalker};

pub(in crate::python) struct DecodedExec {
    pub source: String,
    pub origin: String,
    pub steps: Vec<String>,
    pub namespace: PythonExecNamespace,
}

pub(in crate::python) struct ProvedDecode {
    exec: TextRange,
    program: Option<DecodedExec>,
    pure_calls: Vec<TextRange>,
}

enum Step {
    Translate(BTreeMap<char, Option<char>>),
    Base64 { urlsafe: bool, bytes_only: bool },
    Hex { text_only: bool },
    Xor(u8),
    Utf8,
}

enum Value {
    Text(String),
    Bytes(Vec<u8>),
}

enum InputMode {
    DefaultText,
    Utf8Text,
    Bytes,
}

impl Value {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Text(text) => text.as_bytes(),
            Self::Bytes(bytes) => bytes,
        }
    }
}

impl Step {
    fn name(&self) -> &'static str {
        match self {
            Self::Translate(_) => "str.translate",
            Self::Base64 { urlsafe: true, .. } => "base64.urlsafe",
            Self::Base64 { .. } => "base64",
            Self::Hex { .. } => "hex",
            Self::Xor(_) => "xor",
            Self::Utf8 => "utf-8",
        }
    }

    fn apply(self, value: Value, limit: usize) -> Option<Value> {
        match (self, value) {
            (Self::Translate(table), Value::Text(text)) => {
                let mut translated = String::new();
                for character in text.chars() {
                    if let Some(character) =
                        table.get(&character).copied().unwrap_or(Some(character))
                    {
                        if translated.len() + character.len_utf8() > limit {
                            return None;
                        }
                        translated.push(character);
                    }
                }
                Some(Value::Text(translated))
            }
            (
                Self::Base64 {
                    urlsafe,
                    bytes_only,
                },
                value,
            ) if matches!(value, Value::Bytes(_)) || !bytes_only && value.bytes().is_ascii() => {
                decode_base64(value.bytes(), urlsafe).map(Value::Bytes)
            }
            (Self::Hex { text_only: true }, Value::Text(text)) => {
                // fromhex accepts whitespace between pairs, never inside a pair.
                if text
                    .split_ascii_whitespace()
                    .any(|group| group.len() % 2 != 0)
                {
                    return None;
                }
                decode_hex(text.as_bytes()).map(Value::Bytes)
            }
            (Self::Hex { text_only: false }, value)
                if !value.bytes().iter().any(u8::is_ascii_whitespace) =>
            {
                decode_hex(value.bytes()).map(Value::Bytes)
            }
            (Self::Xor(key), Value::Bytes(mut bytes)) => {
                bytes.iter_mut().for_each(|byte| *byte ^= key);
                Some(Value::Bytes(bytes))
            }
            (Self::Utf8, Value::Bytes(bytes)) => String::from_utf8(bytes).ok().map(Value::Text),
            _ => None,
        }
    }
}

const MODULES: &[&str] = &["sys", "builtins", "base64", "binascii", "codecs"];

struct Trace<'a, 'b, 'c> {
    walker: &'a PythonWalker<'b, 'c>,
    imports: PythonImportNames,
    bindings: BTreeMap<&'a str, &'a Expr>,
    with_handles: BTreeMap<&'a str, TextRange>,
    used: BTreeSet<&'a str>,
    steps: Vec<Step>,
    pure_calls: Vec<TextRange>,
}

impl<'a> Trace<'a, '_, '_> {
    fn bind(&mut self, name: &'a str, value: &'a Expr) -> Option<()> {
        if name.starts_with("__") && name.ends_with("__") {
            return None;
        }
        self.imports.shadow(name);
        self.bindings.insert(name, value).is_none().then_some(())
    }

    fn assign(&mut self, assign: &'a ast::StmtAssign) -> Option<()> {
        let [Expr::Name(target)] = assign.targets.as_slice() else {
            return None;
        };
        self.bind(target.id.as_str(), &assign.value)
    }

    fn binding(&mut self, expr: &Expr) -> Option<&'a Expr> {
        let Expr::Name(name) = expr else { return None };
        let (&name, &value) = self.bindings.get_key_value(name.id.as_str())?;
        if value.range().end() > expr.range().start() {
            return None;
        }
        self.used.insert(name);
        Some(value)
    }

    fn input(&mut self, expr: &Expr, depth: u64) -> Option<(String, InputMode)> {
        if depth > self.walker.nest.limits.max_value_depth {
            return None;
        }
        if let Some(value) = self.binding(expr) {
            return self.input(value, depth + 1);
        }
        let Expr::Call(call) = expr else { return None };
        if !call.keywords.is_empty() {
            return None;
        }
        if let Expr::Attribute(method) = call.func.as_ref() {
            match (method.attr.as_str(), call.args.as_slice()) {
                ("read", []) => return self.open_input(&method.value, call.range, depth + 1),
                ("fromhex", [input])
                    if matches!(
                        self.imports.resolve_callee(&method.value).as_deref(),
                        Some("bytes" | "builtins.bytes")
                    ) =>
                {
                    self.pure_calls.push(call.range);
                    self.steps.push(Step::Hex { text_only: true });
                    return self.input(input, depth + 1);
                }
                ("translate", [table]) => {
                    let table = self.translation_table(table, depth + 1)?;
                    self.pure_calls.push(call.range);
                    self.steps.push(Step::Translate(table));
                    return self.input(&method.value, depth + 1);
                }
                ("decode", args)
                    if args.is_empty()
                        || matches!(args, [encoding] if matches!(str_literal(encoding).as_deref(), Some("utf-8" | "utf8"))) =>
                {
                    self.pure_calls.push(call.range);
                    self.steps.push(Step::Utf8);
                    return self.input(&method.value, depth + 1);
                }
                _ => {}
            }
        }
        let name = self.imports.resolve_callee(&call.func)?;
        let (step, input) = match (name.as_str(), call.args.as_slice()) {
            ("base64.b64decode" | "base64.standard_b64decode" | "binascii.a2b_base64", [input]) => {
                (
                    Step::Base64 {
                        urlsafe: false,
                        bytes_only: false,
                    },
                    input,
                )
            }
            ("base64.decodebytes", [input]) => (
                Step::Base64 {
                    urlsafe: false,
                    bytes_only: true,
                },
                input,
            ),
            ("base64.urlsafe_b64decode", [input]) => (
                Step::Base64 {
                    urlsafe: true,
                    bytes_only: false,
                },
                input,
            ),
            ("binascii.unhexlify" | "binascii.a2b_hex", [input]) => {
                (Step::Hex { text_only: false }, input)
            }
            ("codecs.decode", [input, codec]) => match str_literal(codec)?.as_str() {
                "base64" | "base_64" | "base64_codec" => (
                    Step::Base64 {
                        urlsafe: false,
                        bytes_only: true,
                    },
                    input,
                ),
                "hex" | "hex_codec" => (Step::Hex { text_only: false }, input),
                _ => return None,
            },
            ("bytes" | "builtins.bytes", [Expr::GeneratorExp(generator)]) => {
                self.xor_step(generator)?
            }
            _ => return None,
        };
        self.pure_calls.push(call.range);
        self.steps.push(step);
        self.input(input, depth + 1)
    }

    fn open_input(
        &mut self,
        expr: &Expr,
        read_at: TextRange,
        depth: u64,
    ) -> Option<(String, InputMode)> {
        if depth > self.walker.nest.limits.max_value_depth {
            return None;
        }
        if let Expr::Name(name) = expr
            && self
                .with_handles
                .get(name.id.as_str())
                .is_some_and(|range| !range.contains_range(read_at))
        {
            return None;
        }
        if let Some(value) = self.binding(expr) {
            return self.open_input(value, read_at, depth + 1);
        }
        let Expr::Call(open) = expr else { return None };
        if !matches!(
            self.imports.resolve_callee(&open.func).as_deref(),
            Some("open" | "builtins.open")
        ) {
            return None;
        }
        let (operand, binary) = match open.args.as_slice() {
            [operand] => (operand, false),
            [operand, mode] => match str_literal(mode)?.as_str() {
                "r" | "rt" => (operand, false),
                "rb" => (operand, true),
                _ => return None,
            },
            _ => return None,
        };
        let mode = match (binary, open.keywords.as_slice()) {
            (true, []) => InputMode::Bytes,
            (false, []) => InputMode::DefaultText,
            (false, [keyword])
                if keyword.arg.as_deref() == Some("encoding")
                    && matches!(
                        str_literal(&keyword.value).as_deref(),
                        Some("utf-8" | "utf8")
                    ) =>
            {
                InputMode::Utf8Text
            }
            _ => return None,
        };
        let operand = self.binding(operand).unwrap_or(operand);
        let spelling = str_literal(operand).or_else(|| {
            launch_word(
                &self.imports,
                operand,
                self.walker.builder.current_execution_argv(),
            )
            .map(str::to_owned)
        })?;
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = resolve_fs_path(&spelling, self.walker.cwd.as_deref())
        else {
            return None;
        };
        Some((path, mode))
    }

    fn translation_table(
        &mut self,
        expr: &Expr,
        depth: u64,
    ) -> Option<BTreeMap<char, Option<char>>> {
        if depth > self.walker.nest.limits.max_value_depth {
            return None;
        }
        if let Some(value) = self.binding(expr) {
            return self.translation_table(value, depth + 1);
        }
        let Expr::Call(call) = expr else { return None };
        let Expr::Attribute(method) = call.func.as_ref() else {
            return None;
        };
        if method.attr.as_str() != "maketrans"
            || !call.keywords.is_empty()
            || !matches!(
                self.imports.resolve_callee(&method.value).as_deref(),
                Some("str" | "builtins.str")
            )
        {
            return None;
        }
        let [from, to, rest @ ..] = call.args.as_slice() else {
            return None;
        };
        let deleted = match rest {
            [] => String::new(),
            [deleted] => str_literal(deleted)?,
            _ => return None,
        };
        let from = str_literal(from)?;
        let to = str_literal(to)?;
        if from.chars().count() != to.chars().count() {
            return None;
        }
        self.pure_calls.push(call.range);
        Some(
            from.chars()
                .zip(to.chars().map(Some))
                .chain(deleted.chars().map(|c| (c, None)))
                .collect(),
        )
    }

    fn xor_step<'g>(&mut self, generator: &'g ast::ExprGeneratorExp) -> Option<(Step, &'g Expr)> {
        let [clause] = generator.generators.as_slice() else {
            return None;
        };
        let (Expr::Name(target), Expr::BinOp(operation)) = (&clause.target, generator.elt.as_ref())
        else {
            return None;
        };
        if clause.is_async || !clause.ifs.is_empty() || operation.op != ast::Operator::BitXor {
            return None;
        }
        let Expr::Name(byte) = operation.left.as_ref() else {
            return None;
        };
        if byte.id != target.id
            || matches!(operation.right.as_ref(), Expr::Name(name) if name.id == target.id)
        {
            return None;
        }
        let key = self.binding(&operation.right).unwrap_or(&operation.right);
        Some((
            Step::Xor(u8::try_from(int_literal(key)?).ok()?),
            &clause.iter,
        ))
    }
}

impl PythonWalker<'_, '_> {
    pub(in crate::python) fn decoded_exec(&mut self, call: &ast::ExprCall) -> Option<DecodedExec> {
        if self
            .proved_decode
            .as_ref()
            .is_none_or(|proof| proof.exec != call.range)
        {
            self.proved_decode = self.prove_decoded_exec(call, None);
        }
        self.proved_decode.as_mut()?.program.take()
    }

    pub(in crate::python) fn proved_decode_call(&mut self, call: &ast::ExprCall) -> bool {
        if self.capture.is_some() || self.current_function.is_some() {
            return false;
        }
        if let Some(proof) = &self.proved_decode {
            return proof.pure_calls.contains(&call.range);
        }
        // An assigned transform is visited before the exec that uses it.
        let may_decode = match &*call.func {
            Expr::Attribute(method)
                if matches!(
                    method.attr.as_str(),
                    "maketrans" | "translate" | "decode" | "fromhex"
                ) =>
            {
                true
            }
            _ => {
                matches!(call.args.as_slice(), [Expr::GeneratorExp(_)])
                    && matches!(
                        self.imports.resolve_callee(&call.func).as_deref(),
                        Some("bytes" | "builtins.bytes")
                    )
            }
        };
        if !may_decode {
            return false;
        }
        let body = self.module_body;
        let at = body.partition_point(|stmt| stmt.range().end() <= call.range.start());
        if !matches!(body.get(at), Some(Stmt::Assign(_) | Stmt::With(_))) {
            return false;
        }
        let Some(Stmt::Expr(statement)) = body[at + 1..]
            .iter()
            .find(|stmt| !matches!(stmt, Stmt::Assign(_) | Stmt::With(_)))
        else {
            return false;
        };
        let Expr::Call(exec) = &*statement.value else {
            return false;
        };
        self.proved_decode = self.prove_decoded_exec(exec, Some(call.range));
        self.proved_decode.is_some()
    }

    fn prove_decoded_exec(
        &mut self,
        call: &ast::ExprCall,
        required_call: Option<TextRange>,
    ) -> Option<ProvedDecode> {
        let [operand @ (Expr::Name(_) | Expr::Call(_))] = call.args.as_slice() else {
            return None;
        };
        if !call.keywords.is_empty() || self.builder.current_execution_is_dependency() {
            return None;
        }
        // Recover only a direct statement in the already parsed module.
        // The straight-line prefix supplies the bindings in force at exec().
        let body = self.module_body;
        let at = body.partition_point(|stmt| stmt.range().end() <= call.range.start());
        if !matches!(body.get(at), Some(Stmt::Expr(stmt)) if stmt.value.range() == call.range) {
            return None;
        }
        let mut trace = Trace {
            walker: self,
            imports: PythonImportNames::default(),
            bindings: BTreeMap::new(),
            with_handles: BTreeMap::new(),
            used: BTreeSet::new(),
            steps: Vec::new(),
            pure_calls: Vec::new(),
        };
        for (index, statement) in body[..at].iter().enumerate() {
            match statement {
                Stmt::Expr(statement) if index == 0 && str_literal(&statement.value).is_some() => {}
                Stmt::Import(import) if trace.bindings.is_empty() => {
                    for module in &import.names {
                        if !MODULES.contains(&module.name.as_str())
                            || module
                                .asname
                                .as_deref()
                                .is_some_and(|name| name.starts_with("__"))
                        {
                            return None;
                        }
                        trace
                            .imports
                            .add_import(module.name.as_str(), module.asname.as_deref());
                    }
                }
                Stmt::ImportFrom(import)
                    if trace.bindings.is_empty()
                        && import.level.is_none_or(|level| level.to_usize() == 0) =>
                {
                    let module = import.module.as_deref()?;
                    if !MODULES.contains(&module) {
                        return None;
                    }
                    for name in &import.names {
                        if name.name.as_str() == "*"
                            || name
                                .asname
                                .as_deref()
                                .unwrap_or(name.name.as_str())
                                .starts_with("__")
                        {
                            return None;
                        }
                        trace
                            .imports
                            .add_from(module, name.name.as_str(), name.asname.as_deref());
                    }
                }
                Stmt::Assign(assign) => trace.assign(assign)?,
                Stmt::With(with) => {
                    let ([item], [Stmt::Assign(assign)]) =
                        (with.items.as_slice(), with.body.as_slice())
                    else {
                        return None;
                    };
                    let Expr::Name(handle) = item.optional_vars.as_deref()? else {
                        return None;
                    };
                    let Expr::Call(_) = &item.context_expr else {
                        return None;
                    };
                    trace.bind(handle.id.as_str(), &item.context_expr)?;
                    trace.with_handles.insert(handle.id.as_str(), assign.range);
                    trace.assign(assign)?;
                }
                _ => return None,
            }
        }
        if trace.imports.resolve_callee(&call.func).as_deref() != Some("exec") {
            return None;
        }
        let (path, mode) = trace.input(operand, 0)?;
        if trace.used.len() != trace.bindings.len()
            || !trace.steps.iter().any(|step| !matches!(step, Step::Utf8))
            || required_call.is_some_and(|range| !trace.pure_calls.contains(&range))
        {
            return None;
        }
        let namespace = PythonExecNamespace(trace.imports);
        let pure_calls = trace.pure_calls;
        let mut steps = trace.steps;
        steps.reverse();
        // Source admission and the preceding-write proof are the same as
        // for the ordinary Python data-file model.
        let purpose = SourcePurpose::InvocationInput;
        if !self.nest.host_source_readable(self.builder, &path, purpose) {
            return None;
        }
        let SourceResolution::Source { origin, source } =
            self.nest
                .resolve_source_file(self.builder, &path, purpose, "python")
        else {
            return None;
        };
        let mut value = match mode {
            InputMode::Bytes => Value::Bytes(source.into_bytes()),
            InputMode::DefaultText if !source.is_ascii() => return None,
            // Python text reads use universal line endings.
            InputMode::DefaultText | InputMode::Utf8Text => {
                Value::Text(source.replace("\r\n", "\n").replace('\r', "\n"))
            }
        };
        let span = (u32::from(call.range.start()), u32::from(call.range.end()));
        let limit = self.nest.limits.max_source_bytes as usize;
        let mut names = Vec::with_capacity(steps.len());
        for step in steps {
            if !self.charge_steps((value.bytes().len() as u64).div_ceil(64), span) {
                return None;
            }
            names.push(step.name().to_owned());
            value = step.apply(value, limit)?;
        }
        let source = match value {
            Value::Text(source) => source,
            Value::Bytes(bytes) if bytes.is_ascii() => String::from_utf8(bytes).ok()?,
            Value::Bytes(_) => return None,
        };
        Some(ProvedDecode {
            exec: call.range,
            program: Some(DecodedExec {
                source,
                origin,
                steps: names,
                namespace,
            }),
            pure_calls,
        })
    }
}
