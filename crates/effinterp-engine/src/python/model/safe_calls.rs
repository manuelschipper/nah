//! Exact Python values and calls whose operands cannot invoke unmodeled behavior.

use effinterp_proto::ResourceExpr;
use rustpython_parser::ast::{self, Constant, Expr};

use super::modeled_values::PythonModeledValue;
use super::{MAX_EXACT_VALUE_DEPTH, PythonWalker, python_call_signature_matches};
use crate::python::resolve::str_literal;

pub(super) const JSON_DUMPS_DATA_OPTIONS: &[&str] = &[
    "skipkeys",
    "ensure_ascii",
    "check_circular",
    "allow_nan",
    "indent",
    "separators",
    "sort_keys",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::python) enum PythonExactValue {
    Text,
    Bytes,
    Number,
    Data,
    Sequence,
    BuiltinType,
    BuiltinCallable,
}

impl PythonWalker<'_, '_> {
    pub(super) fn exact_value(&self, expr: &Expr, depth: usize) -> Option<PythonExactValue> {
        if depth > MAX_EXACT_VALUE_DEPTH {
            return None;
        }
        let next = |expr: &Expr| self.exact_value(expr, depth + 1);
        match expr {
            Expr::Constant(c) => Some(match c.value {
                Constant::Str(_) => PythonExactValue::Text,
                Constant::Bytes(_) => PythonExactValue::Bytes,
                Constant::Int(_)
                | Constant::Float(_)
                | Constant::Bool(_)
                | Constant::Complex { .. } => PythonExactValue::Number,
                _ => PythonExactValue::Data,
            }),
            Expr::Name(name) => {
                if let Some(value) = self.modeled_values.get(name.id.as_str()) {
                    return match value {
                        PythonModeledValue::Text | PythonModeledValue::FileText(_) => {
                            Some(PythonExactValue::Text)
                        }
                        PythonModeledValue::Bytes | PythonModeledValue::KnownBytes(_) => {
                            Some(PythonExactValue::Bytes)
                        }
                        PythonModeledValue::Number => Some(PythonExactValue::Number),
                        PythonModeledValue::BuiltinData => Some(PythonExactValue::Data),
                        PythonModeledValue::CallBinding(binding) if binding.is_mapping() => {
                            Some(PythonExactValue::Data)
                        }
                        PythonModeledValue::Temporary { kind, .. }
                            if kind == "tempfile.mkdtemp" =>
                        {
                            Some(PythonExactValue::Text)
                        }
                        _ => None,
                    };
                }
                if self.widened_vars.contains(name.id.as_str())
                    || self.path_vars.contains(name.id.as_str())
                {
                    return None;
                }
                if matches!(
                    self.var_scope.get(name.id.as_str()),
                    Some(ResourceExpr::Literal { .. })
                ) {
                    return Some(PythonExactValue::Text);
                }
                self.imports
                    .resolve_callee(expr)
                    .filter(|name| {
                        matches!(
                            name.as_str(),
                            "str"
                                | "bytes"
                                | "int"
                                | "float"
                                | "bool"
                                | "list"
                                | "dict"
                                | "tuple"
                                | "set"
                                | "frozenset"
                                | "object"
                                | "type"
                        )
                    })
                    .map(|_| PythonExactValue::BuiltinType)
            }
            Expr::List(list) => list
                .elts
                .iter()
                .all(|e| next(e).is_some())
                .then_some(PythonExactValue::Sequence),
            Expr::Tuple(tuple) => tuple
                .elts
                .iter()
                .all(|e| next(e).is_some())
                .then_some(PythonExactValue::Sequence),
            Expr::Set(set) => set
                .elts
                .iter()
                .all(|e| next(e).is_some())
                .then_some(PythonExactValue::Sequence),
            Expr::Dict(dict) => (dict
                .keys
                .iter()
                .all(|e| e.as_ref().is_some_and(|e| next(e).is_some()))
                && dict.values.iter().all(|e| next(e).is_some()))
            .then_some(PythonExactValue::Data),
            Expr::BinOp(binary) if binary.op == ast::Operator::Add => {
                let left = next(&binary.left)?;
                (Some(left) == next(&binary.right)
                    && matches!(
                        left,
                        PythonExactValue::Text | PythonExactValue::Bytes | PythonExactValue::Number
                    ))
                .then_some(left)
            }
            Expr::Call(call) => {
                if self.static_getattr_target(call).is_some() {
                    return Some(PythonExactValue::BuiltinCallable);
                }
                // A base64 decoder returns a new `bytes` object or raises,
                // whatever its operand is.
                if self.imports.resolve_callee(&call.func).is_some_and(|name| {
                    matches!(
                        name.as_str(),
                        "base64.b64decode"
                            | "base64.standard_b64decode"
                            | "base64.urlsafe_b64decode"
                    )
                }) {
                    return Some(PythonExactValue::Bytes);
                }
                if self.imports.resolve_callee(&call.func).is_some_and(|name| {
                    matches!(
                        name.as_str(),
                        "os.remove"
                            | "os.unlink"
                            | "os.rmdir"
                            | "os.mkdir"
                            | "os.makedirs"
                            | "os.rename"
                            | "os.replace"
                            | "os.chmod"
                            | "os.chown"
                            | "os.truncate"
                    )
                }) && call
                    .args
                    .iter()
                    .chain(call.keywords.iter().map(|keyword| &keyword.value))
                    .all(|argument| next(argument).is_some())
                {
                    return Some(PythonExactValue::Data);
                }
                if self.imports.resolve_callee(&call.func).is_some_and(|name| {
                    matches!(name.as_str(), "os.path.expanduser" | "os.path.expandvars")
                }) && self
                    .modeled_path(expr)
                    .is_some_and(|resource| !matches!(resource, ResourceExpr::Unresolved { .. }))
                {
                    return Some(PythonExactValue::Text);
                }
                if let Expr::Attribute(attr) = call.func.as_ref() {
                    if matches!(attr.attr.as_str(), "read" | "readline")
                        && python_call_signature_matches(call, 0, 1, &[])
                        && self.modeled_value(&attr.value) == Some(PythonModeledValue::FileContext)
                    {
                        return Some(PythonExactValue::Data);
                    }
                    // Constructor evidence is required; an annotation is not an exact runtime type.
                    if self.exact_path_receiver(&attr.value, depth + 1) {
                        if attr.attr.as_str() == "read_bytes"
                            && python_call_signature_matches(call, 0, 0, &[])
                        {
                            return Some(PythonExactValue::Bytes);
                        }
                        if attr.attr.as_str() == "read_text"
                            && python_call_signature_matches(call, 0, 0, &["encoding", "errors"])
                            && self.safe_codec(call)
                        {
                            return Some(PythonExactValue::Text);
                        }
                    }
                    if let Some(result) = self.safe_python_method_result(call, depth + 1) {
                        return Some(result);
                    }
                }
                if !self.safe_call_at(call, depth + 1) {
                    return None;
                }
                let name = self.imports.resolve_callee(&call.func)?;
                if matches!(
                    name.as_str(),
                    "re.escape"
                        | "os.fspath"
                        | "os.path.join"
                        | "os.path.dirname"
                        | "os.path.basename"
                        | "os.path.normpath"
                        | "os.path.abspath"
                        | "os.path.relpath"
                ) {
                    return call.args.first().and_then(next);
                }
                Some(match name.as_str() {
                    "str" | "repr" | "format" | "chr" | "json.dumps" | "time.strftime"
                    | "os.getcwd" => PythonExactValue::Text,
                    "bytes" => PythonExactValue::Bytes,
                    "list" | "tuple" | "set" | "frozenset" | "sorted" | "range" | "zip"
                    | "enumerate" | "reversed" | "iter" => PythonExactValue::Sequence,
                    "int" | "float" | "bool" | "len" | "abs" | "round" | "sum" | "hash" | "id"
                    | "ord" | "pow" | "time.time" | "time.monotonic" | "time.perf_counter" => {
                        PythonExactValue::Number
                    }
                    "dict" | "json.loads" | "json.load" | "yaml.safe_load" => {
                        PythonExactValue::Data
                    }
                    _ => return None,
                })
            }
            // A literal key selects a plain value from plain data.
            Expr::Subscript(subscript)
                if next(&subscript.value) == Some(PythonExactValue::Data)
                    && matches!(
                        next(&subscript.slice),
                        Some(PythonExactValue::Text | PythonExactValue::Number)
                    ) =>
            {
                Some(PythonExactValue::Data)
            }
            _ => None,
        }
    }

    pub(super) fn exact_path_receiver(&self, expr: &Expr, depth: usize) -> bool {
        if depth > MAX_EXACT_VALUE_DEPTH {
            return false;
        }
        match expr {
            Expr::Name(name) => {
                self.modeled_values.get(name.id.as_str()) == Some(&PythonModeledValue::Path)
            }
            Expr::Call(call) => self
                .imports
                .resolve_callee(&call.func)
                .is_some_and(|name| matches!(name.as_str(), "pathlib.Path" | "pathlib.PosixPath")),
            _ => false,
        }
    }

    pub(super) fn safe_codec(&self, call: &ast::ExprCall) -> bool {
        call.args.iter().enumerate().all(|(i, arg)| {
            str_literal(arg).is_some_and(|s| {
                if i == 0 {
                    matches!(s.as_str(), "utf-8" | "utf8" | "ascii" | "latin-1")
                } else {
                    matches!(s.as_str(), "strict" | "ignore" | "replace")
                }
            })
        }) && call.keywords.iter().all(|kw| {
            str_literal(&kw.value).is_some_and(|s| match kw.arg.as_ref().map(|s| s.as_str()) {
                Some("encoding") => matches!(s.as_str(), "utf-8" | "utf8" | "ascii" | "latin-1"),
                Some("errors") => matches!(s.as_str(), "strict" | "ignore" | "replace"),
                _ => false,
            })
        })
    }

    pub(in crate::python) fn safe_python_method_result(
        &self,
        call: &ast::ExprCall,
        depth: usize,
    ) -> Option<PythonExactValue> {
        if depth > MAX_EXACT_VALUE_DEPTH {
            return None;
        }
        let Expr::Attribute(attr) = call.func.as_ref() else {
            return None;
        };
        if self.separator_join_resource(call).is_some() {
            return Some(PythonExactValue::Text);
        }
        let receiver = self.exact_value(&attr.value, depth + 1)?;
        if !matches!(receiver, PythonExactValue::Text | PythonExactValue::Bytes) {
            return None;
        }
        let same = |arg: &Expr| self.exact_value(arg, depth + 1) == Some(receiver);
        match attr.attr.as_str() {
            "strip" | "lstrip" | "rstrip"
                if python_call_signature_matches(call, 0, 1, &[]) && call.args.iter().all(same) =>
            {
                Some(receiver)
            }
            "replace"
                if python_call_signature_matches(call, 2, 3, &[])
                    && call.args[..2].iter().all(same)
                    && call.args.get(2).is_none_or(|a| {
                        self.exact_value(a, depth + 1) == Some(PythonExactValue::Number)
                    }) =>
            {
                Some(receiver)
            }
            "splitlines"
                if python_call_signature_matches(call, 0, 1, &["keepends"])
                    && call
                        .args
                        .iter()
                        .chain(call.keywords.iter().map(|kw| &kw.value))
                        .all(|a| {
                            self.exact_value(a, depth + 1) == Some(PythonExactValue::Number)
                        }) =>
            {
                Some(PythonExactValue::Sequence)
            }
            "decode"
                if receiver == PythonExactValue::Bytes
                    && python_call_signature_matches(call, 0, 2, &["encoding", "errors"])
                    && self.safe_codec(call) =>
            {
                Some(PythonExactValue::Text)
            }
            _ => None,
        }
    }

    pub(in crate::python) fn safe_python_method(&self, call: &ast::ExprCall) -> bool {
        self.safe_python_method_result(call, 0).is_some()
    }

    pub(in crate::python) fn python_operands_safe(&self, call: &ast::ExprCall) -> bool {
        call.args
            .iter()
            .chain(call.keywords.iter().map(|kw| &kw.value))
            .all(|arg| self.exact_value(arg, 0).is_some())
    }

    /// A quiet Python call needs exact callee, signature and operand evidence.
    pub(in crate::python) fn safe_python_call(&self, call: &ast::ExprCall) -> bool {
        self.safe_call_at(call, 0)
    }

    fn static_getattr_target(&self, call: &ast::ExprCall) -> Option<String> {
        if call.args.len() != 2
            || !call.keywords.is_empty()
            || self.imports.resolve_callee(&call.func).as_deref() != Some("getattr")
        {
            return None;
        }
        let target = self.imports.resolve_callee(&Expr::Call(call.clone()))?;
        matches!(
            target.as_str(),
            "os.remove"
                | "os.unlink"
                | "os.rmdir"
                | "os.mkdir"
                | "os.makedirs"
                | "os.rename"
                | "os.replace"
                | "os.chmod"
                | "os.chown"
                | "os.truncate"
        )
        .then_some(target)
    }

    fn safe_call_at(&self, call: &ast::ExprCall, depth: usize) -> bool {
        if depth > MAX_EXACT_VALUE_DEPTH {
            return false;
        }
        let Some(name) = self.imports.resolve_callee(&call.func) else {
            return false;
        };
        let name = name.strip_prefix("builtins.").unwrap_or(&name);
        let positional: &[&str] = match name {
            "re.compile" => &["pattern", "flags"],
            "re.search" | "re.match" | "re.fullmatch" => &["pattern", "string", "flags"],
            "logging.getLogger" => &["name"],
            _ => &[],
        };
        if call.keywords.iter().any(|kw| {
            kw.arg.as_ref().is_some_and(|key| {
                positional
                    .iter()
                    .take(call.args.len())
                    .any(|name| *name == key.as_str())
            })
        }) {
            return false;
        }
        let signature =
            |min, max, keywords: &[&str]| python_call_signature_matches(call, min, max, keywords);
        let value = |arg: &Expr| self.exact_value(arg, depth + 1);
        let safe = || {
            call.args
                .iter()
                .chain(call.keywords.iter().map(|kw| &kw.value))
                .all(|arg| value(arg).is_some())
        };
        let text = || {
            call.args.iter().all(|arg| {
                matches!(
                    value(arg),
                    Some(PythonExactValue::Text | PythonExactValue::Bytes)
                )
            })
        };
        match name {
            "print" => {
                signature(0, usize::MAX, &["sep", "end", "file", "flush"])
                    && (call
                        .keywords
                        .iter()
                        .any(|kw| kw.arg.as_deref() == Some("file"))
                        || self.imports.ordinary_stdout())
                    && call.args.iter().all(|arg| value(arg).is_some())
                    && call
                        .keywords
                        .iter()
                        .all(|kw| match kw.arg.as_ref().map(|n| n.as_str()) {
                            Some("file") => {
                                self.imports.resolve_callee(&kw.value).is_some_and(|name| {
                                    matches!(name.as_str(), "sys.stdout" | "sys.stderr")
                                })
                            }
                            Some("sep" | "end") => value(&kw.value) == Some(PythonExactValue::Text),
                            Some("flush") => value(&kw.value) == Some(PythonExactValue::Number),
                            _ => false,
                        })
            }
            "len" | "repr" | "hash" | "id" | "iter" | "reversed" | "any" | "all" | "abs"
            | "chr" | "ord" | "callable" => signature(1, 1, &[]) && safe(),
            "str" | "int" | "float" | "bool" | "list" | "set" | "frozenset" | "tuple" => {
                signature(0, 1, &[]) && safe()
            }
            "dict" => {
                call.args.len() <= 1
                    && !call.args.iter().any(|arg| matches!(arg, Expr::Starred(_)))
                    && call.keywords.iter().all(|keyword| keyword.arg.is_some())
                    && safe()
            }
            "getattr" => self.static_getattr_target(call).is_some(),
            "bytes" | "bytearray" => signature(0, 1, &[]) && safe(),
            "sorted" => signature(1, 1, &["reverse"]) && safe(),
            "enumerate" | "round" | "sum" | "format" | "next" => signature(1, 2, &[]) && safe(),
            "range" | "slice" => signature(1, 3, &[]) && safe(),
            "min" | "max" => signature(1, usize::MAX, &[]) && safe(),
            "zip" => signature(0, usize::MAX, &["strict"]) && safe(),
            "divmod" | "hasattr" => signature(2, 2, &[]) && safe(),
            "pow" => signature(2, 3, &[]) && safe(),
            "type" => signature(1, 1, &[]) && safe(),
            "object" => signature(0, 0, &[]),
            "isinstance" | "issubclass" => {
                signature(2, 2, &[])
                    && safe()
                    && value(&call.args[1]) == Some(PythonExactValue::BuiltinType)
            }
            "os.path.join" => signature(1, usize::MAX, &[]) && text(),
            "os.fspath" | "os.path.dirname" | "os.path.basename" | "os.path.split"
            | "os.path.splitext" | "os.path.normpath" | "os.path.abspath" | "os.path.isabs" => {
                signature(1, 1, &[]) && text()
            }
            "os.path.relpath" => signature(1, 2, &[]) && text(),
            "os.getcwd" | "os.getpid" | "os.getuid" | "os.geteuid" | "os.cpu_count"
            | "time.time" | "time.monotonic" | "time.perf_counter" => signature(0, 0, &[]),
            "json.dumps" => signature(1, 1, JSON_DUMPS_DATA_OPTIONS) && safe(),
            "json.loads" => signature(1, 1, &[]) && text(),
            // Parsing a file `open` reads in text mode does nothing else; the
            // read is the `open` call's own effect.
            "json.load" | "yaml.safe_load" => {
                signature(1, 1, &[])
                    && matches!(&call.args[0], Expr::Call(open)
                    if self.imports.resolve_callee(&open.func).as_deref() == Some("open")
                        && open.keywords.is_empty()
                        && match open.args.as_slice() {
                            [path] => value(path) == Some(PythonExactValue::Text),
                            [path, mode] => {
                                value(path) == Some(PythonExactValue::Text)
                                    && matches!(str_literal(mode).as_deref(), Some("r" | "rt"))
                            }
                            _ => false,
                        })
            }
            "re.compile" => {
                signature(1, 2, &["flags"])
                    && matches!(
                        call.args.first().and_then(value),
                        Some(PythonExactValue::Text | PythonExactValue::Bytes)
                    )
                    && safe()
            }
            "re.search" | "re.match" | "re.fullmatch" => {
                signature(2, 3, &["flags"])
                    && call.args[..2].iter().all(|arg| {
                        matches!(
                            value(arg),
                            Some(PythonExactValue::Text | PythonExactValue::Bytes)
                        )
                    })
                    && safe()
            }
            "re.escape" => signature(1, 1, &[]) && text(),
            "time.sleep" => signature(1, 1, &[]) && safe(),
            "time.strftime" => signature(1, 2, &[]) && safe(),
            "logging.getLogger" => signature(0, 1, &["name"]) && safe(),
            "argparse.ArgumentParser" => {
                signature(
                    0,
                    0,
                    &[
                        "prog",
                        "usage",
                        "description",
                        "epilog",
                        "prefix_chars",
                        "fromfile_prefix_chars",
                        "argument_default",
                        "conflict_handler",
                        "add_help",
                        "allow_abbrev",
                        "exit_on_error",
                    ],
                ) && safe()
            }
            "sys.path.append" => signature(1, 1, &[]) && text(),
            "sys.path.insert" => {
                signature(2, 2, &[])
                    && value(&call.args[0]) == Some(PythonExactValue::Number)
                    && value(&call.args[1]) == Some(PythonExactValue::Text)
            }
            "http.client.HTTPConnection"
            | "http.client.HTTPSConnection"
            | "httpx.Client"
            | "httpx.AsyncClient"
            | "requests.Session" => signature(0, 2, &[]) && safe(),
            "sys.exit" => signature(0, 1, &[]) && safe(),
            _ => false,
        }
    }
}
