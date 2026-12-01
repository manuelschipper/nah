//! Values and context managers whose behavior the Python walker can track.

use effinterp_proto::ResourceExpr;
use rustpython_parser::ast::{Constant, Expr};

use super::safe_calls::PythonExactValue;
use super::{PythonWalker, python_call_signature_matches};
use crate::python::ipython::ipython_flatten_literal;
use crate::python::literal_values::sequence_expr_elements;
use crate::python::resolve::{self, str_literal};
use crate::summary::substitute_resource_expr;
use crate::value::unresolved_resource;

#[derive(Clone, PartialEq, Eq)]
pub(in crate::python) enum PythonModeledValue {
    Text,
    FileText(std::rc::Rc<crate::python::text_file_edits::FileText>),
    Bytes,
    KnownBytes(std::rc::Rc<Vec<u8>>),
    MemoryTar(crate::python::memory_tar::MemoryTarValue),
    TarFile(ResourceExpr),
    TarWriter(ResourceExpr),
    Path,
    FileContext,
    HttpResponse,
    EntryPoints,
    Number,
    BuiltinData,
    CallBinding(crate::python::call_arguments::CallBinding),
    Request {
        url: ResourceExpr,
        upload: bool,
    },
    Temporary {
        resource: ResourceExpr,
        kind: String,
    },
}

impl PythonWalker<'_, '_> {
    /// A modeled value carries only the shape or resource established at this expression.
    pub(in crate::python) fn modeled_value(&self, expr: &Expr) -> Option<PythonModeledValue> {
        if let Some(value) = self.call_binding_value(expr, false) {
            return Some(PythonModeledValue::CallBinding(value));
        }
        if let Some(value) = self.memory_tar_value(expr, 0) {
            return Some(PythonModeledValue::MemoryTar(value));
        }
        if let Some(value @ (PythonModeledValue::TarFile(_) | PythonModeledValue::TarWriter(_))) =
            self.file_tar_receiver(expr)
        {
            return Some(value);
        }
        if let Expr::Constant(c) = expr {
            return match &c.value {
                Constant::Bytes(_) => Some(
                    self.memory_bytes(expr)
                        .map(PythonModeledValue::KnownBytes)
                        .unwrap_or(PythonModeledValue::Bytes),
                ),
                Constant::Int(_) | Constant::Float(_) | Constant::Bool(_) => {
                    Some(PythonModeledValue::Number)
                }
                _ => None,
            };
        }
        if let Expr::Name(name) = expr {
            return self.modeled_values.get(name.id.as_str()).cloned();
        }
        let Expr::Call(call) = expr else {
            return self.exact_value(expr, 0).and_then(|value| {
                matches!(value, PythonExactValue::Data | PythonExactValue::Sequence)
                    .then_some(PythonModeledValue::BuiltinData)
            });
        };
        if let Some(bytes) = self.decoded_literal_bytes(call) {
            return Some(PythonModeledValue::KnownBytes(std::rc::Rc::new(bytes)));
        }
        if let Some(name) = self.imports.resolve_callee(&call.func) {
            if matches!(name.as_str(), "open" | "io.open") {
                return Some(PythonModeledValue::FileContext);
            }
            if name == "importlib.metadata.entry_points" {
                return Some(PythonModeledValue::EntryPoints);
            }
            if name == "urllib.request.urlopen" {
                return Some(PythonModeledValue::HttpResponse);
            }
            if matches!(name.as_str(), "pathlib.Path" | "pathlib.PosixPath") {
                return Some(PythonModeledValue::Path);
            }
            if name == "urllib.request.Request" {
                return self.modeled_http_request(call);
            }
            if matches!(
                name.as_str(),
                "tempfile.mkdtemp"
                    | "tempfile.mkstemp"
                    | "tempfile.TemporaryDirectory"
                    | "tempfile.NamedTemporaryFile"
            ) {
                let resource = self.temporary_resource(call, &name)?;
                return Some(PythonModeledValue::Temporary {
                    resource,
                    kind: name,
                });
            }
        }
        match self.exact_value(expr, 0)? {
            PythonExactValue::Text => Some(PythonModeledValue::Text),
            PythonExactValue::Bytes => Some(PythonModeledValue::Bytes),
            PythonExactValue::Number => Some(PythonModeledValue::Number),
            PythonExactValue::Data | PythonExactValue::Sequence => {
                Some(PythonModeledValue::BuiltinData)
            }
            _ => None,
        }
    }

    /// The string `expr` evaluates to, when every part of it is known: a
    /// literal, an f-string or `+` concatenation whose parts lower to
    /// literals as path lowering does, or a name bound to one of those.
    pub(in crate::python) fn known_string(&self, expr: &Expr) -> Option<String> {
        if let Some(value) = str_literal(expr) {
            return Some(value);
        }
        let resource = match self.lowered_concatenation(expr) {
            Some(resource) => resource,
            None => {
                let Expr::Name(name) = expr else {
                    return None;
                };
                if self.widened_vars.contains(name.id.as_str()) {
                    return None;
                }
                self.var_scope.get(name.id.as_str())?.clone()
            }
        };
        // Names inside the concatenation lower to parameters; bind the ones
        // this scope knows. Any part still symbolic leaves no known string.
        ipython_flatten_literal(&substitute_resource_expr(&resource, &self.var_scope))
    }

    pub(in crate::python) fn modeled_path(&self, expr: &Expr) -> Option<ResourceExpr> {
        if let Expr::Name(name) = expr
            && matches!(self.modeled_values.get(name.id.as_str()), Some(PythonModeledValue::Temporary { kind, .. }) if kind != "tempfile.mkdtemp")
        {
            return Some(unresolved_resource("filesystem"));
        }
        if let Expr::Call(call) = expr {
            if let Some(resource) = self.separator_join_resource(call) {
                return Some(resource);
            }
            let name = self.imports.resolve_callee(&call.func)?;
            if name == "os.path.realpath" && python_call_signature_matches(call, 1, 1, &[]) {
                let path = &call.args[0];
                let spelling = if let Expr::Call(expand) = path
                    && self.imports.resolve_callee(&expand.func).as_deref()
                        == Some("os.path.expanduser")
                    && python_call_signature_matches(expand, 1, 1, &[])
                {
                    self.known_string(&expand.args[0])?
                } else {
                    self.known_string(path)?
                };
                // A lexical parent may select a different directory after a link.
                if spelling.split('/').any(|part| part == "..") {
                    return None;
                }
                return Some(ResourceExpr::Property {
                    base: Box::new(self.resolve_fs(path)),
                    name: "realpath".into(),
                });
            }
            if matches!(name.as_str(), "os.path.expanduser" | "os.path.expandvars")
                && python_call_signature_matches(call, 1, 1, &[])
            {
                let raw = match &call.args[0] {
                    Expr::Name(name) => match self.var_scope.get(name.id.as_str())? {
                        ResourceExpr::Literal { value } => value.clone(),
                        _ => return None,
                    },
                    arg => str_literal(arg)?,
                };
                return if name == "os.path.expanduser" {
                    Some(resolve::expanduser_resource(ResourceExpr::Literal {
                        value: raw,
                    }))
                } else {
                    resolve::expandvars_resource(&raw)
                };
            }
            if name == "tempfile.mkdtemp" {
                return self.temporary_resource(call, &name);
            }
        }
        self.modeled_temporary_path(expr)
    }

    pub(super) fn separator_join_resource(
        &self,
        call: &rustpython_parser::ast::ExprCall,
    ) -> Option<ResourceExpr> {
        let Expr::Attribute(method) = call.func.as_ref() else {
            return None;
        };
        let [items] = call.args.as_slice() else {
            return None;
        };
        if method.attr.as_str() != "join" || !call.keywords.is_empty() {
            return None;
        }
        let separator = if self.imports.resolve_callee(&method.value).as_deref() == Some("os.sep") {
            match self.builder.path_platform() {
                effinterp_proto::PathPlatform::Posix => "/".into(),
                effinterp_proto::PathPlatform::Windows => "\\".into(),
            }
        } else {
            self.known_string(&method.value)?
        };
        let items = sequence_expr_elements(items)?;
        if items.len() > self.nest.limits.value_limits().max_cardinality {
            return None;
        }
        // A leading empty literal keeps `str.join` a text concatenation
        // when individual strings bind later, rather than a path join.
        let mut parts = vec![ResourceExpr::Literal {
            value: String::new(),
        }];
        let mut bytes = separator
            .len()
            .saturating_mul(items.len().saturating_sub(1)) as u64;
        for (index, item) in items.iter().enumerate() {
            let value = match self.known_string(item) {
                Some(value) => ResourceExpr::Literal { value },
                None => {
                    let ResourceExpr::Join { mut parts } =
                        resolve::concatenated_part_resource(item, &self.imports, None)?
                    else {
                        return None;
                    };
                    if parts.len() != 1 || self.path_expression_uses_widened_binding(item) {
                        return None;
                    }
                    let value = substitute_resource_expr(&parts.pop()?, &self.var_scope);
                    if self.concatenation_uses_unbounded_binding(item)
                        || !(matches!(value, ResourceExpr::Environment { .. })
                            || matches!(&value, ResourceExpr::Property { name, .. }
                                if name == crate::value::HOME_DIRECTORY_PROPERTY))
                    {
                        return None;
                    }
                    value
                }
            };
            bytes = bytes.saturating_add(crate::limits::resource_bytes(&value));
            if bytes > self.nest.limits.max_source_bytes {
                return None;
            }
            if index != 0 {
                parts.push(ResourceExpr::Literal {
                    value: separator.clone(),
                });
            }
            parts.push(value);
        }
        let resource = ResourceExpr::Join { parts };
        Some(match ipython_flatten_literal(&resource) {
            Some(value) => ResourceExpr::Literal { value },
            None => resource,
        })
    }

    pub(in crate::python) fn modeled_context(&self, expr: &Expr) -> bool {
        if matches!(
            self.modeled_value(expr),
            Some(PythonModeledValue::FileContext | PythonModeledValue::HttpResponse)
        ) {
            return true;
        }
        let Expr::Call(call) = expr else {
            return false;
        };
        if let Expr::Attribute(attr) = call.func.as_ref() {
            return attr.attr.as_str() == "open" && self.exact_path_receiver(&attr.value, 0);
        }
        false
    }
}
