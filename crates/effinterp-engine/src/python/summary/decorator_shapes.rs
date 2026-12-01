use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CalleeReference, Domain,
};
use rustpython_parser::ast::{self, Expr, Stmt};

use crate::module_summary::DecoratorShape;
use crate::python::PythonWalker;
use crate::python::ast_expressions::callee_written;
use crate::python::call_resolution::python_callee_reference;
use crate::python::definitions::PythonFunctionDef;

/// `@pytest.fixture` and `@pytest.mark.*` decide nothing about whether the
/// body runs. Pytest calls the function; the decorator does not hide it.
fn pytest_decorator(name: &str) -> bool {
    name == "pytest.fixture" || name == "pytest.mark" || name.starts_with("pytest.mark.")
}

impl PythonWalker<'_, '_> {
    /// The callable body is ungated when every applied decorator is transparent.
    pub(super) fn decorators_are_transparent(&self, name: &str) -> bool {
        self.decorator_gate(name).is_empty()
    }

    /// A decorator is transparent when it preserves calls to the wrapped body.
    pub(in crate::python) fn decorator_is_transparent(&self, decorator: &str) -> bool {
        let written = decorator.strip_suffix("()").unwrap_or(decorator);
        let resolved = self.imports.resolve_written(written);
        let imported = self.imports.canonical_import(written);
        let canonical = resolved.as_deref().unwrap_or(written);
        if matches!(
            canonical,
            "staticmethod"
                | "classmethod"
                | "property"
                | "contextlib.contextmanager"
                | "contextlib.asynccontextmanager"
        ) || written
            .rsplit_once('.')
            .is_some_and(|(_, member)| matches!(member, "setter" | "getter" | "deleter"))
            || resolved.as_deref().is_some_and(|canonical| {
                matches!(
                    canonical,
                    "click.command"
                        | "click.group"
                        | "click.option"
                        | "click.argument"
                        | "click.version_option"
                        | "click.pass_context"
                        | "functools.lru_cache"
                        | "mypy_extensions.mypyc_attr"
                        | "abc.abstractmethod"
                        | "functools.cache"
                        | "functools.cached_property"
                        | "typing.final"
                        | "typing.override"
                        | "typing_extensions.override"
                ) || canonical == "functools.wraps" && decorator.ends_with("()")
            })
            || self.framework_decorators.contains(decorator)
            || pytest_decorator(written)
            || resolved.as_deref().is_some_and(pytest_decorator)
            || imported.as_deref().is_some_and(pytest_decorator)
        {
            return true;
        }
        let required = if decorator.ends_with("()") {
            DecoratorShape::IdentityFactory
        } else {
            DecoratorShape::Identity
        };
        self.decorator_shape(written) == required
    }

    /// Record decorators whose replacements may decide whether the body runs.
    pub(super) fn decorator_gate(&self, name: &str) -> Vec<CalleeReference> {
        self.defs
            .iter()
            .find(|def| def.name == name)
            .into_iter()
            .flat_map(|def| &def.decorators)
            .filter(|decorator| !self.decorator_is_transparent(decorator))
            .map(|decorator| {
                let written = decorator.strip_suffix("()").unwrap_or(decorator);
                let canonical = self.imports.resolve_import_written(written);
                let mut reference = canonical
                    .as_deref()
                    .and_then(python_callee_reference)
                    .unwrap_or_else(|| CalleeReference {
                        module: String::new(),
                        symbol: written.to_string(),
                    });
                if decorator.ends_with("()") {
                    reference.symbol.push_str("()");
                }
                reference
            })
            .collect()
    }

    /// Return one unresolved boundary per decorator in the callable's gate.
    pub(super) fn decorator_boundaries(&self, name: &str) -> Vec<Boundary> {
        self.decorator_gate(name)
            .into_iter()
            .map(|callee| {
                let written = if callee.module.is_empty() {
                    callee.symbol.clone()
                } else {
                    format!("{}.{}", callee.module, callee.symbol)
                };
                Boundary {
                    reason: BoundaryReason::UNRESOLVED_DECORATOR,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: Some(callee),
                    domains: crate::external::ALL_DOMAINS
                        .iter()
                        .map(|domain| Domain::new(*domain))
                        .collect(),
                    provenance: Vec::new(),
                    limit: None,
                    detail: Some(format!("decorator {written} on {name}")),
                }
            })
            .collect()
    }

    /// Prove the decorator shape from a synchronous, undecorated definition.
    pub(super) fn decorator_shape(&self, name: &str) -> DecoratorShape {
        let Some(def) = self.defs.iter().find(|def| def.name == name) else {
            return DecoratorShape::Opaque;
        };
        // Decorated decorator definitions cannot export proof about their replacement.
        if def.is_async || !def.decorators.is_empty() {
            return DecoratorShape::Opaque;
        }
        if self.identity_decorator(def) {
            DecoratorShape::Identity
        } else if self
            .returned_decorator_function(def)
            .is_some_and(|(inner, _, _)| {
                !inner.is_async && inner.decorators.is_empty() && self.identity_decorator(inner)
            })
        {
            DecoratorShape::IdentityFactory
        } else {
            DecoratorShape::Opaque
        }
    }

    /// Find the nested function a decorator directly returns. Defaults and annotations
    /// rule out a match.
    pub(in crate::python) fn returned_decorator_function<'a>(
        &'a self,
        def: &'a PythonFunctionDef,
    ) -> Option<(&'a PythonFunctionDef, &'a ast::Arguments, &'a [Expr])> {
        let body: Vec<_> = def
            .body
            .iter()
            .filter(|stmt| !decorator_docstring(stmt))
            .collect();
        let [definition, Stmt::Return(ret)] = body.as_slice() else {
            return None;
        };
        let (local, args, decorators, returns) = match definition {
            Stmt::FunctionDef(inner) => (
                inner.name.as_str(),
                inner.args.as_ref(),
                inner.decorator_list.as_slice(),
                &inner.returns,
            ),
            Stmt::AsyncFunctionDef(inner) => (
                inner.name.as_str(),
                inner.args.as_ref(),
                inner.decorator_list.as_slice(),
                &inner.returns,
            ),
            _ => return None,
        };
        // Defaults and annotations execute when a wrapper is constructed.
        if returns.is_some()
            || args
                .posonlyargs
                .iter()
                .chain(&args.args)
                .chain(&args.kwonlyargs)
                .any(|arg| arg.default.is_some() || arg.def.annotation.is_some())
            || args
                .vararg
                .as_ref()
                .is_some_and(|arg| arg.annotation.is_some())
            || args
                .kwarg
                .as_ref()
                .is_some_and(|arg| arg.annotation.is_some())
        {
            return None;
        }
        if !matches!(ret.value.as_deref(), Some(Expr::Name(name)) if name.id.as_str() == local) {
            return None;
        }
        self.defs
            .iter()
            .find(|inner| inner.parent.as_deref() == Some(&def.name) && inner.local_name == local)
            .map(|inner| (inner, args, decorators))
    }

    fn identity_decorator(&self, def: &PythonFunctionDef) -> bool {
        let Some(parameter) = def.params.first() else {
            return false;
        };
        let body: Vec<_> = def
            .body
            .iter()
            .filter(|stmt| !decorator_docstring(stmt))
            .collect();
        if matches!(body.as_slice(), [Stmt::Return(ret)]
            if matches!(ret.value.as_deref(), Some(Expr::Name(name)) if name.id.as_str() == parameter))
        {
            return true;
        }
        self.returned_decorator_function(def).is_some_and(|(inner, args, decorators)| {
            decorators.iter().all(|decorator| {
                let Expr::Call(call) = decorator else { return false; };
                callee_written(&call.func).and_then(|name| self.imports.resolve_written(&name)).as_deref() == Some("functools.wraps")
                    && call.keywords.is_empty()
                    && matches!(call.args.as_slice(), [Expr::Name(name)] if name.id.as_str() == parameter)
            }) && pure_forwarding_body(&inner.body, parameter, args)
        })
    }
}

// Only inert docstrings may accompany a proven decorator shape.
fn decorator_docstring(stmt: &Stmt) -> bool {
    matches!(stmt, Stmt::Expr(expr) if matches!(expr.value.as_ref(),
        Expr::Constant(value) if matches!(value.value, ast::Constant::Str(_))))
}

fn pure_forwarding_body(body: &[Stmt], parameter: &str, args: &ast::Arguments) -> bool {
    fn forwarding(expr: &Expr, parameter: &str, args: &ast::Arguments) -> bool {
        let expr = if let Expr::Await(expr) = expr {
            expr.value.as_ref()
        } else {
            expr
        };
        let Expr::Call(call) = expr else {
            return false;
        };
        if !matches!(call.func.as_ref(), Expr::Name(name) if name.id.as_str() == parameter) {
            return false;
        }
        let positional: Vec<_> = args.posonlyargs.iter().chain(&args.args).collect();
        if call.args.len() != positional.len() + usize::from(args.vararg.is_some())
            || call.keywords.len() != args.kwonlyargs.len() + usize::from(args.kwarg.is_some())
        {
            return false;
        }
        let named = |expr: &Expr, expected: &str| {
            matches!(expr, Expr::Name(name)
            if name.id.as_str() == expected && expected != parameter)
        };
        call.args
            .iter()
            .zip(&positional)
            .all(|(value, arg)| named(value, arg.def.arg.as_str()))
            && args.vararg.as_ref().is_none_or(|arg| {
                matches!(call.args.last(),
                Some(Expr::Starred(value)) if named(&value.value, arg.arg.as_str()))
            })
            && call
                .keywords
                .iter()
                .zip(&args.kwonlyargs)
                .all(|(value, arg)| {
                    value.arg.as_ref() == Some(&arg.def.arg)
                        && named(&value.value, arg.def.arg.as_str())
                })
            && args.kwarg.as_ref().is_none_or(|arg| {
                call.keywords.last().is_some_and(|value| {
                    value.arg.is_none() && named(&value.value, arg.arg.as_str())
                })
            })
    }
    let body: Vec<_> = body
        .iter()
        .filter(|stmt| !decorator_docstring(stmt))
        .collect();
    match body.as_slice() {
        [Stmt::Return(ret)] => ret
            .value
            .as_deref()
            .is_some_and(|expr| forwarding(expr, parameter, args)),
        [Stmt::Expr(expr)] => forwarding(&expr.value, parameter, args),
        _ => false,
    }
}
