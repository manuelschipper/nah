//! The one decision of whether a Python call can change logging state: the
//! root level and handlers, the disable threshold, and a named logger's level
//! and handlers. It is a deny list. A call leaves that state alone unless it
//! can reach
//!
//! 1. a mutator of the `logging` or `logging.config` module, called directly
//!    or through a logger or handler;
//! 2. code the source defines whose summary, taken transitively, reaches 1,
//!    2b or 3, including code that a builtin or library call runs back
//!    (dunder hooks, callbacks, lambdas, decorated definitions);
//!
//!    2b. code the model cannot see: a module that is neither the source nor
//!    the standard library, or a callable whose identity the source does not
//!    fix;
//! 3. dynamic execution or loading, or attribute dispatch on a name the
//!    source does not fix.
//!
//! Builtins, the methods of builtin types and every other standard-library
//! call run only what their operands carry back to them, so they reach
//! logging state only through code that rule 2 already finds. Operators,
//! subscripts, formats, iteration and context managers run operand hooks the
//! same way (`logging_protocol_use`). A summary leaves what its operands carry
//! to its caller (`uses_operand_dispatch`), which knows what ran before.

use std::collections::HashSet;
use std::rc::Rc;

use rustpython_parser::ast::{self, Expr, Ranged, Stmt};

use super::{PythonWalker, Value, is_logging_object};
use crate::external::is_python_stdlib;
use crate::python::ast_expressions::child_exprs;
use crate::python::model::MAX_EXACT_VALUE_DEPTH;
use crate::python::name_bindings::bound_body_names;
use crate::python::resolve::{PythonImportNames, is_builtin, str_literal};
use crate::python::summary_capture::free_origin_parts;

/// The module functions of `logging` that change its configuration.
const LOGGING_MUTATORS: &[&str] = &[
    "basicConfig",
    "disable",
    "addLevelName",
    "setLoggerClass",
    "setLogRecordFactory",
    "captureWarnings",
    "shutdown",
];

/// Logger and handler methods that change a level or a handler list. A call
/// of one of these on an object the model cannot identify may be one.
const LOGGER_MUTATORS: &[&str] = &["setLevel", "addHandler", "removeHandler"];

/// Methods Python runs when it builds an instance of the class.
const CONSTRUCTORS: &[&str] = &["__new__", "__init__", "__post_init__", "__setattr__"];

/// Whether a resolved callable executes or loads code it was not written with.
fn dynamic(name: &str) -> bool {
    let root = name.split('.').next().unwrap_or_default();
    matches!(
        root,
        "importlib"
            | "runpy"
            | "imp"
            | "pkgutil"
            | "zipimport"
            | "code"
            | "codeop"
            | "ctypes"
            | "pickle"
            | "shelve"
            | "marshal"
            | "pdb"
    ) || matches!(
        name,
        "exec"
            | "eval"
            | "compile"
            | "__import__"
            | "breakpoint"
            | "builtins.exec"
            | "builtins.eval"
            | "builtins.compile"
            | "builtins.__import__"
            | "types.FunctionType"
            | "types.CodeType"
            | "operator.methodcaller"
            | "operator.attrgetter"
            | "sys.settrace"
            | "sys.setprofile"
            | "threading.settrace"
            | "threading.setprofile"
    ) || name.starts_with("unittest.mock.patch")
}

/// Whether a resolved callable is one of rule 1's logging mutators. Deeper
/// paths reach a logger or handler (`logging.root.handlers.clear`), except a
/// handler class of `logging.handlers`.
fn logging_mutator(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("logging") else {
        return false;
    };
    let parts: Vec<_> = match rest.strip_prefix('.') {
        Some(rest) => rest.split('.').collect(),
        None if rest.is_empty() => return true,
        None => return false,
    };
    match parts.as_slice() {
        [function] => LOGGING_MUTATORS.contains(function) || function.starts_with('_'),
        ["handlers", class] => class.starts_with('_'),
        _ => true,
    }
}

/// Whether a resolved callable belongs to code the model cannot see (2b) or
/// loads code dynamically (3).
fn unseen_callee(name: &str) -> bool {
    let name = name.strip_prefix("builtins.").unwrap_or(name);
    if dynamic(name) {
        return true;
    }
    let root = name.split('.').next().unwrap_or_default();
    !is_python_stdlib(root) && !builtin_name(root)
}

/// A standard-library module whose attributes a computed name can select
/// without reaching logging or dynamic code.
fn fixed_module(name: &str) -> bool {
    let root = name.split('.').next().unwrap_or_default();
    is_python_stdlib(root) && !dynamic(root) && !matches!(root, "logging" | "builtins" | "sys")
}

fn builtin_name(name: &str) -> bool {
    is_builtin(name)
        || matches!(
            name,
            "aiter"
                | "anext"
                | "ascii"
                | "bin"
                | "breakpoint"
                | "classmethod"
                | "complex"
                | "delattr"
                | "dir"
                | "globals"
                | "help"
                | "hex"
                | "input"
                | "locals"
                | "memoryview"
                | "oct"
                | "property"
                | "setattr"
                | "staticmethod"
                | "vars"
        )
}

fn dunder(name: &str) -> bool {
    name.len() > 4 && name.starts_with("__") && name.ends_with("__")
}

/// What the source lets run other than through a direct call, so that a
/// builtin or library call may run it back.
#[derive(Default)]
pub(super) struct LoggingEscapes {
    /// Names read as values (`key=second`, `return inner`), not called.
    names: HashSet<String>,
    /// Attributes read as values (`target=self.run`), not called.
    attributes: HashSet<String>,
    /// Names a lambda body reads or calls.
    lambda_names: HashSet<String>,
    /// A lambda body names logging, a logger mutator, or unseen code.
    lambda_reaches: bool,
    /// The source looks callables up by name at run time (`globals()`,
    /// `sys.modules`, `__dict__`), so any of them may run anywhere.
    runtime_lookup: bool,
}

/// A node still to visit while filling [`LoggingEscapes`]. `called` marks a
/// direct callee; `lambda` marks a node inside a lambda body.
enum EscapeWork<'a> {
    Stmt(&'a Stmt),
    Expr {
        expr: &'a Expr,
        called: bool,
        lambda: bool,
    },
}

/// Read the whole module once, with an explicit stack so that deep nesting
/// cannot exhaust the thread's stack.
fn scan_escapes(imports: &PythonImportNames, body: &[Stmt]) -> LoggingEscapes {
    let mut escapes = LoggingEscapes::default();
    let mut work: Vec<_> = body.iter().rev().map(EscapeWork::Stmt).collect();
    let expr = |expr, lambda| EscapeWork::Expr {
        expr,
        called: false,
        lambda,
    };
    while let Some(item) = work.pop() {
        let (expr_node, called, lambda) = match item {
            EscapeWork::Stmt(stmt) => {
                push_stmt_children(stmt, &mut work);
                continue;
            }
            EscapeWork::Expr {
                expr,
                called,
                lambda,
            } => (expr, called, lambda),
        };
        // A lambda can run anywhere, so what its body calls escapes with it.
        let called = called && !lambda;
        let resolved = imports.resolve_callee(expr_node);
        if lambda
            && let Some(name) = &resolved
            && (name == "logging" || logging_mutator(name) || unseen_callee(name))
        {
            escapes.lambda_reaches = true;
        }
        let mut children: Vec<EscapeWork> = Vec::new();
        match expr_node {
            Expr::Call(call) => {
                if let Expr::Name(name) = call.func.as_ref()
                    && (matches!(name.id.as_str(), "globals" | "locals")
                        || (name.id.as_str() == "vars" && call.args.is_empty()))
                {
                    escapes.runtime_lookup = true;
                }
                children.push(EscapeWork::Expr {
                    expr: &call.func,
                    called: true,
                    lambda,
                });
                children.extend(call.args.iter().map(|arg| expr(arg, lambda)));
                children.extend(call.keywords.iter().map(|kw| expr(&kw.value, lambda)));
            }
            Expr::Name(name) => {
                if matches!(name.ctx, ast::ExprContext::Load) {
                    if !called {
                        escapes.names.insert(name.id.to_string());
                    }
                    if lambda {
                        escapes.lambda_names.insert(name.id.to_string());
                    }
                }
            }
            Expr::Attribute(attr) => {
                if !called {
                    escapes.attributes.insert(attr.attr.to_string());
                }
                escapes.runtime_lookup |=
                    attr.attr.as_str() == "__dict__" || resolved.as_deref() == Some("sys.modules");
                escapes.lambda_reaches |= lambda && LOGGER_MUTATORS.contains(&attr.attr.as_str());
                children.push(expr(&attr.value, lambda));
            }
            Expr::Lambda(function) => {
                children
                    .extend(argument_defaults(&function.args).map(|default| expr(default, lambda)));
                children.push(expr(&function.body, true));
            }
            Expr::Subscript(subscript) => {
                children.push(expr(&subscript.value, lambda));
                children.push(expr(&subscript.slice, lambda));
            }
            Expr::NamedExpr(named) => {
                children.push(expr(&named.target, lambda));
                children.push(expr(&named.value, lambda));
            }
            Expr::FormattedValue(value) => {
                children.push(expr(&value.value, lambda));
                children.extend(value.format_spec.iter().map(|spec| expr(spec, lambda)));
            }
            Expr::Slice(slice) => children.extend(
                [&slice.lower, &slice.upper, &slice.step]
                    .into_iter()
                    .flatten()
                    .map(|part| expr(part, lambda)),
            ),
            Expr::ListComp(_) | Expr::SetComp(_) | Expr::GeneratorExp(_) | Expr::DictComp(_) => {
                let (elements, generators): (Vec<&Expr>, &[ast::Comprehension]) = match expr_node {
                    Expr::ListComp(c) => (vec![&c.elt], &c.generators),
                    Expr::SetComp(c) => (vec![&c.elt], &c.generators),
                    Expr::GeneratorExp(c) => (vec![&c.elt], &c.generators),
                    Expr::DictComp(c) => (vec![&c.key, &c.value], &c.generators),
                    _ => unreachable!(),
                };
                children.extend(elements.into_iter().map(|element| expr(element, lambda)));
                for generator in generators {
                    children.push(expr(&generator.target, lambda));
                    children.push(expr(&generator.iter, lambda));
                    children.extend(generator.ifs.iter().map(|test| expr(test, lambda)));
                }
            }
            other => children.extend(
                child_exprs(other)
                    .into_iter()
                    .map(|child| expr(child, lambda)),
            ),
        }
        work.extend(children.into_iter().rev());
    }
    escapes
}

fn argument_defaults(arguments: &ast::Arguments) -> impl Iterator<Item = &Expr> {
    arguments
        .posonlyargs
        .iter()
        .chain(&arguments.args)
        .chain(&arguments.kwonlyargs)
        .filter_map(|arg| arg.default.as_deref())
}

fn push_stmt_children<'a>(stmt: &'a Stmt, work: &mut Vec<EscapeWork<'a>>) {
    let mut exprs: Vec<&'a Expr> = Vec::new();
    let mut bodies: Vec<&'a [Stmt]> = Vec::new();
    let mut decorators: &'a [Expr] = &[];
    match stmt {
        Stmt::FunctionDef(def) => {
            decorators = &def.decorator_list;
            exprs.extend(argument_defaults(&def.args));
            bodies.push(&def.body);
        }
        Stmt::AsyncFunctionDef(def) => {
            decorators = &def.decorator_list;
            exprs.extend(argument_defaults(&def.args));
            bodies.push(&def.body);
        }
        Stmt::ClassDef(class) => {
            decorators = &class.decorator_list;
            exprs.extend(&class.bases);
            exprs.extend(class.keywords.iter().map(|keyword| &keyword.value));
            bodies.push(&class.body);
        }
        Stmt::Return(ret) => exprs.extend(ret.value.as_deref()),
        Stmt::Delete(delete) => exprs.extend(&delete.targets),
        Stmt::Assign(assign) => {
            exprs.extend(&assign.targets);
            exprs.push(&assign.value);
        }
        Stmt::TypeAlias(alias) => exprs.push(&alias.value),
        Stmt::AugAssign(assign) => exprs.extend([&*assign.target, &*assign.value]),
        Stmt::AnnAssign(assign) => {
            exprs.push(&assign.target);
            exprs.extend(assign.value.as_deref());
        }
        Stmt::For(repeat) => {
            exprs.extend([&*repeat.target, &*repeat.iter]);
            bodies.extend([repeat.body.as_slice(), &repeat.orelse]);
        }
        Stmt::AsyncFor(repeat) => {
            exprs.extend([&*repeat.target, &*repeat.iter]);
            bodies.extend([repeat.body.as_slice(), &repeat.orelse]);
        }
        Stmt::While(repeat) => {
            exprs.push(&repeat.test);
            bodies.extend([repeat.body.as_slice(), &repeat.orelse]);
        }
        Stmt::If(branch) => {
            exprs.push(&branch.test);
            bodies.extend([branch.body.as_slice(), &branch.orelse]);
        }
        Stmt::With(with) => {
            for item in &with.items {
                exprs.push(&item.context_expr);
                exprs.extend(item.optional_vars.as_deref());
            }
            bodies.push(&with.body);
        }
        Stmt::AsyncWith(with) => {
            for item in &with.items {
                exprs.push(&item.context_expr);
                exprs.extend(item.optional_vars.as_deref());
            }
            bodies.push(&with.body);
        }
        Stmt::Match(matched) => {
            exprs.push(&matched.subject);
            for case in &matched.cases {
                exprs.extend(case.guard.as_deref());
                bodies.push(&case.body);
            }
        }
        Stmt::Raise(raise) => exprs.extend(raise.exc.iter().chain(&raise.cause).map(|e| &**e)),
        Stmt::Try(attempt) => {
            bodies.push(&attempt.body);
            for ast::ExceptHandler::ExceptHandler(handler) in &attempt.handlers {
                exprs.extend(handler.type_.as_deref());
                bodies.push(&handler.body);
            }
            bodies.extend([attempt.orelse.as_slice(), &attempt.finalbody]);
        }
        Stmt::TryStar(attempt) => {
            bodies.push(&attempt.body);
            for ast::ExceptHandler::ExceptHandler(handler) in &attempt.handlers {
                exprs.extend(handler.type_.as_deref());
                bodies.push(&handler.body);
            }
            bodies.extend([attempt.orelse.as_slice(), &attempt.finalbody]);
        }
        Stmt::Assert(assert) => {
            exprs.push(&assert.test);
            exprs.extend(assert.msg.as_deref());
        }
        Stmt::Expr(statement) => exprs.push(&statement.value),
        _ => {}
    }
    let mut children: Vec<EscapeWork<'a>> = Vec::new();
    // A decorator is called with the definition, whose own escape is
    // decided from its decorators.
    for decorator in decorators {
        children.push(EscapeWork::Expr {
            expr: decorator,
            called: !matches!(decorator, Expr::Call(_)),
            lambda: false,
        });
    }
    children.extend(exprs.into_iter().map(|expr| EscapeWork::Expr {
        expr,
        called: false,
        lambda: false,
    }));
    for body in bodies {
        children.extend(body.iter().map(EscapeWork::Stmt));
    }
    work.extend(children.into_iter().rev());
}

impl PythonWalker<'_, '_> {
    pub(super) fn dispatch_reaches_logging(
        &mut self,
        name: Option<&str>,
        call: &ast::ExprCall,
        source_call: bool,
        unmodeled: bool,
    ) -> bool {
        // Explicit source calls already replay the effects of their bodies.
        if source_call {
            return false;
        }
        // A rewritten namespace leaves no name the model can trust.
        if self.imports.namespace_mutated {
            return true;
        }
        let target = name.or_else(|| self.logging_builtin(&call.func));
        let mut receiver = None;
        let mut methods = Vec::new();
        let mut owner = None;
        let mut unfixed_callee = false;
        if let Some(target) = target {
            if logging_mutator(target) {
                return true;
            }
            if unseen_callee(target) {
                self.logging.unseen_code = true;
                return true;
            }
            let builtin = target.strip_prefix("builtins.").unwrap_or(target);
            if matches!(builtin, "getattr" | "hasattr" | "setattr" | "delattr") {
                receiver = call.args.first();
                match call.args.get(1).and_then(str_literal) {
                    Some(attribute) => methods.push(attribute),
                    None if receiver.is_some_and(|receiver| {
                        self.exact_value(receiver, 0).is_some()
                            || self
                                .imports
                                .resolve_callee(receiver)
                                .is_some_and(|module| fixed_module(&module))
                    }) => {}
                    None => {
                        self.logging.unseen_code = true;
                        return true;
                    }
                }
            }
        } else if let Expr::Attribute(method) = call.func.as_ref() {
            if !unmodeled {
                return false;
            }
            receiver = Some(method.value.as_ref());
            let attribute = method.attr.as_str();
            if (LOGGER_MUTATORS.contains(&attribute)
                || matches!(method.value.as_ref(), Expr::Attribute(handlers) if handlers.attr.as_str() == "handlers"))
                && !self.logging_dispatch_operand(&method.value, 0)
            {
                return true;
            }
            methods.push(attribute.to_owned());
        } else if let Some(Value::Class { name, .. }) = self.logging_value(&call.func) {
            methods.extend(CONSTRUCTORS.iter().map(|method| (*method).to_owned()));
            owner = Some(name);
        } else if unmodeled {
            // A name the source never binds can only come from outside it.
            if let Expr::Name(callee) = call.func.as_ref()
                && !self.source_binds(callee.id.as_str())
            {
                self.logging.unseen_code = true;
                return true;
            }
            unfixed_callee = true;
        } else {
            return false;
        }

        if self.named_methods_reach(&methods, owner.as_deref()) {
            return true;
        }
        let operands: Vec<&Expr> = receiver
            .into_iter()
            .chain(&call.args)
            .chain(call.keywords.iter().map(|keyword| &keyword.value))
            .collect();
        if operands
            .iter()
            .any(|operand| self.references_unseen_code(operand))
        {
            self.logging.unseen_code = true;
            return true;
        }
        if (unfixed_callee || self.opaque_logging_operands(&operands))
            && self.hidden_logging_reach()
        {
            return true;
        }
        let builtin_result = target.is_some_and(|target| {
            let name = target.strip_prefix("builtins.").unwrap_or(target);
            (builtin_name(name)
                && !matches!(
                    name,
                    "getattr"
                        | "globals"
                        | "locals"
                        | "super"
                        | "map"
                        | "filter"
                        | "iter"
                        | "next"
                        | "anext"
                        | "aiter"
                ))
                || matches!(name, "os.listdir" | "os.fspath" | "json.dumps")
        });
        // An instance of a source class carries its methods, so it is not data.
        if (builtin_result || receiver.is_some() && target.is_none())
            && operands
                .iter()
                .all(|operand| self.logging_dispatch_operand(operand, 0))
        {
            self.logging.operand_dispatch_results.insert(call.range);
        }
        false
    }

    /// Python runs the operands' hooks for an operator, a subscript, a
    /// format, iteration or a context manager, as it does for a call.
    pub(in crate::python) fn logging_protocol_use(&mut self, operands: &[&Expr]) {
        if !self.logging.unreachable
            && (self.imports.namespace_mutated
                || (self.opaque_logging_operands(operands) && self.hidden_logging_reach()))
        {
            self.logging_event(super::Event::UnknownConfiguration);
        }
    }

    /// Whether an operand may be an object rather than plain data. A summary
    /// cannot tell for its parameters, so it treats every unknown as one.
    fn opaque_logging_operands(&self, operands: &[&Expr]) -> bool {
        if self.capture.is_some() {
            !operands
                .iter()
                .all(|operand| self.exact_value(operand, 0).is_some())
        } else {
            !operands
                .iter()
                .all(|operand| self.logging_dispatch_operand(operand, 0))
        }
    }

    fn logging_builtin<'a>(&self, expr: &'a Expr) -> Option<&'a str> {
        let Expr::Name(name) = expr else { return None };
        let name = name.id.as_str();
        (builtin_name(name) && self.imports.unbound_builtin(name)).then_some(name)
    }

    /// Whether the module, a definition, or the function being summarized
    /// and those it is written inside bind the name.
    fn source_binds(&mut self, name: &str) -> bool {
        if self.module_names.contains(name) {
            return true;
        }
        let bound = match &self.logging.bound_names {
            Some(bound) => Rc::clone(bound),
            None => {
                let mut bound: HashSet<_> =
                    self.defs.iter().map(|def| def.local_name.clone()).collect();
                let mut scope = self.current_function.clone();
                while let Some(function) = scope {
                    let Some(def) = self.defs.iter().find(|def| def.name == function) else {
                        break;
                    };
                    bound.extend(def.parameter_bindings.iter().cloned());
                    bound.extend(bound_body_names(&def.body));
                    scope = def.parent.clone();
                }
                let bound = Rc::new(bound);
                self.logging.bound_names = Some(Rc::clone(&bound));
                bound
            }
        };
        bound.contains(name)
    }

    /// Whether an operand names code the model cannot see, which the callee
    /// may run (`key=plugin.order`).
    pub(super) fn references_unseen_code(&self, expr: &Expr) -> bool {
        if matches!(expr, Expr::Name(_) | Expr::Attribute(_))
            && self
                .imports
                .resolve_callee(expr)
                .is_some_and(|name| unseen_callee(&name))
        {
            return true;
        }
        !matches!(expr, Expr::Call(_))
            && child_exprs(expr)
                .into_iter()
                .any(|child| self.references_unseen_code(child))
    }

    /// Whether a source method of one of these names, on any class or on
    /// `owner`, reaches logging state.
    fn named_methods_reach(&mut self, methods: &[String], owner: Option<&str>) -> bool {
        let candidates: Vec<_> = self
            .defs
            .iter()
            .filter(|def| {
                def.owner
                    .as_deref()
                    .is_some_and(|class| owner.is_none_or(|owner| class == owner))
                    && methods.contains(&def.local_name)
            })
            .map(|def| def.name.clone())
            .collect();
        candidates
            .iter()
            .any(|name| self.logging_callable_reaches(name))
    }

    /// Whether code that operands or an unfixed callee may carry can reach
    /// logging state: an object from unseen code, or source code that runs
    /// other than through a direct call. A summary leaves this to its caller,
    /// which knows what ran before the call.
    pub(super) fn hidden_logging_reach(&mut self) -> bool {
        if self.capture.is_some() {
            self.logging.uses_operand_dispatch = true;
            return false;
        }
        if self.logging.unseen_code {
            return true;
        }
        let escapes = match &self.logging.escapes {
            Some(escapes) => Rc::clone(escapes),
            None => {
                let escapes = Rc::new(scan_escapes(&self.imports, self.module_body));
                self.logging.escapes = Some(Rc::clone(&escapes));
                escapes
            }
        };
        if escapes.runtime_lookup
            || escapes.lambda_reaches
            || escapes.lambda_names.iter().any(|name| {
                self.logging
                    .names
                    .0
                    .get(name)
                    .is_some_and(is_logging_object)
            })
        {
            return true;
        }
        let escaped: Vec<_> = self
            .defs
            .iter()
            .filter(|def| {
                !def.decorators.is_empty()
                    || match def.owner.as_deref() {
                        None => {
                            escapes.names.contains(&def.local_name)
                                || escapes.lambda_names.contains(&def.local_name)
                        }
                        Some(owner) => {
                            let class = owner.rsplit('.').next().unwrap_or(owner);
                            escapes.attributes.contains(&def.local_name)
                                || self
                                    .class_bases
                                    .get(owner)
                                    .is_some_and(|bases| !bases.is_empty())
                                || if CONSTRUCTORS.contains(&def.local_name.as_str()) {
                                    escapes.names.contains(class)
                                } else {
                                    dunder(&def.local_name)
                                }
                        }
                    }
            })
            .map(|def| def.name.clone())
            .collect();
        escaped
            .iter()
            .any(|name| self.logging_callable_reaches(name))
    }

    /// Whether a source callable's summary reaches logging state by itself.
    /// A body that only defers to its operands does not: what they carry is
    /// decided where the body is called.
    fn logging_callable_reaches(&mut self, name: &str) -> bool {
        let recursive = self.summary_in_progress.contains(name);
        self.ensure_callable_summary(name);
        if !recursive && !self.summaries.contains_key(name) {
            return true;
        }
        self.logging_functions.get(name).is_some_and(|function| {
            function.changes_configuration
                || function.unseen_code
                || function.free_receivers.iter().any(|receiver| {
                    self.logging
                        .names
                        .0
                        .get(receiver)
                        .is_some_and(is_logging_object)
                })
        })
    }

    pub(super) fn logging_dispatch_inputs(&self, call: &ast::ExprCall) -> bool {
        !self.logging.untracked_values
            && call
                .args
                .iter()
                .all(|arg| self.logging_dispatch_operand(arg, 0))
            && call
                .keywords
                .iter()
                .all(|kw| kw.arg.is_some() && self.logging_dispatch_operand(&kw.value, 0))
    }

    pub(super) fn logging_dispatch_operand(&self, expr: &Expr, depth: usize) -> bool {
        if depth > MAX_EXACT_VALUE_DEPTH {
            return false;
        }
        let operand = |expr: &Expr| self.logging_dispatch_operand(expr, depth + 1);
        if self
            .logging
            .operand_dispatch_results
            .contains(&expr.range())
            || self.exact_value(expr, depth).is_some()
        {
            return true;
        }
        if self.logging_value(expr).is_some_and(|value| match value {
            Value::DispatchData | Value::Class { .. } | Value::Level(_) | Value::Bool(_) => true,
            Value::Sequence(sequence) => {
                sequence.exact
                    && sequence.items.iter().all(|item| {
                        matches!(
                            item,
                            Some(Value::DispatchData | Value::Level(_) | Value::Bool(_))
                        )
                    })
            }
            _ => false,
        }) {
            return true;
        }
        match expr {
            Expr::Name(_) => self.capture.is_some() && self.imports.resolve_callee(expr).is_none(),
            Expr::List(list) => list.elts.iter().all(operand),
            Expr::Tuple(tuple) => tuple.elts.iter().all(operand),
            Expr::Dict(dict) => {
                dict.keys
                    .iter()
                    .all(|key| key.as_ref().is_some_and(operand))
                    && dict.values.iter().all(operand)
            }
            Expr::BinOp(_)
            | Expr::UnaryOp(_)
            | Expr::GeneratorExp(_)
            | Expr::ListComp(_)
            | Expr::DictComp(_)
            | Expr::SetComp(_)
            | Expr::IfExp(_)
            | Expr::BoolOp(_) => child_exprs(expr).into_iter().all(operand),
            _ => false,
        }
    }

    pub(in crate::python) fn logging_source_definition_inputs(&self, name: &str) -> bool {
        if self.imports.namespace_mutated
            || self
                .class_bases
                .get(name)
                .is_some_and(|bases| !bases.is_empty())
            || self.receiver_rebindings.contains(name)
        {
            return false;
        }
        let Some(def) = self.defs.iter().find(|def| def.name == name) else {
            return false;
        };
        def.decorators
            .iter()
            .all(|decorator| self.decorator_is_transparent(decorator))
            && def
                .param_defaults
                .iter()
                .flatten()
                .all(|default| default.is_constant_expr())
            && self
                .summary_call_binding_access
                .get(name)
                .is_some_and(|access| {
                    !access.untracked_values
                        && access.names.iter().all(|origin| {
                            let Some(("", name)) = free_origin_parts(origin) else {
                                return false;
                            };
                            let reference = Expr::Name(ast::ExprName {
                                range: Default::default(),
                                id: ast::Identifier::new(name.to_owned()),
                                ctx: ast::ExprContext::Load,
                            });
                            (self.capture.is_none() && self.logging_dispatch_operand(&reference, 0))
                                || self.exact_value(&reference, 0).is_some()
                                || (self.imports.resolve_callee(&reference).is_none()
                                    && self.local_callee(&reference).is_some_and(|local| {
                                        local == def.name
                                            || (self.summaries.contains_key(&local)
                                                && self.logging_functions.get(&local).is_none_or(
                                                    |function| !function.changes_configuration,
                                                ))
                                    }))
                        })
                })
    }

    pub(in crate::python) fn logging_dataclass(&self, class: &ast::StmtClassDef) -> bool {
        let [decorator] = class.decorator_list.as_slice() else {
            return false;
        };
        let target = match decorator {
            Expr::Call(call) => &call.func,
            other => other,
        };
        self.imports.resolve_callee(target).as_deref() == Some("dataclasses.dataclass")
    }
}
