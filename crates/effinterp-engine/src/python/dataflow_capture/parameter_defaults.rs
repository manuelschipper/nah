//! Python parameter defaults follow their original object across later calls.

use rustpython_parser::ast::{self, Expr, Ranged};

use crate::python::PythonWalker;
use crate::python::ast_expressions::expression_uses_name;
use crate::python::name_bindings::{namespace_names, rebound_target_names};
use crate::python::printed_environment::EnvironmentHold;
use crate::python::summary_capture::free_origin;

/// The module-level name a parameter default's value is kept under: one no
/// source can spell.
fn default_name(default: &Expr) -> String {
    format!("def@{}", u32::from(default.range().start()))
}

/// The free origin a parameter default's value is carried as, so a call
/// that leaves the parameter out reads it as it reads any name the callee
/// takes from the module, also from inside another summary.
pub(in crate::python) fn parameter_default_origin(default: &Expr) -> String {
    free_origin(None, &default_name(default))
}

/// What a parameter default is, from when its `def` ran.
pub(in crate::python) struct PythonParameterDefault {
    /// What it held of the environment, once it is no module name's value.
    pub(in crate::python) hold: Option<EnvironmentHold>,
    /// The module name whose value it is, for a default written as a bare
    /// name, until the module rebinds that name. Meanwhile the default
    /// holds whatever that name does, since both are one object: what the
    /// module stores into it later is in the default too.
    pub(in crate::python) binding: Option<String>,
    /// Whether that name still certainly holds the default's own object.
    /// A rebinding that may have kept the object (`d = same(d)`) leaves
    /// this unset: the default is then read as the name's value and as
    /// what it held before, and a store through it reaches no name.
    pub(in crate::python) same: bool,
}

/// Builtins whose result is an object of their own making.
const MAKERS: [&str; 16] = [
    "bool",
    "bytearray",
    "bytes",
    "dict",
    "float",
    "frozenset",
    "input",
    "int",
    "len",
    "list",
    "open",
    "repr",
    "set",
    "sorted",
    "str",
    "tuple",
];

impl PythonWalker<'_, '_> {
    /// A `def` evaluates its parameter defaults where it is written: walk
    /// each for its effects and, on the plan, keep what it is for the calls
    /// that leave the parameter out.
    pub(in crate::python) fn bind_defaults(&mut self, args: &ast::Arguments) {
        let defaults = (args.posonlyargs.iter())
            .chain(&args.args)
            .chain(&args.kwonlyargs)
            .filter_map(|arg| arg.default.as_deref());
        for default in defaults {
            let producer = self.flow_expr(default);
            if self.capture.is_some() {
                continue;
            }
            let name = default_name(default);
            match producer {
                Some(producer) => self.flow_vars.insert(name.clone(), producer),
                None => self.flow_vars.remove(&name),
            };
            let value = PythonParameterDefault {
                hold: self.environment_held(default),
                // A name a class body being walked has bound by now is
                // that class's attribute, not the module's container.
                binding: match default {
                    Expr::Name(bound) if !self.class_bound_before(bound) => {
                        Some(bound.id.to_string())
                    }
                    _ => None,
                },
                same: true,
            };
            self.default_values.insert(name, value);
        }
    }

    /// What `default` is, where its `def` ran on the plan.
    pub(in crate::python) fn default_value(
        &self,
        default: &Expr,
    ) -> Option<&PythonParameterDefault> {
        self.default_values.get(&default_name(default))
    }

    /// A module-level statement that rebinds a name ends that name being
    /// the value a default written before it holds. Only the statement's
    /// own targets count: the statements inside an `if`, a loop or a `try`
    /// end it when they are walked, so an arm that never runs ends nothing.
    pub(in crate::python) fn end_default_bindings(&mut self, stmt: &ast::Stmt) {
        if self.capture.is_some() || self.default_values.is_empty() {
            return;
        }
        let targets = |items: &[ast::WithItem]| -> Vec<String> {
            (items.iter())
                .filter_map(|item| item.optional_vars.as_deref())
                .flat_map(rebound_target_names)
                .collect()
        };
        // Whether the statement certainly gives its targets another
        // object than they held.
        let mut fresh = true;
        let mut value = None;
        let mut rebound: Vec<String> = match stmt {
            ast::Stmt::Assign(assign) => {
                // An unpacked target takes an element, whatever the
                // right-hand side is as a whole.
                match assign.targets.iter().all(|target| target.is_name_expr()) {
                    true => value = Some(assign.value.as_ref()),
                    false => fresh = false,
                }
                (assign.targets.iter())
                    .flat_map(rebound_target_names)
                    // `d = d` binds the name to the object it holds.
                    .filter(|name| {
                        !matches!(assign.value.as_ref(),
                        Expr::Name(value) if value.id.as_str() == name)
                    })
                    .collect()
            }
            ast::Stmt::AnnAssign(assign) => {
                fresh = false;
                value = assign.value.as_deref();
                rebound_target_names(&assign.target)
            }
            ast::Stmt::For(stmt) => {
                fresh = false;
                rebound_target_names(&stmt.target)
            }
            ast::Stmt::AsyncFor(stmt) => {
                fresh = false;
                rebound_target_names(&stmt.target)
            }
            ast::Stmt::With(stmt) => {
                fresh = false;
                targets(&stmt.items)
            }
            ast::Stmt::AsyncWith(stmt) => {
                fresh = false;
                targets(&stmt.items)
            }
            ast::Stmt::Delete(_)
            | ast::Stmt::FunctionDef(_)
            | ast::Stmt::AsyncFunctionDef(_)
            | ast::Stmt::ClassDef(_)
            | ast::Stmt::Import(_)
            | ast::Stmt::ImportFrom(_) => namespace_names(std::slice::from_ref(stmt))
                .into_iter()
                .collect(),
            // `d |= extra` changes the container in place.
            _ => return,
        };
        // In a class body these bind the class's attributes.
        rebound.retain(|name| !self.class_binds(name));
        match value {
            Some(value) => {
                for name in rebound {
                    let fresh = self.fresh_object(value, &name);
                    self.end_default_binding(std::slice::from_ref(&name), fresh);
                }
            }
            None => self.end_default_binding(&rebound, fresh),
        }
    }

    /// The defaults that are the value of a name in `rebound` keep what
    /// that name holds now. Where the name got a `fresh` object they
    /// follow it no further; otherwise it may still hold theirs.
    pub(super) fn end_default_binding(&mut self, rebound: &[String], fresh: bool) {
        let ended: Vec<(String, String)> = (self.default_values.iter())
            .filter(|(_, value)| value.same)
            .filter_map(|(name, value)| Some((name.clone(), value.binding.clone()?)))
            .filter(|(_, binding)| rebound.contains(binding))
            .collect();
        for (name, binding) in ended {
            let hold = self.module_environment(&binding);
            match self.module_flow(&binding) {
                Some(producer) => self.flow_vars.insert(name.clone(), producer),
                None => self.flow_vars.remove(&name),
            };
            if let Some(value) = self.default_values.get_mut(&name) {
                value.hold = hold;
                value.same = false;
                if fresh {
                    value.binding = None;
                }
            }
        }
    }

    /// Whether evaluating `value` certainly gives an object other than
    /// the one `name` holds: a literal, a display, arithmetic, or what an
    /// imported module or a builtin maker yields without being handed the
    /// name. Anything else may hand the same object back (`d = same(d)`,
    /// `d = alias`, `d = box[0]`).
    fn fresh_object(&self, value: &Expr, name: &str) -> bool {
        let imported = |root: &ast::ExprName| {
            (self.imports.resolve_import_written(root.id.as_str())).is_some()
        };
        let named = std::collections::HashSet::from([name.to_string()]);
        match value {
            Expr::Constant(_)
            | Expr::Dict(_)
            | Expr::List(_)
            | Expr::Set(_)
            | Expr::Tuple(_)
            | Expr::ListComp(_)
            | Expr::DictComp(_)
            | Expr::SetComp(_)
            | Expr::JoinedStr(_)
            | Expr::Lambda(_)
            | Expr::BinOp(_)
            | Expr::Compare(_) => true,
            Expr::IfExp(choice) => {
                self.fresh_object(&choice.body, name) && self.fresh_object(&choice.orelse, name)
            }
            Expr::BoolOp(operands) => {
                (operands.values.iter()).all(|operand| self.fresh_object(operand, name))
            }
            Expr::Name(root) => imported(root),
            Expr::Attribute(attribute) => self.fresh_object(&attribute.value, name),
            Expr::Call(call) => {
                let made = match call.func.as_ref() {
                    Expr::Name(maker) => {
                        MAKERS.contains(&maker.id.as_str())
                            && !self.defs.iter().any(|def| def.name == maker.id.as_str())
                    }
                    func => self.fresh_object(func, name),
                };
                made && !expression_uses_name(value, &named)
            }
            _ => false,
        }
    }
}
