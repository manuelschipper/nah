//! Python class namespaces save the enclosing bindings that class attributes shadow.

use rustpython_parser::ast::{self, Ranged};

use crate::python::PythonWalker;
use crate::python::name_bindings::namespace_names;
use crate::python::printed_environment::EnvironmentHold;
use crate::python::summary_capture::ConstantElements;

/// What the enclosing scope's bindings hold of the names a class body binds
/// as its attributes, kept while the body is walked and put back when it
/// ends.
pub(in crate::python) struct PythonClassOuterBindings {
    names: Vec<String>,
    /// Where each name a plain statement of the body binds is first bound,
    /// as the offset that statement ends at: a `def` written before it
    /// still reads the enclosing scope's binding of the name.
    bound_from: Vec<(String, u32)>,
    flow: Vec<(String, usize)>,
    elements: Vec<(String, (Option<usize>, ConstantElements))>,
    /// What they hold of the environment, in each reading.
    environment: Vec<Vec<(String, EnvironmentHold)>>,
    printed: Vec<(String, Vec<u32>)>,
    params: Vec<(String, Vec<String>)>,
    aliases: Vec<(String, Vec<String>)>,
    print_elements: Vec<(String, (Vec<u32>, ConstantElements))>,
    /// `local_calls_applied` when the body began.
    calls: u64,
}

/// The entries of `map` under `names`, cloned.
fn held<V: Clone>(
    map: &std::collections::HashMap<String, V>,
    names: &[String],
) -> Vec<(String, V)> {
    names
        .iter()
        .filter_map(|name| Some((name.clone(), map.get(name)?.clone())))
        .collect()
}

/// Put `saved` back under `names` in `map`, dropping what they hold now.
fn put_back<V>(
    map: &mut std::collections::HashMap<String, V>,
    names: &[String],
    saved: Vec<(String, V)>,
) {
    for name in names {
        map.remove(name);
    }
    map.extend(saved);
}

impl PythonWalker<'_, '_> {
    /// Before a class body runs: keep what the enclosing scope's bindings
    /// hold under the names the body binds. `class C: key = "ok"` makes
    /// `C.key` and leaves the enclosing `key` as it was, though the body
    /// itself reads the name as it binds it.
    pub(in crate::python) fn class_namespace_entry(&mut self, body: &[ast::Stmt]) {
        let mut names: Vec<String> = namespace_names(body).into_iter().collect();
        names.sort_unstable();
        // A branch or a loop may not have bound its names, so only a plain
        // statement of the body counts.
        let mut bound_from: Vec<(String, u32)> = Vec::new();
        for stmt in body {
            if !matches!(
                stmt,
                ast::Stmt::Assign(_)
                    | ast::Stmt::AnnAssign(_)
                    | ast::Stmt::FunctionDef(_)
                    | ast::Stmt::AsyncFunctionDef(_)
                    | ast::Stmt::ClassDef(_)
                    | ast::Stmt::Import(_)
                    | ast::Stmt::ImportFrom(_)
            ) {
                continue;
            }
            for name in namespace_names(std::slice::from_ref(stmt)) {
                if !bound_from.iter().any(|(bound, _)| *bound == name) {
                    bound_from.push((name, u32::from(stmt.range().end())));
                }
            }
        }
        let capture = self.capture.as_ref();
        let outer = PythonClassOuterBindings {
            flow: held(&self.flow_vars, &names),
            elements: held(&self.flow_elements, &names),
            environment: self.environment_held_by(&names),
            printed: capture.map_or_else(Vec::new, |capture| held(&capture.print_vars, &names)),
            params: capture.map_or_else(Vec::new, |capture| held(&capture.params, &names)),
            aliases: capture.map_or_else(Vec::new, |capture| held(&capture.aliases, &names)),
            print_elements: capture
                .map_or_else(Vec::new, |capture| held(&capture.print_elements, &names)),
            names,
            bound_from,
            calls: self.local_calls_applied,
        };
        self.class_outer.push(outer);
    }

    /// After a class body ran: its names mean the enclosing bindings again.
    pub(in crate::python) fn class_namespace_exit(&mut self) {
        let Some(outer) = self.class_outer.pop() else {
            return;
        };
        // In a summarized body a same-file call's writes to the enclosing
        // bindings are not kept apart from the class's own, so a class body
        // that made one leaves its names as the walk has them.
        if self.capture.is_some() && self.local_calls_applied != outer.calls {
            return;
        }
        let names = &outer.names;
        put_back(&mut self.flow_vars, names, outer.flow);
        put_back(&mut self.flow_elements, names, outer.elements);
        self.restore_environment_held_by(names, outer.environment);
        if let Some(capture) = self.capture.as_mut() {
            put_back(&mut capture.print_vars, names, outer.printed);
            put_back(&mut capture.params, names, outer.params);
            put_back(&mut capture.aliases, names, outer.aliases);
            put_back(&mut capture.print_elements, names, outer.print_elements);
        }
    }

    /// Whether a class body being walked has bound the name `default` is
    /// written as by the time the `def` holding it runs.
    pub(super) fn class_bound_before(&self, default: &ast::ExprName) -> bool {
        let written = u32::from(default.range.start());
        (self.class_outer.iter()).any(|outer| {
            (outer.bound_from.iter())
                .any(|(bound, from)| bound == default.id.as_str() && *from <= written)
        })
    }

    /// Whether a class body being walked binds `name` as an attribute.
    pub(super) fn class_binds(&self, name: &str) -> bool {
        (self.class_outer.iter()).any(|outer| outer.names.iter().any(|bound| bound == name))
    }

    /// The module's own binding of `name` on the plan: where a class body
    /// being walked binds the name as an attribute, what the outermost
    /// such body keeps for the enclosing scope. A same-file function reads
    /// and writes this one, whatever class body calls it.
    fn class_hidden(&self, name: &str) -> Option<usize> {
        if self.capture.is_some() {
            return None;
        }
        (self.class_outer.iter()).position(|outer| outer.names.iter().any(|bound| bound == name))
    }

    /// The producer of the module's binding of `name`.
    pub(super) fn module_flow(&self, name: &str) -> Option<usize> {
        match self.class_hidden(name) {
            Some(class) => (self.class_outer[class].flow.iter())
                .find(|(bound, _)| bound == name)
                .map(|(_, producer)| *producer),
            None => self.flow_vars.get(name).copied(),
        }
    }

    /// Bind the module's `name` to `producer`, or to nothing.
    pub(super) fn set_module_flow(&mut self, name: &str, producer: Option<usize>) {
        match self.class_hidden(name) {
            Some(class) => {
                let outer = &mut self.class_outer[class];
                outer.flow.retain(|(bound, _)| bound != name);
                outer.elements.retain(|(bound, _)| bound != name);
                outer
                    .flow
                    .extend(producer.map(|producer| (name.to_string(), producer)));
            }
            None => {
                match producer {
                    Some(producer) => self.flow_vars.insert(name.to_string(), producer),
                    None => self.flow_vars.remove(name),
                };
            }
        }
    }

    /// What the module's binding of `name` holds of the environment.
    pub(in crate::python) fn module_environment(&self, name: &str) -> Option<EnvironmentHold> {
        match self.class_hidden(name) {
            Some(class) => (self.class_outer[class].environment.first())
                .and_then(|held| held.iter().find(|(bound, _)| bound == name))
                .map(|(_, hold)| hold.clone()),
            None => self.environment_holds.get(name).cloned(),
        }
    }

    /// Set what the module's binding of `name` holds of the environment.
    pub(in crate::python) fn set_module_environment(
        &mut self,
        name: &str,
        hold: Option<EnvironmentHold>,
    ) {
        match self.class_hidden(name) {
            Some(class) => {
                if let Some(held) = self.class_outer[class].environment.first_mut() {
                    held.retain(|(bound, _)| bound != name);
                    held.extend(hold.map(|hold| (name.to_string(), hold)));
                }
            }
            None => {
                match hold {
                    Some(hold) => self.environment_holds.insert(name.to_string(), hold),
                    None => self.environment_holds.remove(name),
                };
            }
        }
    }
}
