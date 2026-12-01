//! Python container values accumulate through mutation and may share aliases.

use rustpython_parser::ast::{self, Expr};
use rustpython_parser::text_size::TextRange;

use crate::python::PythonWalker;
use crate::python::literal_values::{ElementKey, literal_elements, subscript_only};

/// Marks an alias target that stands for a container a summarized body
/// created itself, which no caller binding holds. No parameter name or free
/// origin starts with it.
pub(super) const LOCAL_CONTAINER: &str = "#";

/// Whether an alias `target` is a body's own container rather than one a
/// parameter or free name holds for the caller.
pub(in crate::python) fn is_local_container(target: &str) -> bool {
    target.starts_with(LOCAL_CONTAINER)
}

/// The name whose container the assignment target `name[...]` stores into.
pub(super) fn stored_container(target: &Expr) -> Option<&str> {
    match target {
        Expr::Subscript(subscript) => match subscript.value.as_ref() {
            Expr::Name(name) => Some(name.id.as_str()),
            _ => None,
        },
        _ => None,
    }
}

/// The name whose container `call` puts its arguments into:
/// `box.append(key)`, `box.update(key=key)`.
pub(in crate::python) fn written_container(call: &ast::ExprCall) -> Option<&str> {
    let Expr::Attribute(attribute) = call.func.as_ref() else {
        return None;
    };
    let Expr::Name(name) = attribute.value.as_ref() else {
        return None;
    };
    matches!(
        attribute.attr.as_str(),
        "add" | "append" | "appendleft" | "extend" | "insert" | "setdefault" | "update"
    )
    .then_some(name.id.as_str())
}

impl PythonWalker<'_, '_> {
    /// The subscripts of the literal container `value` binds to `name`,
    /// each with whether its element is a constant, when subscripts are all
    /// the program does with `name` (see [`subscript_only`]): a later
    /// `name[key]` then selects that element, and a constant carries
    /// nothing. An element that is not a constant may itself be changed
    /// through another name, so only constants are told apart.
    pub(super) fn constant_elements(
        &self,
        name: &str,
        value: &Expr,
    ) -> Option<Vec<(ElementKey, bool)>> {
        let elements = literal_elements(value)?;
        subscript_only(self.source, name).then(|| {
            elements
                .into_iter()
                .map(|(key, element)| (key, element.is_constant_expr()))
                .collect()
        })
    }

    /// Whether `name[key]` selects a constant element of the literal
    /// container `name` still holds.
    pub(super) fn selects_constant_element(&self, name: &str, key: &ElementKey) -> bool {
        self.flow_elements
            .get(name)
            .is_some_and(|(bound, elements)| {
                self.flow_vars.get(name).copied() == *bound
                    && elements
                        .iter()
                        .rev()
                        .find(|(element, _)| element == key)
                        .is_some_and(|(_, constant)| *constant)
            })
    }

    /// Add `added` producers to what the container `name` holds.
    pub(super) fn flow_accumulate(&mut self, name: &str, range: TextRange, added: Vec<usize>) {
        if added.is_empty() {
            return;
        }
        let producers: Vec<_> = self
            .flow_vars
            .get(name)
            .copied()
            .into_iter()
            .chain(added)
            .collect();
        if let Some(joined) = self.joined_value(range, &producers) {
            self.flow_vars.insert(name.to_string(), joined);
        }
    }

    /// In a summarized body, add what the already walked `values` carry to
    /// what the container `name` holds. `before` is the effect count before
    /// they were walked.
    pub(in crate::python) fn capture_accumulate(
        &mut self,
        name: &str,
        values: &[&Expr],
        before: usize,
    ) {
        let mut effects = Vec::new();
        let mut origins = Vec::new();
        for value in values {
            effects.extend(self.carried_effects(value, before));
            origins.extend(self.returned_params(value));
        }
        self.capture_store(name, effects, origins);
    }

    /// In a summarized body, add a value carrying `effects` and `origins`
    /// to what the container `name` holds. Where `name` may be the
    /// container a parameter or free name holds, the caller's gains it too.
    pub(super) fn capture_store(
        &mut self,
        name: &str,
        mut effects: Vec<u32>,
        mut origins: Vec<String>,
    ) {
        // The other locals that may be the same container hold the value
        // too: after `o = d; o["k"] = v`, a later use of `d` carries `v`.
        let mut peers = Vec::new();
        if let Some(capture) = self.capture.as_mut() {
            let targets = capture.aliases.get(name).cloned().unwrap_or_default();
            for target in targets.iter().filter(|target| !is_local_container(target)) {
                capture.record_store(target, &effects, &origins);
            }
            for (peer, aliased) in &capture.aliases {
                if peer != name && aliased.iter().any(|target| targets.contains(target)) {
                    let mut held = effects.clone();
                    held.extend(capture.print_vars.get(peer).into_iter().flatten());
                    let mut passed = origins.clone();
                    passed.extend(capture.params.get(peer).into_iter().flatten().cloned());
                    peers.push((peer.clone(), held, passed));
                }
            }
            effects.extend(capture.print_vars.get(name).into_iter().flatten());
            origins.extend(capture.params.get(name).into_iter().flatten().cloned());
        }
        self.capture_bind(name, effects, origins);
        for (peer, held, passed) in peers {
            self.capture_bind(&peer, held, passed);
        }
    }

    /// Walk container values and collect every flow producer nested directly in them.
    pub(super) fn collect_flow_producers(&mut self, expr: &Expr, producers: &mut Vec<usize>) {
        match expr {
            Expr::Dict(dict) => {
                for key in dict.keys.iter().flatten() {
                    self.walk_expr(key);
                }
                for value in &dict.values {
                    self.collect_flow_producers(value, producers);
                }
            }
            Expr::List(list) => {
                for value in &list.elts {
                    self.collect_flow_producers(value, producers);
                }
            }
            Expr::Tuple(tuple) => {
                for value in &tuple.elts {
                    self.collect_flow_producers(value, producers);
                }
            }
            Expr::Set(set) => {
                for value in &set.elts {
                    self.collect_flow_producers(value, producers);
                }
            }
            Expr::Starred(starred) => self.collect_flow_producers(&starred.value, producers),
            _ => {
                if let Some(producer) = self.flow_expr(expr)
                    && !producers.contains(&producer)
                {
                    producers.push(producer);
                }
            }
        }
        if matches!(
            expr,
            Expr::Dict(_) | Expr::List(_) | Expr::Tuple(_) | Expr::Set(_)
        ) {
            self.check_value_use(expr);
        }
    }
}
