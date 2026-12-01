//! Python summary bindings track what local and free names hold at each use.

use crate::python::PythonWalker;
use crate::python::summary_capture::{PythonSummaryCapture, free_origin_parts};

impl PythonWalker<'_, '_> {
    /// Bind a summarized body's local to the effects its assigned value
    /// carries and the parameters whose argument it passes on. A conditional
    /// assignment adds to what the local may hold; only an unconditional one
    /// replaces it.
    pub(in crate::python) fn capture_assign(
        &mut self,
        name: &str,
        effects: Vec<u32>,
        origins: Vec<String>,
    ) {
        // A rebound local is no longer the container it was an alias of.
        if !self.capture_conditional()
            && let Some(capture) = self.capture.as_mut()
        {
            capture.aliases.remove(name);
        }
        self.capture_bind(name, effects, origins);
    }

    /// Set what a summarized body's local holds, as [`Self::capture_assign`]
    /// does, leaving what it may be an alias of.
    pub(super) fn capture_bind(&mut self, name: &str, effects: Vec<u32>, mut origins: Vec<String>) {
        let conditional = self
            .builder
            .condition_since(self.capture_condition_depth)
            .is_some();
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        if conditional {
            origins.extend(capture.params.remove(name).unwrap_or_default());
        }
        origins.sort_unstable();
        origins.dedup();
        if origins.is_empty() {
            capture.params.remove(name);
        } else {
            capture.params.insert(name.to_string(), origins);
        }
        let mut held = if conditional {
            capture.print_vars.remove(name).unwrap_or_default()
        } else {
            Vec::new()
        };
        held.extend(effects);
        held.sort_unstable();
        held.dedup();
        if held.is_empty() {
            capture.print_vars.remove(name);
        } else {
            capture.print_vars.insert(name.to_string(), held);
        }
    }

    /// Whether a branch condition of the summarized body is active here.
    pub(in crate::python) fn capture_conditional(&self) -> bool {
        self.builder
            .condition_since(self.capture_condition_depth)
            .is_some()
    }

    /// The effects each of `names` holds in the summarized body.
    pub(in crate::python) fn printed_by(&self, names: &[String]) -> Vec<(String, Vec<u32>)> {
        let Some(capture) = self.capture.as_ref() else {
            return Vec::new();
        };
        names
            .iter()
            .filter_map(|name| Some((name.clone(), capture.print_vars.get(name)?.clone())))
            .collect()
    }

    /// Bind `names` to exactly `effects` for a body that runs only after
    /// the binding, such as a loop or `with` body, whatever branch encloses it.
    pub(in crate::python) fn rebind_printed(&mut self, names: &[String], effects: &[u32]) {
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        for name in names {
            capture.params.remove(name);
            capture.aliases.remove(name);
            if effects.is_empty() {
                capture.print_vars.remove(name);
            } else {
                capture.print_vars.insert(name.clone(), effects.to_vec());
            }
        }
    }

    /// Add back what names held before a binding that may have been skipped.
    pub(in crate::python) fn restore_printed(&mut self, prior: Vec<(String, Vec<u32>)>) {
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        for (name, held) in prior {
            let printed = capture.print_vars.entry(name).or_default();
            printed.extend(held);
            printed.sort_unstable();
            printed.dedup();
        }
    }

    /// The key a summarized body keeps a callee's free `origin` under: the
    /// name itself where this body reaches the same binding by it, because
    /// the name is free here with that origin or this body defines it;
    /// otherwise the origin, for a binding no name here reaches.
    pub(in crate::python) fn capture_free_binding(
        &self,
        capture: &PythonSummaryCapture,
        origin: &str,
    ) -> String {
        let Some((scope, name)) = free_origin_parts(origin) else {
            return origin.to_string();
        };
        let reached = capture.free.get(name).map(String::as_str) == Some(origin)
            || (!scope.is_empty() && self.current_function.as_deref() == Some(scope));
        if reached { name } else { origin }.to_string()
    }

    /// What a summarized body holds for a callee's free `origin`: effects
    /// and origins. A binding the body has not touched holds its own value.
    pub(super) fn captured_free_value(
        &self,
        capture: &PythonSummaryCapture,
        origin: &str,
    ) -> (Vec<u32>, Vec<String>) {
        let key = self.capture_free_binding(capture, origin);
        if free_origin_parts(&key).is_some() && !capture.foreign.contains(&key) {
            return (Vec::new(), vec![origin.to_string()]);
        }
        (
            capture.print_vars.get(&key).cloned().unwrap_or_default(),
            capture.params.get(&key).cloned().unwrap_or_default(),
        )
    }

    /// The module-level producer of a free `origin` the module defines.
    pub(in crate::python) fn free_producer(&self, origin: &str) -> Option<usize> {
        let (scope, name) = free_origin_parts(origin)?;
        if !scope.is_empty() {
            return None;
        }
        // A default that is still a module name's value holds what that
        // name does now.
        let Some(value) = self.default_values.get(name) else {
            return self.module_flow(name);
        };
        let current = (value.binding.as_deref()).and_then(|binding| self.module_flow(binding));
        match value.binding.is_some() && value.same {
            true => current,
            false => current.or_else(|| self.module_flow(name)),
        }
    }
}
