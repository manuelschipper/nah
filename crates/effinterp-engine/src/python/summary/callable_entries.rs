use std::rc::Rc;

use rustpython_parser::ast::Stmt;

use crate::module_summary::FunctionEntry;
use crate::python::PythonWalker;
use crate::python::subprocess_launch::materialize_deferred_spawns;

impl PythonWalker<'_, '_> {
    /// Publish callable entries in source order, with each control graph
    /// indexed against the effects and direct call edges of that entry.
    pub(super) fn capture_python_callable_entries(&mut self) -> Vec<FunctionEntry> {
        let def_names: Vec<(String, Rc<Vec<Stmt>>, usize, bool)> = self
            .defs
            .iter()
            .filter(|def| def.parent.is_none())
            .map(|d| {
                (
                    d.name.clone(),
                    Rc::clone(&d.body),
                    d.positional_param_count,
                    d.is_async,
                )
            })
            .collect();
        def_names
            .into_iter()
            .filter_map(|(name, body, positional_param_count, is_async)| {
                let summary = self.summaries.get(&name).cloned()?;
                let decorator_gate = self.decorator_gate(&name);
                let decorator_shape = self.decorator_shape(&name);
                self.current_params = self
                    .defs
                    .iter()
                    .find(|def| def.name == name)
                    .map(|def| def.params.clone())
                    .unwrap_or_default();
                let cap = self.capture_summary_body(&body, &name, 0);
                self.current_params.clear();
                let callable_defaults = self
                    .defs
                    .iter()
                    .find(|def| def.name == name)
                    .map(|def| def.callable_defaults.clone())
                    .unwrap_or_default();
                let mut summary = summary;
                if let Some(retained) = self.decorated_summaries.get(&name) {
                    summary = retained.clone();
                }
                // The stored graph must index this entry's own effects and calls,
                // which this final capture recorded.
                summary.control_flow = if !summary.control_flow.is_saturated()
                    && summary.effects.starts_with(&cap.effects)
                {
                    cap.control_flow
                } else {
                    crate::control_flow::ControlFlow::widened()
                };
                if let Some(spawns) = self.spawn_summaries.get(&name) {
                    let (effects, boundaries) = materialize_deferred_spawns(spawns);
                    summary.effects.extend(effects);
                    summary.boundaries.extend(boundaries);
                }
                Some(FunctionEntry {
                    name,
                    decorator_shape,
                    decorator_gate,
                    visibility: crate::CallableVisibility::Public,
                    is_async,
                    summary,
                    positional_param_count: Some(positional_param_count),
                    calls: cap.calls,
                    callable_defaults,
                    parameter_type_narrowing: Vec::new(),
                    returns_instances: cap.returns_instances,
                    return_types: cap.return_types,
                    return_bindings: cap.return_bindings,
                    dispatch_impl: None,
                    dispatch_signature: None,
                    lexical_span: None,
                })
            })
            .collect()
    }
}
