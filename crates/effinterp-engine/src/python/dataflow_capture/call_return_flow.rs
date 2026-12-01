//! Python call return flow passes on only what feasible return sites carry.

use rustpython_parser::ast;

use super::parameter_defaults::parameter_default_origin;
use crate::python::PythonWalker;
use crate::python::returns::CallReturn;
use crate::python::summary_application::{PythonBoundArgument, call_arguments};
use crate::python::summary_capture::free_origin_parts;

impl PythonWalker<'_, '_> {
    /// The flow stage of the value a same-file call returned: the plan
    /// effects of its feasible return sites, joined with the producers of the
    /// `arguments` (by position, then keyword) its returned parameters bind.
    pub(super) fn call_value(
        &mut self,
        call: &ast::ExprCall,
        arguments: &[Vec<usize>],
    ) -> Option<usize> {
        let mut producers = Vec::new();
        for returned in self.call_returns.remove(&call.range).unwrap_or_default() {
            if !self.return_feasible(&returned, call) {
                continue;
            }
            for index in self.returned_arguments(&returned, call) {
                producers.extend(arguments.get(index).into_iter().flatten().copied());
            }
            // A returned parameter the call leaves out is its default.
            for param in &returned.site.params {
                if let PythonBoundArgument::Default(default) =
                    self.bound_argument(&returned.callee, call, param)
                {
                    producers.extend(self.free_producer(&parameter_default_origin(&default)));
                }
            }
            // A returned free name holds what the module's binding does.
            for origin in self.returned_free(&returned) {
                producers.extend(self.free_producer(origin));
            }
            if !returned.site.effects.is_empty() {
                let node = self.span_node(call.range);
                producers.push(self.stage_writer.value_stage(node, returned.site.effects));
            }
        }
        producers.sort_unstable();
        producers.dedup();
        match producers.as_slice() {
            [] => None,
            [producer] => Some(*producer),
            _ => {
                let node = self.span_node(call.range);
                Some(self.stage_writer.join_values(node, &producers))
            }
        }
    }

    /// Whether `call`'s arguments can satisfy the parameter guards on the
    /// path to a returned site: a literal argument or default decides one.
    pub(super) fn return_feasible(&self, returned: &CallReturn, call: &ast::ExprCall) -> bool {
        let arguments = call_arguments(call);
        returned.site.guards.iter().all(|guard| {
            match self.bound_argument(&returned.callee, call, &guard.param) {
                PythonBoundArgument::Index(index) => !guard.refuted_by(arguments[index]),
                PythonBoundArgument::Default(default) => !guard.refuted_by(&default),
                PythonBoundArgument::Unknown
                | PythonBoundArgument::Missing
                | PythonBoundArgument::Free => true,
            }
        })
    }

    /// The free origins of its callee whose value a returned site passes
    /// back.
    pub(super) fn returned_free<'r>(&self, returned: &'r CallReturn) -> Vec<&'r str> {
        returned
            .site
            .params
            .iter()
            .filter(|param| free_origin_parts(param).is_some())
            .map(String::as_str)
            .collect()
    }

    /// Positions among `call`'s arguments whose value a returned site
    /// passes back through a parameter; every one when unpacking hides
    /// which binds it.
    pub(super) fn returned_arguments(
        &self,
        returned: &CallReturn,
        call: &ast::ExprCall,
    ) -> Vec<usize> {
        let mut indexes = Vec::new();
        for param in &returned.site.params {
            match self.bound_argument(&returned.callee, call, param) {
                PythonBoundArgument::Index(index) => indexes.push(index),
                PythonBoundArgument::Unknown => indexes.extend(0..call_arguments(call).len()),
                PythonBoundArgument::Default(_)
                | PythonBoundArgument::Missing
                | PythonBoundArgument::Free => {}
            }
        }
        indexes.sort_unstable();
        indexes.dedup();
        indexes
    }
}
