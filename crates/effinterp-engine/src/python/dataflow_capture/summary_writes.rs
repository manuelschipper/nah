//! Python summary writes carry container mutations and rebinding back to the caller.

use rustpython_parser::ast::{self, Expr};

use super::parameter_defaults::parameter_default_origin;
use crate::python::PythonWalker;
use crate::python::summary_application::{PythonBoundArgument, call_arguments};
use crate::python::summary_capture::{SummaryWrite, free_origin_parts};

impl PythonWalker<'_, '_> {
    /// In a summarized body, give the caller's bindings what the same-file
    /// `callee` that `call` just applied leaves in them: a container an
    /// argument or free name holds gains what the callee stored, and a free
    /// name the callee rebound holds its new value. `walked` is the effect
    /// count before the arguments were walked, or the current one when they
    /// are not walked yet and carry only what the locals they name hold.
    pub(in crate::python) fn capture_writes(
        &mut self,
        callee: &str,
        call: &ast::ExprCall,
        writes: Vec<SummaryWrite>,
        walked: usize,
    ) {
        let passed = call_arguments(call);
        for write in writes {
            let Some(name) = self.written_binding(callee, call, &write.target) else {
                continue;
            };
            let mut effects = write.effects;
            let mut origins = Vec::new();
            for origin in &write.origins {
                match self.bound_argument(callee, call, origin) {
                    PythonBoundArgument::Free => {
                        if let Some(capture) = self.capture.as_ref() {
                            let (held, passed) = self.captured_free_value(capture, origin);
                            effects.extend(held);
                            origins.extend(passed);
                        }
                    }
                    PythonBoundArgument::Index(index) => {
                        effects.extend(self.carried_effects(passed[index], walked));
                        origins.extend(self.returned_params(passed[index]));
                    }
                    PythonBoundArgument::Default(default) => {
                        origins.push(parameter_default_origin(&default))
                    }
                    PythonBoundArgument::Unknown | PythonBoundArgument::Missing => {}
                }
            }
            if write.rebinds {
                self.capture_assign(&name, effects, origins);
                // A binding this body does not define is rebound for its
                // caller too.
                if let Some(capture) = self.capture.as_mut()
                    && (capture.free.contains_key(&name) || capture.foreign.contains(&name))
                {
                    capture.shared.insert(name);
                }
            } else {
                self.capture_store(&name, effects, origins);
            }
        }
    }

    /// The caller's binding a write to `target` of the same-file `callee`
    /// lands in: the name `call` passes for that parameter, or for a free
    /// origin the key the caller keeps it under (see [`Self::capture_free_binding`]), on
    /// the plan the module's name when the module defines it.
    pub(in crate::python) fn written_binding(
        &mut self,
        callee: &str,
        call: &ast::ExprCall,
        target: &str,
    ) -> Option<String> {
        match self.bound_argument(callee, call, target) {
            PythonBoundArgument::Free => {
                let Some(capture) = self.capture.as_ref() else {
                    return free_origin_parts(target)
                        .filter(|(scope, _)| scope.is_empty())
                        .map(|(_, name)| name.to_string());
                };
                let key = self.capture_free_binding(capture, target);
                if free_origin_parts(&key).is_some()
                    && let Some(capture) = self.capture.as_mut()
                    && capture.foreign.insert(key.clone())
                {
                    capture.params.insert(key.clone(), vec![key.clone()]);
                    capture.aliases.insert(key.clone(), vec![key.clone()]);
                    self.assume_environment(&key);
                }
                Some(key)
            }
            PythonBoundArgument::Index(index) => match call_arguments(call)[index] {
                Expr::Name(name) => Some(name.id.to_string()),
                _ => None,
            },
            // `def fill(d=d)` called as `fill()` fills the module's `d`.
            PythonBoundArgument::Default(default) if self.capture.is_none() => {
                let value = self.default_value(&default)?;
                value.binding.clone().filter(|_| value.same)
            }
            PythonBoundArgument::Default(_)
            | PythonBoundArgument::Unknown
            | PythonBoundArgument::Missing => None,
        }
    }

    /// On the plan, give the module's bindings what the same-file `callee`
    /// that `call` applied leaves in them (see [`Self::capture_writes`]).
    /// `arguments` are the producers each of the call's arguments carries.
    pub(super) fn apply_writes(
        &mut self,
        callee: &str,
        call: &ast::ExprCall,
        arguments: &[Vec<usize>],
        writes: Vec<SummaryWrite>,
    ) {
        for write in writes {
            let Some(name) = self.written_binding(callee, call, &write.target) else {
                continue;
            };
            // A free name or a default's container is the module's
            // binding, whatever class body the call sits in; a name the
            // call passes is the one written there.
            let module = !matches!(
                self.bound_argument(callee, call, &write.target),
                PythonBoundArgument::Index(_)
            );
            let mut producers = Vec::new();
            if !write.rebinds {
                producers.extend(if module {
                    self.module_flow(&name)
                } else {
                    self.flow_vars.get(&name).copied()
                });
            }
            for origin in &write.origins {
                match self.bound_argument(callee, call, origin) {
                    PythonBoundArgument::Free => {
                        producers.extend(self.free_producer(origin));
                    }
                    PythonBoundArgument::Index(index) => {
                        producers.extend(arguments.get(index).into_iter().flatten().copied());
                    }
                    PythonBoundArgument::Default(default) => {
                        producers.extend(self.free_producer(&parameter_default_origin(&default)));
                    }
                    PythonBoundArgument::Unknown | PythonBoundArgument::Missing => {}
                }
            }
            if write.rebinds {
                self.end_default_binding(std::slice::from_ref(&name), false);
            }
            if !write.effects.is_empty() {
                let node = self.span_node(call.range);
                producers.push(self.stage_writer.value_stage(node, write.effects));
            }
            producers.sort_unstable();
            producers.dedup();
            let producer = match producers.as_slice() {
                [] => None,
                [producer] => Some(*producer),
                _ => match self.joined_value(call.range, &producers) {
                    Some(joined) => Some(joined),
                    None => continue,
                },
            };
            if module {
                self.set_module_flow(&name, producer);
            } else {
                match producer {
                    Some(producer) => self.flow_vars.insert(name, producer),
                    None => self.flow_vars.remove(&name),
                };
            }
        }
    }

    /// The writes the same-file call just walked left for it to bind.
    pub(in crate::python) fn take_pending_writes(
        &mut self,
        call: &ast::ExprCall,
    ) -> Option<(String, Vec<SummaryWrite>)> {
        self.pending_writes
            .take()
            .filter(|(range, _, _)| *range == call.range)
            .map(|(_, callee, writes)| (callee, writes))
    }
}
