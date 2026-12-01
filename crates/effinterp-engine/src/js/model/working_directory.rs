//! The working directory after a proven JavaScript chdir and its provenance.

use std::collections::HashMap;

use effinterp_proto::{ProvenanceKind, ProvenanceRef, ResourceExpr, ResourceIdentity};
use oxc_ast::ast::{CallExpression, Expression};
use oxc_span::Span;

use crate::js::call_arguments::argument_expr;
use crate::js::expression_values::unparen;
use crate::js::walker::JsWalker;
use crate::nest::Transition;
use crate::paths::fs_resource_uses_cwd;

impl<'a> JsWalker<'_, 'a> {
    /// The cwd the program runs in now: a proven chdir's target, else the
    /// runtime cwd it started with.
    pub(super) fn current_js_cwd(&self) -> Option<&str> {
        self.chdir.as_deref().or(self.runtime_cwd)
    }

    /// Point a child execution at the directory a proven chdir entered. That
    /// directory has no repository namespace.
    pub(super) fn after_chdir(&self, transition: Transition) -> Transition {
        match &self.chdir {
            Some(_) => transition
                .source_cwd(None)
                .runtime_cwd(None)
                .cwd(self.runtime_cwd_resource.clone(), self.cwd_node),
            None => transition,
        }
    }

    /// Move the program into `path`. Bindings that named a path relative to the
    /// old cwd are re-anchored to the new one; a cwd-relative binding whose
    /// relative form was not kept can no longer be resolved.
    pub(super) fn enter_directory(&mut self, path: String, span: Span) {
        let cwd = crate::paths::resolve_fs_path_with_cwd(&path, None);
        let substitution = HashMap::from([("cwd".to_string(), cwd.clone())]);
        for name in self.param_env.keys().cloned().collect::<Vec<_>>() {
            match self.cwd_param_env.get(&name) {
                Some(relative) if fs_resource_uses_cwd(relative) => {
                    let rebased = effinterp_proto::normalize_resource(
                        crate::summary::substitute_resource_expr(relative, &substitution),
                        effinterp_proto::PathPlatform::Posix,
                    );
                    self.param_env.insert(name, rebased);
                }
                Some(_) => {}
                None => {
                    self.param_env.remove(&name);
                }
            }
        }
        self.sync_module_source_strings();
        self.cwd_node = Some(self.span_node(span));
        self.runtime_cwd_resource = Some(cwd);
        self.chdir = Some(path);
    }

    /// The absolute directory `process.chdir(target)` (or Deno's `Deno.chdir`)
    /// enters when the walk can
    /// prove it: a literal target reached at module scope under no condition
    /// of this program. Any other chdir stays an unresolved call, since later
    /// relative paths would no longer have a single cwd.
    pub(super) fn proven_chdir(&self, call: &CallExpression<'a>) -> Option<String> {
        let Expression::StaticMemberExpression(member) = unparen(&call.callee) else {
            return None;
        };
        let Expression::Identifier(receiver) = unparen(&member.object) else {
            return None;
        };
        let owned = match receiver.name.as_str() {
            "process" => {
                self.process_runtime && !self.bindings.member_was_reassigned("process.chdir")
            }
            name => self.js_runtime_global_module(name) == Some("deno"),
        };
        if member.property.name != "chdir"
            || !owned
            || self.function_depth != 0
            || self.builder.condition_depth() != self.entry_condition_depth
            || call.arguments.len() != 1
        {
            return None;
        }
        let target = self.js_expression_word(argument_expr(&call.arguments[0])?);
        match crate::paths::resolve_fs_path_with_cwd(
            target.as_literal()?,
            self.runtime_cwd_resource.clone(),
        ) {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } if path.starts_with('/') => Some(path),
            _ => None,
        }
    }

    /// Attach cwd and host environment provenance only where the operand used them.
    pub(super) fn span_with_cwd_and_environment(
        &mut self,
        span: Span,
        uses_cwd: bool,
        host_environment: &[ProvenanceRef],
    ) -> ProvenanceRef {
        let mut antecedents = self.scope.as_slice().to_vec();
        if uses_cwd {
            antecedents.extend(self.cwd_node);
        }
        antecedents.extend_from_slice(host_environment);
        self.builder.node(
            ProvenanceKind::SourceSpan {
                start: span.start,
                end: span.end,
            },
            &antecedents,
        )
    }
}
