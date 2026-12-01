//! Environment effects from JavaScript member reads and assignment targets.

use oxc_ast::ast::{AssignmentTarget, ComputedMemberExpression, StaticMemberExpression};
use oxc_ast_visit::walk;
use oxc_span::GetSpan;

use crate::js::literal_members::literal_property_name;
use crate::js::resolve;
use crate::js::walker::JsWalker;

impl<'a> JsWalker<'_, 'a> {
    /// A known environment write target contributes no member read.
    pub(super) fn walk_js_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        // `process.env.X` or an alias read. Writes are handled on the
        // assignment target and excluded here.
        let before = self.builder.effects_len();
        if self.charge(it.span)
            && (resolve::is_process_env(&it.object) || self.is_process_environment(&it.object))
            && !self.env_write_spans.contains(&it.span.start)
        {
            if self.process_runtime || self.is_process_environment(&it.object) {
                self.env_effect(
                    "environment.read",
                    it.property.name.as_str(),
                    false,
                    it.span,
                );
            } else {
                self.unsupported_process_receiver(it.span);
            }
        }
        let after = self.builder.effects_len();
        self.new_stage(it.span, before, after);
        walk::walk_static_member_expression(self, it);
        if !resolve::is_process_env(&it.object)
            && !self.is_process_environment(&it.object)
            && self.call_callee != Some(it.span)
        {
            self.check_environment_member(&it.object, it.property.name == "length", it.span);
        }
        self.retain_exception_source_state(it.span());
    }

    /// An unresolved environment key gives a whole-environment read and a dynamic boundary.
    pub(super) fn walk_js_computed_member_expression(&mut self, it: &ComputedMemberExpression<'a>) {
        let before = self.builder.effects_len();
        if self.charge(it.span)
            && (resolve::is_process_env(&it.object) || self.is_process_environment(&it.object))
            && !self.env_write_spans.contains(&it.span.start)
        {
            if self.process_runtime || self.is_process_environment(&it.object) {
                if let Some(name) = literal_property_name(&it.expression) {
                    self.env_effect("environment.read", &name, false, it.span);
                } else {
                    self.unknown_env_effect("environment.read", false, it.span);
                    self.unmodeled_dynamic(it.span, "environment member key is unresolved");
                }
            } else {
                self.unsupported_process_receiver(it.span);
            }
        }
        let after = self.builder.effects_len();
        self.new_stage(it.span, before, after);
        walk::walk_computed_member_expression(self, it);
        if !resolve::is_process_env(&it.object)
            && !self.is_process_environment(&it.object)
            && self.call_callee != Some(it.span)
        {
            self.check_environment_member(
                &it.object,
                literal_property_name(&it.expression).as_deref() == Some("length"),
                it.span,
            );
        }
        self.retain_exception_source_state(it.span());
    }

    /// A direct process environment target records its write before the target walk.
    pub(super) fn walk_js_assignment_target(&mut self, it: &AssignmentTarget<'a>) {
        if let Some(member) = it.as_member_expression()
            && self.is_process_environment(member.object())
            && !resolve::is_process_env(member.object())
        {
            self.check_environment_member(member.object(), false, it.span());
        }
        if let AssignmentTarget::StaticMemberExpression(m) = it
            && let Some(name) = resolve::process_env_name(m)
        {
            if self.process_runtime {
                self.env_effect("environment.write", &name, false, m.span);
            } else {
                self.unsupported_process_receiver(m.span);
            }
        }
        if let AssignmentTarget::ComputedMemberExpression(m) = it
            && resolve::is_process_env(&m.object)
        {
            if self.process_runtime {
                if let Some(name) = literal_property_name(&m.expression) {
                    self.env_effect("environment.write", &name, false, m.span);
                } else {
                    self.unknown_env_effect("environment.write", false, m.span);
                }
            } else {
                self.unsupported_process_receiver(m.span);
            }
        }
        walk::walk_assignment_target(self, it);
    }
}
