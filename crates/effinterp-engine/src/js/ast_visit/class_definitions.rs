//! Effects reached while evaluating a JavaScript class definition.

use std::collections::HashSet;

use oxc_ast::ast::{
    AccessorProperty, Class, ClassType, MethodDefinition, PropertyDefinition, StaticBlock,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::js::bindings::collect_scope_binding_names;
use crate::js::callable_bindings::CallableBinding;
use crate::js::plus_coercion::plus_coercion_binding_name;
use crate::js::walker::JsWalker;

impl<'a> JsWalker<'_, 'a> {
    /// A named class expression shadows its name inside the definition, and subclasses inherit known coercion callbacks.
    pub(super) fn walk_js_class(&mut self, it: &Class<'a>) {
        let scope_entry = self.source_string_state();
        let mut shadowed = HashSet::new();
        if it.r#type == ClassType::ClassExpression
            && let Some(id) = &it.id
        {
            shadowed.insert(id.name.as_str().to_string());
        }
        self.mark_source_bindings_unbounded(&shadowed);
        let inherited_plus_coercion = it.super_class.as_ref().and_then(|super_class| {
            self.plus_coercion_binding(super_class, &self.callable_env, &self.aggregate_aliases)
        });
        if let Some(CallableBinding::PlusCoercion(owner_span)) = inherited_plus_coercion {
            self.class_super_plus_coercions
                .insert(it.span.start, owner_span);
        } else {
            self.class_super_plus_coercions.remove(&it.span.start);
        }
        self.instantiable_classes.push(
            !self
                .bindings
                .uninstantiated_classes
                .contains(&it.span.start),
        );
        walk::walk_class(self, it);
        self.instantiable_classes.pop();
        self.restore_source_string_names(&scope_entry, &shadowed);
        if it.r#type == ClassType::ClassDeclaration
            && let Some(id) = &it.id
        {
            let binding = if self.class_has_plus_coercion_callbacks(it.span.start)
                || inherited_plus_coercion.is_some()
            {
                CallableBinding::PlusCoercion(it.span.start)
            } else {
                CallableBinding::Unbounded
            };
            self.callable_env
                .insert(plus_coercion_binding_name(id.name.as_str()), binding);
            self.sync_module_source_strings();
        }
        if it.super_class.is_some() {
            self.retain_exception_source_state(it.span());
        }
    }

    /// A computed method key can throw during class definition.
    pub(super) fn walk_js_method_definition(&mut self, it: &MethodDefinition<'a>) {
        walk::walk_method_definition(self, it);
        if it.computed {
            self.retain_exception_source_state(it.span());
        }
    }

    /// A static initializer runs at definition time, while an instance initializer depends on possible instantiation.
    pub(super) fn walk_js_property_definition(&mut self, it: &PropertyDefinition<'a>) {
        self.visit_decorators(&it.decorators);
        self.visit_property_key(&it.key);
        if it.computed {
            self.retain_exception_source_state(it.span());
        }
        if let Some(type_annotation) = &it.type_annotation {
            self.visit_ts_type_annotation(type_annotation);
        }
        if let Some(value) = &it.value {
            if it.r#static {
                self.visit_expression(value);
            } else if self.instantiable_classes.last() == Some(&true) {
                self.instance_field_initializer(value);
            }
        }
    }

    /// Visit accessor decorators and keys before evaluating the initializer.
    pub(super) fn walk_js_accessor_property(&mut self, it: &AccessorProperty<'a>) {
        self.visit_decorators(&it.decorators);
        self.visit_property_key(&it.key);
        if it.computed {
            self.retain_exception_source_state(it.span());
        }
        if let Some(type_annotation) = &it.type_annotation {
            self.visit_ts_type_annotation(type_annotation);
        }
        if let Some(value) = &it.value {
            if it.r#static {
                self.visit_expression(value);
            } else if self.instantiable_classes.last() == Some(&true) {
                self.instance_field_initializer(value);
            }
        }
    }

    /// Restore bindings declared by the static block when its execution ends.
    pub(super) fn walk_js_static_block(&mut self, it: &StaticBlock<'a>) {
        let scope_entry = self.source_string_state();
        let mut shadowed = HashSet::new();
        for statement in &it.body {
            if let Some(declaration) = statement.as_declaration() {
                collect_scope_binding_names(declaration, true, &mut shadowed);
            }
        }
        self.mark_source_bindings_unbounded(&shadowed);
        self.shadow_bindings(it.span, &shadowed);
        walk::walk_static_block(self, it);
        self.unshadow_bindings();
        self.restore_source_string_names(&scope_entry, &shadowed);
    }
}
