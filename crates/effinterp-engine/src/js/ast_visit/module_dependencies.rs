//! Following classified JavaScript module loads during the effect walk.

use oxc_ast::ast::{
    ExportAllDeclaration, ExportNamedDeclaration, Expression, ImportDeclaration, ImportExpression,
    TSImportEqualsDeclaration,
};
use oxc_ast_visit::{Visit, walk};

use crate::control_flow::{ControlExit, SiteFacts};
use crate::js::control;
use crate::js::is_node_builtin_module;
use crate::js::literal_members;
use crate::js::module_load;
use crate::js::walker::JsWalker;
use crate::nest::dependency_sources::DependencyLoad;

impl<'a> JsWalker<'_, 'a> {
    /// Follow a classified module load, or record a dependency gap when its specifier is unknown.
    /// A walk that leaves dependency resolution to the linker records neither.
    pub(super) fn follow_module(&mut self, specifier: Option<&str>, kind: DependencyLoad) {
        if !self.nest.follows_js_dependencies(self.builder) {
            return;
        }
        let fallback = match kind {
            DependencyLoad::Static => "<unresolved static module>",
            DependencyLoad::Require => "<dynamic require specifier>",
            DependencyLoad::DynamicImport => "<dynamic import specifier>",
        };
        let specifier = specifier.unwrap_or(fallback);
        if is_node_builtin_module(specifier) {
            return;
        }
        self.nest
            .follow_dependency(self.builder, specifier, "js", kind);
    }

    /// Record a dependency gap for a stored loader even when no later call is classified.
    pub(super) fn note_untracked_loader(&mut self, span: oxc_span::Span) {
        if self.module_loads.stored_loader_gap((span.start, span.end)) {
            self.follow_module(None, DependencyLoad::Require);
        }
    }

    /// Resolve the specifier at the argument's evaluation point, using the first element for apply.
    pub(super) fn module_argument_specifier(
        &self,
        expr: &Expression<'_>,
        apply: bool,
    ) -> Option<String> {
        let expr = if apply {
            literal_members::array_element(expr, 0)?
        } else {
            expr
        };
        self.module_loads
            .resolved_loader_specifier(expr)
            .or_else(|| {
                self.js_expression_word(expr)
                    .as_literal()
                    .map(str::to_string)
            })
    }

    fn record_static_load(&mut self, span: oxc_span::Span, specifier: &str) {
        self.follow_module(Some(specifier), DependencyLoad::Static);
        let mut facts = SiteFacts::known(Vec::new());
        if !is_node_builtin_module(specifier) {
            facts.exit = Some(ControlExit::Import {
                module: specifier.to_string(),
            });
        }
        self.builder
            .control_site(self.control_source, false, control::span(span), facts);
    }

    /// A static import registers its module before walking the declaration.
    pub(super) fn walk_js_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        self.record_static_load(it.span, module_load::static_import(it));
        walk::walk_import_declaration(self, it);
    }

    /// A named export loads a module only when it has a source specifier.
    pub(super) fn walk_js_export_named_declaration(&mut self, it: &ExportNamedDeclaration<'a>) {
        if let Some(specifier) = module_load::static_export_named(it) {
            self.record_static_load(it.span, specifier);
        }
        walk::walk_export_named_declaration(self, it);
    }

    /// A star re-export registers its source module as a static load.
    pub(super) fn walk_js_export_all_declaration(&mut self, it: &ExportAllDeclaration<'a>) {
        self.record_static_load(it.span, module_load::static_export_all(it));
        walk::walk_export_all_declaration(self, it);
    }

    /// TypeScript import-equals follows a require and records a static control exit.
    pub(super) fn walk_js_ts_import_equals_declaration(
        &mut self,
        it: &TSImportEqualsDeclaration<'a>,
    ) {
        if let Some(specifier) = module_load::import_equals_specifier(it) {
            self.follow_module(Some(specifier), DependencyLoad::Require);
            let mut facts = SiteFacts::known(Vec::new());
            if !is_node_builtin_module(specifier) {
                facts.exit = Some(ControlExit::Import {
                    module: specifier.to_string(),
                });
            }
            self.builder
                .control_site(self.control_source, false, control::span(it.span), facts);
        }
        walk::walk_ts_import_equals_declaration(self, it);
    }

    /// Resolve a dynamic import specifier after evaluating the source and before visiting the options.
    pub(super) fn walk_js_import_expression(&mut self, it: &ImportExpression<'a>) {
        self.visit_expression(&it.source);
        let specifier = self
            .module_loads
            .resolved_loader_specifier(&it.source)
            .or_else(|| {
                self.js_expression_word(&it.source)
                    .as_literal()
                    .map(str::to_string)
            });
        if let Some(options) = &it.options {
            self.visit_expression(options);
        }
        if let Some(specifier) = specifier.as_deref() {
            self.follow_module(Some(specifier), DependencyLoad::DynamicImport);
        } else if self.nest.follows_js_dependencies(self.builder)
            && !self
                .bindings
                .dynamic_imports
                .imports_only_builtins(it.span.start)
        {
            self.follow_module(None, DependencyLoad::DynamicImport);
        } else if !self
            .bindings
            .dynamic_imports
            .is_literal_import(it.span.start)
        {
            self.opaque(it.span, "dynamic import target");
        }
    }
}
