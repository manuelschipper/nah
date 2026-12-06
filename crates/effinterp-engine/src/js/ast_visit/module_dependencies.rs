//! Following classified JavaScript module loads during the effect walk.

use oxc_ast::ast::{
    ExportAllDeclaration, ExportNamedDeclaration, Expression, ImportAttributeKey,
    ImportDeclaration, ImportExpression, TSImportEqualsDeclaration, WithClause,
};
use oxc_ast_visit::{Visit, walk};

use crate::control_flow::{ControlExit, SiteFacts};
use crate::js::control;
use crate::js::expression_values::unparen;
use crate::js::is_node_builtin_module;
use crate::js::literal_members;
use crate::js::model::runtime_bindings::JsRuntime;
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
            DependencyLoad::DataImport | DependencyLoad::DynamicImport => {
                "<dynamic import specifier>"
            }
        };
        let specifier = specifier.unwrap_or(fallback);
        if is_node_builtin_module(specifier) {
            return;
        }
        self.nest
            .follow_js_dependency(self.builder, specifier, kind);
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

    fn follow_js_import(&mut self, specifier: &str, kind: DependencyLoad, format: JsImportFormat) {
        let extension = std::path::Path::new(specifier)
            .extension()
            .and_then(|ext| ext.to_str());
        match format {
            JsImportFormat::Data => self.follow_module(Some(specifier), DependencyLoad::DataImport),
            JsImportFormat::Default if extension == Some("json") => {
                self.follow_module(Some(specifier), DependencyLoad::DataImport);
            }
            JsImportFormat::Default
                if self.runtime != JsRuntime::Node
                    || matches!(
                        extension,
                        None | Some("js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "wasm")
                    )
                    || (self.builder.launching_command() == Some("tsx")
                        && matches!(extension, Some("jsx" | "tsx"))) =>
            {
                self.follow_module(Some(specifier), kind);
            }
            _ if self.nest.follows_js_dependencies(self.builder) => {
                self.nest
                    .record_js_dependency_request(self.builder, specifier);
            }
            _ => {}
        }
    }

    fn record_static_load(
        &mut self,
        span: oxc_span::Span,
        specifier: &str,
        format: JsImportFormat,
        type_only: bool,
    ) {
        let runtime_load = !type_only || !self.builder.current_execution_is_launched_source();
        if runtime_load {
            self.follow_js_import(specifier, DependencyLoad::Static, format);
        }
        let mut facts = SiteFacts::known(Vec::new());
        if runtime_load && !is_node_builtin_module(specifier) {
            facts.exit = Some(ControlExit::Import {
                module: specifier.to_string(),
            });
        }
        self.builder
            .control_site(self.control_source, false, control::span(span), facts);
    }

    /// A static import registers its module before walking the declaration.
    pub(super) fn walk_js_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        let format = if it.phase.is_some() {
            JsImportFormat::Data
        } else {
            static_import_format(it.with_clause.as_deref())
        };
        self.record_static_load(
            it.span,
            module_load::static_import(it),
            format,
            it.import_kind.is_type(),
        );
        walk::walk_import_declaration(self, it);
    }

    /// A named export loads a module only when it has a source specifier.
    pub(super) fn walk_js_export_named_declaration(&mut self, it: &ExportNamedDeclaration<'a>) {
        if let Some(specifier) = module_load::static_export_named(it) {
            self.record_static_load(
                it.span,
                specifier,
                static_import_format(it.with_clause.as_deref()),
                it.export_kind.is_type(),
            );
        }
        walk::walk_export_named_declaration(self, it);
    }

    /// A star re-export registers its source module as a static load.
    pub(super) fn walk_js_export_all_declaration(&mut self, it: &ExportAllDeclaration<'a>) {
        self.record_static_load(
            it.span,
            module_load::static_export_all(it),
            static_import_format(it.with_clause.as_deref()),
            it.export_kind.is_type(),
        );
        walk::walk_export_all_declaration(self, it);
    }

    /// TypeScript import-equals follows a require and records a static control exit.
    pub(super) fn walk_js_ts_import_equals_declaration(
        &mut self,
        it: &TSImportEqualsDeclaration<'a>,
    ) {
        if let Some(specifier) = module_load::import_equals_specifier(it) {
            let runtime_load =
                !it.import_kind.is_type() || !self.builder.current_execution_is_launched_source();
            if runtime_load {
                self.follow_module(Some(specifier), DependencyLoad::Require);
            }
            let mut facts = SiteFacts::known(Vec::new());
            if runtime_load && !is_node_builtin_module(specifier) {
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
            let format = if it.phase.is_some() {
                JsImportFormat::Data
            } else if let Some(options) = &it.options {
                dynamic_import_format(options)
            } else {
                JsImportFormat::Default
            };
            self.follow_js_import(specifier, DependencyLoad::DynamicImport, format);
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

/// Import attributes establish a data format independently of the filename.
/// An unknown format cannot establish an executable source selection.
#[derive(Clone, Copy)]
enum JsImportFormat {
    Default,
    Data,
    Unresolved,
}

fn import_attribute_format(value: &str) -> JsImportFormat {
    match value {
        "json" | "text" => JsImportFormat::Data,
        _ => JsImportFormat::Unresolved,
    }
}

fn static_import_format(clause: Option<&WithClause<'_>>) -> JsImportFormat {
    match clause
        .map(|clause| clause.with_entries.as_slice())
        .unwrap_or_default()
    {
        [] => JsImportFormat::Default,
        [attribute]
            if match &attribute.key {
                ImportAttributeKey::Identifier(key) => key.name.as_str() == "type",
                ImportAttributeKey::StringLiteral(key) => key.value.as_str() == "type",
            } =>
        {
            import_attribute_format(attribute.value.value.as_str())
        }
        _ => JsImportFormat::Unresolved,
    }
}

/// An absent attributes property, or an empty attributes literal, keeps the
/// default loader. An unknown overriding property or spread is not absence.
fn dynamic_import_format(options: &Expression<'_>) -> JsImportFormat {
    use literal_members::ObjectPropertyProjection;
    let attributes = match literal_members::object_property_projection(options, "with") {
        ObjectPropertyProjection::Missing => {
            literal_members::object_property_projection(options, "assert")
        }
        projection => projection,
    };
    match attributes {
        ObjectPropertyProjection::Missing => JsImportFormat::Default,
        ObjectPropertyProjection::Value(attributes) => match unparen(attributes) {
            Expression::ObjectExpression(object) if object.properties.is_empty() => {
                JsImportFormat::Default
            }
            _ => literal_members::object_property(attributes, "type")
                .and_then(|value| match unparen(value) {
                    Expression::StringLiteral(value) => {
                        Some(import_attribute_format(value.value.as_str()))
                    }
                    _ => None,
                })
                .unwrap_or(JsImportFormat::Unresolved),
        },
        ObjectPropertyProjection::Unbounded => JsImportFormat::Unresolved,
    }
}
