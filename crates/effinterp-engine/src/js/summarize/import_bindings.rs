use std::collections::HashSet;

use oxc_ast::ast::{
    AssignmentTarget, BindingPattern, Declaration, Expression, FunctionBody, ImportDeclaration,
    ImportDeclarationSpecifier, ImportExpression, Program, Statement, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};

use crate::js::MAX_WALK_DEPTH;
use crate::js::expression_values::unparen;
use crate::js::resolve;
use crate::module_summary::{FunctionEntry, ImportBinding, ModuleLoadEvidence, ModuleLoadKind};

/// Collect import bindings in source order, including binding counts used to
/// exclude ambiguous names when the callable surface has been collected.
pub(super) fn collect_import_bindings(
    program: &Program<'_>,
    semantic: &oxc_semantic::Semantic<'_>,
) -> JsImportCollector {
    let mut imports = JsImportCollector {
        global_require: crate::js::module_load::global_require_spans(semantic),
        ..Default::default()
    };
    imports.visit_program(program);
    imports
}

/// Collects import bindings in source order.
#[derive(Default)]
pub(super) struct JsImportCollector {
    /// References to the global `require`. A call of a binding that shadows
    /// it loads nothing.
    pub(super) global_require: HashSet<u32>,
    imports: Vec<ImportBinding>,
    exports: Vec<ImportBinding>,
    /// `export { local as exported }` declarations resolved after imports have
    /// all been collected.
    pub(super) local_exports: Vec<(String, String)>,
    /// Names declared by `export const` whose confirmed aliases are exported.
    pub(super) exported_declarations: HashSet<String>,
    /// `const X = wrap('fs', _fs)` candidates: X may alias the external module
    /// (or the one named external export) `_fs` was bound to. Confirmed only
    /// when X is never rebound.
    aliases: Vec<(String, String, Option<String>)>,
    /// How many times each identifier is bound (declarator or assignment); a
    /// name bound more than once is ambiguous and never aliases.
    pub(super) bound: std::collections::HashMap<String, u32>,
    module_loads: Vec<ModuleLoadEvidence>,
    function_depth: u32,
    walk_depth: u32,
}

impl JsImportCollector {
    /// Keep CommonJS forwards as imports as well as exports so the linker follows them.
    pub(super) fn record_commonjs_exports(
        &mut self,
        commonjs_local: Vec<(String, String)>,
        commonjs_forwards: Vec<ImportBinding>,
    ) {
        self.local_exports.extend(commonjs_local);
        for forward in commonjs_forwards {
            self.module_loads.push(ModuleLoadEvidence {
                local: forward.local.clone(),
                module: forward.module.clone(),
                kind: ModuleLoadKind::CommonJs,
            });
            self.imports.push(forward.clone());
            self.exports.push(forward);
        }
    }

    /// A rebinding invalidates named imports and wrapped aliases. A wrapped
    /// alias also needs the callable surface to rule out a local definition.
    pub(super) fn finish_import_bindings(
        mut self,
        functions: &[FunctionEntry],
    ) -> (
        Vec<ImportBinding>,
        Vec<ImportBinding>,
        Vec<ModuleLoadEvidence>,
    ) {
        // Confirm wrapped-const aliases: only a name bound exactly once, not
        // otherwise imported, and not a function of this module aliases the
        // wrapped external module. A rebound name stays unresolved.
        let mut import_bindings = self.imports;
        import_bindings.retain(|binding| {
            binding.local.is_empty()
                || binding.local == "*"
                || self.bound.get(&binding.local).copied().unwrap_or(1) == 1
        });
        self.module_loads.retain(|load| {
            import_bindings
                .iter()
                .any(|binding| binding.local == load.local && binding.module == load.module)
        });
        let mut export_bindings = self.exports;
        for (exported, local) in &self.local_exports {
            if let Some(import) = import_bindings
                .iter()
                .find(|binding| binding.local == *local)
            {
                let mut export = import.clone();
                export.local = exported.clone();
                export_bindings.push(export);
            }
        }
        for (name, module, imported) in self.aliases {
            if self.bound.get(&name) == Some(&1)
                && !import_bindings.iter().any(|b| b.local == name)
                && !functions.iter().any(|f| f.name == name)
            {
                let binding = ImportBinding {
                    local: name,
                    module,
                    imported,
                };
                if self.exported_declarations.contains(&binding.local) {
                    export_bindings.push(binding.clone());
                }
                import_bindings.push(binding);
            }
        }

        (import_bindings, export_bindings, self.module_loads)
    }

    /// The external binding an identifier names — a whole-module
    /// (namespace/default/require) or named import of a non-relative
    /// specifier — as `(module, imported)`.
    fn external_binding(&self, name: &str) -> Option<(String, Option<String>)> {
        self.imports
            .iter()
            .find(|b| b.local == name && !b.module.starts_with('.'))
            .map(|b| (b.module.clone(), b.imported.clone()))
    }
}

impl<'a> Visit<'a> for JsImportCollector {
    fn visit_expression(&mut self, it: &Expression<'a>) {
        if self.walk_depth >= MAX_WALK_DEPTH {
            return;
        }
        self.walk_depth += 1;
        walk::walk_expression(self, it);
        self.walk_depth -= 1;
    }

    fn visit_statement(&mut self, it: &Statement<'a>) {
        if self.walk_depth >= MAX_WALK_DEPTH {
            return;
        }
        self.walk_depth += 1;
        walk::walk_statement(self, it);
        self.walk_depth -= 1;
    }

    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        let module = resolve::canonical_js_module(crate::js::module_load::static_import(it));
        let Some(specifiers) = &it.specifiers else {
            // `import '@pkg/cli'` loads the module for its top-level effects.
            self.imports.push(ImportBinding {
                local: String::new(),
                module,
                imported: None,
            });
            return;
        };
        for spec in specifiers {
            match spec {
                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                    *self
                        .bound
                        .entry(s.local.name.as_str().to_string())
                        .or_default() += 1;
                    self.imports.push(ImportBinding {
                        local: s.local.name.as_str().to_string(),
                        module: module.clone(),
                        imported: Some(s.imported.name().as_str().to_string()),
                    })
                }
                ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => {
                    *self
                        .bound
                        .entry(s.local.name.as_str().to_string())
                        .or_default() += 1;
                    self.imports.push(ImportBinding {
                        local: s.local.name.as_str().to_string(),
                        module: module.clone(),
                        imported: Some("default".to_string()),
                    })
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => {
                    *self
                        .bound
                        .entry(s.local.name.as_str().to_string())
                        .or_default() += 1;
                    self.imports.push(ImportBinding {
                        local: s.local.name.as_str().to_string(),
                        module: module.clone(),
                        imported: None,
                    })
                }
            }
        }
    }

    // `import('mod')` / `await import('mod')` loads the module. A bound form
    // (`const { init } = await import('./x')`) is also recorded on the
    // declarator; the empty-local binding here still executes the target.
    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        if let Expression::StringLiteral(s) = &it.source {
            self.imports.push(ImportBinding {
                local: String::new(),
                module: resolve::canonical_js_module(s.value.as_str()),
                imported: None,
            });
        }
        walk::walk_import_expression(self, it);
    }

    // `export { fs } from './vendor.ts'` re-exports names without a local
    // binding; recorded as import bindings so cross-file resolution can chase
    // the exported name into its defining module.
    fn visit_export_named_declaration(&mut self, it: &oxc_ast::ast::ExportNamedDeclaration<'a>) {
        if let Some(module) = crate::js::module_load::static_export_named(it) {
            let module = resolve::canonical_js_module(module);
            for spec in &it.specifiers {
                let binding = ImportBinding {
                    local: spec.exported.name().as_str().to_string(),
                    module: module.clone(),
                    imported: Some(spec.local.name().as_str().to_string()),
                };
                self.imports.push(binding.clone());
                self.exports.push(binding);
            }
        } else {
            for spec in &it.specifiers {
                self.local_exports.push((
                    spec.exported.name().as_str().to_string(),
                    spec.local.name().as_str().to_string(),
                ));
            }
            if let Some(Declaration::VariableDeclaration(variable)) = &it.declaration {
                for declarator in &variable.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &declarator.id {
                        self.exported_declarations
                            .insert(id.name.as_str().to_string());
                    }
                }
            }
        }
        walk::walk_export_named_declaration(self, it);
    }

    // `export * from './core.ts'`: every name of the target is re-exported.
    // Recorded under the reserved local "*" — never a real lookup key, but the
    // resolver follows it when a name is not bound directly.
    fn visit_export_all_declaration(&mut self, it: &oxc_ast::ast::ExportAllDeclaration<'a>) {
        let module = resolve::canonical_js_module(crate::js::module_load::static_export_all(it));
        let local = match &it.exported {
            Some(name) => name.name().as_str().to_string(),
            None => "*".to_string(),
        };
        let binding = ImportBinding {
            local,
            module,
            imported: None,
        };
        self.imports.push(binding.clone());
        self.exports.push(binding);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if self.function_depth == 0 {
            count_binding_pattern(&it.id, &mut self.bound);
        }
        if let Some(init) = &it.init
            && let Some(module) = resolve::js_initializer_module(init)
            && (resolve::require_module(init).is_none() || loads_global(init, &self.global_require))
        {
            let commonjs = resolve::require_module(init).is_some();
            match &it.id {
                BindingPattern::BindingIdentifier(id) => {
                    let local = id.name.as_str().to_string();
                    if commonjs {
                        self.module_loads.push(ModuleLoadEvidence {
                            local: local.clone(),
                            module: module.clone(),
                            kind: ModuleLoadKind::CommonJs,
                        });
                    }
                    self.imports.push(ImportBinding {
                        local,
                        module,
                        imported: None,
                    })
                }
                BindingPattern::ObjectPattern(obj) => {
                    for prop in &obj.properties {
                        if let (Some(key), BindingPattern::BindingIdentifier(local)) =
                            (prop.key.static_name(), &prop.value)
                        {
                            let local = local.name.as_str().to_string();
                            if commonjs {
                                self.module_loads.push(ModuleLoadEvidence {
                                    local: local.clone(),
                                    module: module.clone(),
                                    kind: ModuleLoadKind::CommonJs,
                                });
                            }
                            self.imports.push(ImportBinding {
                                local,
                                module: module.clone(),
                                imported: Some(key.to_string()),
                            });
                        }
                    }
                }
                _ => {}
            }
        } else if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&it.id, &it.init)
            && let Expression::CallExpression(call) = unparen(init)
        {
            // `export const fs = wrap('fs', _fs)` (zx's vendored wrappers):
            // a const initialized by a call handed exactly one external
            // import aliases what that import was bound to — the whole module
            // for a namespace import, one export for a named import. More
            // than one wrapped import is ambiguous and never aliases.
            let mut wrapped: Vec<(String, Option<String>)> = Vec::new();
            for arg in &call.arguments {
                if let Some(Expression::Identifier(a)) = arg.as_expression().map(unparen)
                    && let Some(binding) = self.external_binding(a.name.as_str())
                {
                    wrapped.push(binding);
                }
            }
            if let [(module, imported)] = wrapped.as_slice() {
                self.aliases.push((
                    id.name.as_str().to_string(),
                    module.clone(),
                    imported.clone(),
                ));
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_assignment_target(&mut self, it: &AssignmentTarget<'a>) {
        if self.function_depth == 0
            && let AssignmentTarget::AssignmentTargetIdentifier(id) = it
        {
            *self.bound.entry(id.name.as_str().to_string()).or_default() += 1;
        }
        walk::walk_assignment_target(self, it);
    }

    fn visit_function_body(&mut self, it: &FunctionBody<'a>) {
        self.function_depth += 1;
        walk::walk_function_body(self, it);
        self.function_depth -= 1;
    }
}

/// Whether the `require` call of `expr`, or of the object of `expr` when it
/// reads a member (`require('x').y`), calls the global loader.
pub(super) fn loads_global(expr: &Expression<'_>, global_require: &HashSet<u32>) -> bool {
    let call = match unparen(expr) {
        Expression::StaticMemberExpression(member) => &member.object,
        _ => expr,
    };
    resolve::require_callee(call).is_some_and(|start| global_require.contains(&start))
}

/// Read the syntax of a CommonJS required member. Callers check global loader evidence where needed.
pub(super) fn commonjs_required_member(expr: &Expression<'_>) -> Option<(String, String)> {
    let Expression::StaticMemberExpression(member) = unparen(expr) else {
        return None;
    };
    Some((
        resolve::require_module(&member.object)?,
        member.property.name.as_str().to_string(),
    ))
}

fn count_binding_pattern(
    pattern: &BindingPattern<'_>,
    bound: &mut std::collections::HashMap<String, u32>,
) {
    match pattern {
        BindingPattern::BindingIdentifier(id) => {
            *bound.entry(id.name.as_str().to_string()).or_default() += 1;
        }
        BindingPattern::ObjectPattern(object) => {
            for property in &object.properties {
                count_binding_pattern(&property.value, bound);
            }
            if let Some(rest) = &object.rest {
                count_binding_pattern(&rest.argument, bound);
            }
        }
        BindingPattern::ArrayPattern(array) => {
            for element in array.elements.iter().flatten() {
                count_binding_pattern(element, bound);
            }
            if let Some(rest) = &array.rest {
                count_binding_pattern(&rest.argument, bound);
            }
        }
        BindingPattern::AssignmentPattern(assignment) => {
            count_binding_pattern(&assignment.left, bound)
        }
    }
}
