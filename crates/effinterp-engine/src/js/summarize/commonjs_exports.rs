use std::collections::{BTreeMap, HashSet};

use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, BindingPattern, Declaration, Expression, Program,
    Statement, StaticMemberExpression,
};
use oxc_ast_visit::{Visit, walk};

use super::import_bindings::{commonjs_required_member, loads_global};
use crate::js::MAX_WALK_DEPTH;
use crate::js::bindings::binding_declares;
use crate::js::expression_values::unparen;
use crate::js::resolve;
use crate::module_summary::ImportBinding;

/// A whole CommonJS export replacement clears earlier names and forwards.
/// A conditional replacement needs a later top-level assignment to settle
/// the default callable. A deferred replacement leaves it unresolved.
pub(super) fn commonjs_exports(
    program: &Program,
    global_require: &HashSet<u32>,
) -> (Vec<(String, String)>, Vec<ImportBinding>) {
    let mut out = BTreeMap::new();
    let mut forwards = Vec::new();
    let mut module_is_runtime = true;
    let mut exports_is_runtime = true;
    for statement in &program.body {
        if let Some(Declaration::FunctionDeclaration(function)) = statement.as_declaration()
            && let Some(id) = &function.id
        {
            exports_is_runtime &= id.name.as_str() != "exports";
            module_is_runtime &= id.name.as_str() != "module";
        }
    }
    for statement in &program.body {
        match statement.as_declaration() {
            Some(Declaration::VariableDeclaration(variable)) => {
                for declarator in &variable.declarations {
                    match &declarator.id {
                        BindingPattern::BindingIdentifier(id) => match id.name.as_str() {
                            "exports" => {
                                if let Some(init) = &declarator.init {
                                    exports_is_runtime = match unparen(init) {
                                        Expression::Identifier(id)
                                            if id.name.as_str() == "exports" =>
                                        {
                                            exports_is_runtime
                                        }
                                        Expression::StaticMemberExpression(member)
                                            if module_is_runtime && is_module_exports(member) =>
                                        {
                                            true
                                        }
                                        _ => false,
                                    };
                                }
                            }
                            "module" => {
                                if let Some(init) = &declarator.init {
                                    module_is_runtime = matches!(
                                        unparen(init),
                                        Expression::Identifier(id)
                                            if id.name.as_str() == "module"
                                    );
                                }
                            }
                            _ => {}
                        },
                        pattern => {
                            if binding_declares(pattern, "exports") {
                                exports_is_runtime = false;
                            }
                            if binding_declares(pattern, "module") {
                                module_is_runtime = false;
                            }
                        }
                    }
                }
                continue;
            }
            Some(Declaration::FunctionDeclaration(function)) => {
                if let Some(id) = &function.id {
                    exports_is_runtime &= id.name.as_str() != "exports";
                    module_is_runtime &= id.name.as_str() != "module";
                }
                continue;
            }
            Some(Declaration::ClassDeclaration(class)) => {
                if let Some(id) = &class.id {
                    exports_is_runtime &= id.name.as_str() != "exports";
                    module_is_runtime &= id.name.as_str() != "module";
                }
                continue;
            }
            _ => {}
        }
        let Statement::ExpressionStatement(statement) = statement else {
            continue;
        };
        let Expression::AssignmentExpression(assignment) = unparen(&statement.expression) else {
            continue;
        };
        if !assignment.operator.is_assign() {
            continue;
        }
        match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => match id.name.as_str() {
                "exports" => {
                    exports_is_runtime = module_is_runtime
                        && matches!(
                            unparen(&assignment.right),
                            Expression::StaticMemberExpression(member) if is_module_exports(member)
                        );
                }
                "module" => module_is_runtime = false,
                _ => {}
            },
            AssignmentTarget::StaticMemberExpression(target) => {
                if module_is_runtime && is_module_exports(target) {
                    let keeps_exports = exports_is_runtime
                        && matches!(
                            unparen(&assignment.right),
                            Expression::Identifier(id) if id.name.as_str() == "exports"
                        );
                    out.clear();
                    forwards.clear();
                    // A function or a local name assigned whole is the
                    // module's callable value; `collect_commonjs_default_function`
                    // summarizes an inline one as `default`.
                    match unparen(&assignment.right) {
                        Expression::FunctionExpression(_)
                        | Expression::ArrowFunctionExpression(_) => {
                            out.insert("default".to_string(), "default".to_string());
                        }
                        Expression::Identifier(local) if local.name.as_str() != "exports" => {
                            out.insert("default".to_string(), local.name.as_str().to_string());
                        }
                        _ => {}
                    }
                    if let Some(module) = loaded_module(&assignment.right, global_require) {
                        forwards.push(ImportBinding {
                            local: "*".to_string(),
                            module,
                            imported: None,
                        });
                    }
                    if let Expression::ObjectExpression(object) = unparen(&assignment.right) {
                        for property in &object.properties {
                            match property {
                                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(property) => {
                                    let Some(exported) = property.key.static_name() else {
                                        continue;
                                    };
                                    if let Expression::Identifier(local) = unparen(&property.value)
                                    {
                                        out.insert(
                                            exported.to_string(),
                                            local.name.as_str().to_string(),
                                        );
                                    } else if let Some((module, imported)) =
                                        commonjs_required_member(&property.value).filter(|_| {
                                            loads_global(&property.value, global_require)
                                        })
                                    {
                                        forwards.push(ImportBinding {
                                            local: exported.to_string(),
                                            module,
                                            imported: Some(imported),
                                        });
                                    }
                                }
                                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(spread) => {
                                    if let Some(module) =
                                        loaded_module(&spread.argument, global_require)
                                    {
                                        forwards.push(ImportBinding {
                                            local: "*".to_string(),
                                            module,
                                            imported: None,
                                        });
                                    }
                                }
                            }
                        }
                    }
                    exports_is_runtime = keeps_exports;
                } else if let Some(exported) =
                    commonjs_export_member(target, module_is_runtime, exports_is_runtime)
                {
                    if let Expression::Identifier(local) = unparen(&assignment.right) {
                        out.insert(exported, local.name.as_str().to_string());
                    } else if let Some((module, imported)) =
                        commonjs_required_member(&assignment.right)
                            .filter(|_| loads_global(&assignment.right, global_require))
                    {
                        forwards.push(ImportBinding {
                            local: exported,
                            module,
                            imported: Some(imported),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    // A replacement inside a branch may or may not run, so the module's
    // callable value is unknown until a later top-level assignment settles
    // it. One inside a function may run whenever it is called, so it is never
    // settled. An unknown value leaves a call of it unresolved.
    let mut unsettled = false;
    let mut deferred = false;
    for statement in &program.body {
        let mut assignments = ModuleExportsAssignments::default();
        assignments.visit_statement(statement);
        deferred |= assignments.truncated || assignments.in_function > 0;
        if is_module_exports_assignment(statement) {
            unsettled = false;
        } else if assignments.in_flow > 0 {
            unsettled = true;
        }
    }
    if unsettled || deferred {
        out.remove("default");
    }
    forwards.sort_by(|left, right| {
        (&left.local, &left.module, &left.imported).cmp(&(
            &right.local,
            &right.module,
            &right.imported,
        ))
    });
    forwards.dedup();
    (out.into_iter().collect(), forwards)
}

fn is_module_exports_assignment(statement: &Statement<'_>) -> bool {
    let Statement::ExpressionStatement(statement) = statement else {
        return false;
    };
    // Only a plain `=` replaces the value; `||=` and the like may keep it.
    matches!(
        unparen(&statement.expression),
        Expression::AssignmentExpression(assignment)
            if assignment.operator.is_assign()
                && matches!(&assignment.left, AssignmentTarget::StaticMemberExpression(target) if is_module_exports(target))
    )
}

/// Counts `module.exports = …` assignments separately inside and outside function bodies.
#[derive(Default)]
struct ModuleExportsAssignments {
    in_flow: usize,
    in_function: usize,
    function_depth: u32,
    walk_depth: u32,
    truncated: bool,
}

impl<'a> Visit<'a> for ModuleExportsAssignments {
    fn visit_expression(&mut self, it: &Expression<'a>) {
        if self.walk_depth >= MAX_WALK_DEPTH {
            self.truncated = true;
            return;
        }
        self.walk_depth += 1;
        walk::walk_expression(self, it);
        self.walk_depth -= 1;
    }

    fn visit_statement(&mut self, it: &Statement<'a>) {
        if self.walk_depth >= MAX_WALK_DEPTH {
            self.truncated = true;
            return;
        }
        self.walk_depth += 1;
        walk::walk_statement(self, it);
        self.walk_depth -= 1;
    }

    fn visit_function(&mut self, it: &oxc_ast::ast::Function<'a>, flags: oxc_semantic::ScopeFlags) {
        self.function_depth += 1;
        walk::walk_function(self, it, flags);
        self.function_depth -= 1;
    }

    fn visit_arrow_function_expression(&mut self, it: &oxc_ast::ast::ArrowFunctionExpression<'a>) {
        self.function_depth += 1;
        walk::walk_arrow_function_expression(self, it);
        self.function_depth -= 1;
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        if matches!(&it.left, AssignmentTarget::StaticMemberExpression(target) if is_module_exports(target))
        {
            if self.function_depth > 0 {
                self.in_function += 1;
            } else {
                self.in_flow += 1;
            }
        }
        walk::walk_assignment_expression(self, it);
    }
}

/// The module `require('literal')` loads, when that `require` is the global
/// loader rather than a binding that shadows it.
fn loaded_module(expr: &Expression<'_>, global_require: &HashSet<u32>) -> Option<String> {
    resolve::require_module(expr).filter(|_| loads_global(expr, global_require))
}

/// Match the spelling `module.exports`. Callers establish whether `module` is the runtime binding.
pub(super) fn is_module_exports(member: &StaticMemberExpression) -> bool {
    matches!(unparen(&member.object), Expression::Identifier(module) if module.name.as_str() == "module")
        && member.property.name.as_str() == "exports"
}

fn commonjs_export_member(
    member: &StaticMemberExpression,
    module_is_runtime: bool,
    exports_is_runtime: bool,
) -> Option<String> {
    let exported = member.property.name.as_str().to_string();
    match unparen(&member.object) {
        Expression::Identifier(exports)
            if exports_is_runtime && exports.name.as_str() == "exports" =>
        {
            Some(exported)
        }
        Expression::StaticMemberExpression(module_exports)
            if module_is_runtime && is_module_exports(module_exports) =>
        {
            Some(exported)
        }
        _ => None,
    }
}
