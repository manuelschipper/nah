use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    BindingPattern, Declaration, ExportDefaultDeclarationKind, Expression, ObjectExpression,
    Program, PropertyKind, Statement,
};
use oxc_ast_visit::Visit;

use super::function_definitions::{JsFunctionDefinition, KnownBodies, parameter_type_narrowing};
use super::summary_walk::summarize_js_function_body;
use crate::js::bindings::Bindings;
use crate::js::collect::param_names;
use crate::js::expression_values::unparen;
use crate::js::identifier_references::function_process_scope;
use crate::js::resolve::{self, JsResourceBindings};
use crate::module_summary::FunctionEntry;

struct ObjectMethodCollector<'v, 'a> {
    producer: String,
    bindings: &'v Bindings,
    consts: &'v JsResourceBindings,
    known_bodies: &'v KnownBodies<'a>,
    file: &'v str,
    functions: Vec<FunctionEntry>,
}

impl<'a> ObjectMethodCollector<'_, 'a> {
    fn collect_object(&mut self, object: &ObjectExpression<'a>, producer: &str) {
        for property in &object.properties {
            let oxc_ast::ast::ObjectPropertyKind::ObjectProperty(property) = property else {
                continue;
            };
            if property.computed || property.kind != PropertyKind::Init {
                continue;
            }
            let Some(name) = property.key.static_name() else {
                continue;
            };
            let qualified = format!("{producer}.{name}");
            match unparen(&property.value) {
                Expression::FunctionExpression(function) => {
                    if let Some(body) = &function.body {
                        self.functions.push(summarize_js_function_body(
                            qualified,
                            function.r#async,
                            param_names(&function.params),
                            &function.params,
                            parameter_type_narrowing(&function.params),
                            body,
                            function_process_scope(body, &function.params),
                            self.bindings,
                            self.consts,
                            self.known_bodies,
                            &HashSet::new(),
                            self.file,
                        ));
                    }
                }
                Expression::ArrowFunctionExpression(function) => {
                    self.functions.push(summarize_js_function_body(
                        qualified,
                        function.r#async,
                        param_names(&function.params),
                        &function.params,
                        parameter_type_narrowing(&function.params),
                        &function.body,
                        function_process_scope(&function.body, &function.params),
                        self.bindings,
                        self.consts,
                        self.known_bodies,
                        &HashSet::new(),
                        self.file,
                    ))
                }
                Expression::ObjectExpression(nested) => self.collect_object(nested, &qualified),
                _ => {}
            }
        }
    }
}

impl<'a> Visit<'a> for ObjectMethodCollector<'_, 'a> {
    fn visit_object_expression(&mut self, object: &ObjectExpression<'a>) {
        let producer = self.producer.clone();
        self.collect_object(object, &producer);
    }
}

/// Only a single object-literal return with no bare return establishes a producer instance.
pub(super) fn summarize_returned_object_methods<'a>(
    functions: &[JsFunctionDefinition<'a>],
    bindings: &Bindings,
    consts: &JsResourceBindings,
    known_bodies: &KnownBodies<'a>,
    file: &str,
) -> (Vec<FunctionEntry>, HashSet<String>) {
    let mut out = Vec::new();
    let mut producers = HashSet::new();
    let mut seen = HashSet::new();
    for function in functions {
        let mut returns = Vec::new();
        let mut saw_bare = false;
        resolve::collect_js_return_expressions(
            &function.body.statements,
            &mut returns,
            &mut saw_bare,
        );
        let returns_object = !saw_bare
            && returns.len() == 1
            && returns
                .iter()
                .all(|returned| matches!(unparen(returned), Expression::ObjectExpression(_)));
        if returns_object {
            producers.insert(function.name.clone());
        }
        for returned in &returns {
            let mut collector = ObjectMethodCollector {
                producer: function.name.clone(),
                bindings,
                consts,
                known_bodies,
                file,
                functions: Vec::new(),
            };
            collector.visit_expression(returned);
            for entry in collector.functions {
                if seen.insert(entry.name.clone()) {
                    out.push(entry);
                }
            }
        }
    }
    (out, producers)
}

/// Named module objects need a single binding and unreassigned methods.
pub(super) fn summarize_module_object_methods<'a>(
    program: &'a Program<'a>,
    bound: &HashMap<String, u32>,
    bindings: &Bindings,
    consts: &JsResourceBindings,
    known_bodies: &KnownBodies<'a>,
    file: &str,
) -> Vec<FunctionEntry> {
    let mut out = Vec::new();
    for statement in &program.body {
        let declaration = statement.as_declaration().or_else(|| match statement {
            Statement::ExportNamedDeclaration(export) => export.declaration.as_ref(),
            _ => None,
        });
        if let Some(Declaration::VariableDeclaration(variable)) = declaration {
            for declarator in &variable.declarations {
                let (
                    BindingPattern::BindingIdentifier(id),
                    Some(Expression::ObjectExpression(object)),
                ) = (&declarator.id, declarator.init.as_ref().map(unparen))
                else {
                    continue;
                };
                let producer = id.name.as_str();
                if bound.get(producer) != Some(&1) {
                    continue;
                }
                let mut collector = ObjectMethodCollector {
                    producer: producer.to_string(),
                    bindings,
                    consts,
                    known_bodies,
                    file,
                    functions: Vec::new(),
                };
                collector.collect_object(object, producer);
                out.extend(
                    collector
                        .functions
                        .into_iter()
                        .filter(|function| !bindings.member_was_reassigned(&function.name)),
                );
            }
        }
        if let Statement::ExportDefaultDeclaration(export) = statement
            && let ExportDefaultDeclarationKind::ObjectExpression(object) = &export.declaration
        {
            let mut collector = ObjectMethodCollector {
                producer: "default".to_string(),
                bindings,
                consts,
                known_bodies,
                file,
                functions: Vec::new(),
            };
            collector.collect_object(object, "default");
            out.extend(collector.functions);
        }
    }
    out
}
