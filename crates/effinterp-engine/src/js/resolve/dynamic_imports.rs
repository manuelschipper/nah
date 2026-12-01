//! Literal targets and callback namespace bindings for dynamic imports.

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    AssignmentTarget, BindingPattern, CallExpression, Expression, FunctionBody, NewExpression,
    Program, Statement, UpdateExpression, VariableDeclarationKind, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::SourceType;

use super::MAX_DYNAMIC_IMPORT_TARGETS;
use super::api_module_bindings::canonical_js_module;
use super::callee_resolution::is_js_function_constructor;
use crate::ImportBinding;
use crate::js::expression_values::{cooked_template_string, unwrap_awaited_expression};
use crate::js::{MAX_WALK_DEPTH, is_node_builtin_module};

/// The namespace aliases a `.then` callback receives and its returned namespace calls.
#[derive(Debug, Clone)]
pub(in crate::js) struct JsDynamicImportCallback {
    pub parameter: String,
    pub aliases: Vec<String>,
    pub chained_calls: HashSet<u32>,
}

/// Dynamic import evidence keyed by source spans within the current program.
#[derive(Debug, Default)]
pub(in crate::js) struct JsDynamicImportFacts {
    pub scoped_imports: Vec<ImportBinding>,
    transparent_constructors: HashSet<u32>,
    quiet_calls: HashSet<u32>,
    literal_imports: HashMap<u32, bool>,
    callbacks: HashMap<u32, JsDynamicImportCallback>,
}

impl JsDynamicImportFacts {
    /// Collect dynamic import facts only after the bounded binding scan completes.
    pub(in crate::js) fn collect(program: &Program<'_>) -> Self {
        let mut bindings = DynamicBindingCollector::default();
        bindings.visit_program(program);
        if bindings.saturated {
            return Self::default();
        }

        let mut transparent_constructors = HashSet::new();
        let mut wrappers = HashSet::new();
        if !bindings.writes.contains_key("Function") {
            for (name, span_start) in &bindings.wrapper_candidates {
                transparent_constructors.insert(*span_start);
                if bindings.writes.get(name) == Some(&1) {
                    wrappers.insert(name.clone());
                }
            }
        }

        let mut facts = Self {
            transparent_constructors,
            ..Self::default()
        };
        let mut calls = DynamicCallCollector {
            bindings: &bindings,
            wrappers: &wrappers,
            facts: &mut facts,
            walk_depth: 0,
        };
        calls.visit_program(program);
        facts
    }

    /// The constructor was proved to do only a dynamic import and `Function` was unwritten.
    pub(in crate::js) fn is_transparent_import_constructor(
        &self,
        new_expr: &NewExpression<'_>,
    ) -> bool {
        self.transparent_constructors.contains(&new_expr.span.start)
    }

    /// Collected import evidence covers the outer `.then` call and any wrapper call.
    pub(in crate::js) fn is_quiet_import_call(&self, call: &CallExpression<'_>) -> bool {
        self.quiet_calls.contains(&call.span.start)
    }

    /// The import specifier has a bounded set of literal targets.
    pub(in crate::js) fn is_literal_import(&self, span_start: u32) -> bool {
        self.literal_imports.contains_key(&span_start)
    }

    /// Every recovered target is a Node builtin and the target set is known.
    pub(in crate::js) fn imports_only_builtins(&self, span_start: u32) -> bool {
        self.literal_imports.get(&span_start) == Some(&true)
    }

    /// Look up the namespace binding by the span of the outer `.then` call.
    pub(in crate::js) fn dynamic_import_callback(
        &self,
        call: &CallExpression<'_>,
    ) -> Option<&JsDynamicImportCallback> {
        self.callbacks.get(&call.span.start)
    }
}

#[derive(Default)]
struct DynamicBindingCollector {
    writes: HashMap<String, u32>,
    constant_values: HashMap<String, String>,
    wrapper_candidates: Vec<(String, u32)>,
    in_const: bool,
    walk_depth: u32,
    saturated: bool,
}

impl<'a> Visit<'a> for DynamicBindingCollector {
    fn visit_expression(&mut self, it: &Expression<'a>) {
        if self.walk_depth >= MAX_WALK_DEPTH {
            self.saturated = true;
            return;
        }
        self.walk_depth += 1;
        walk::walk_expression(self, it);
        self.walk_depth -= 1;
    }

    fn visit_statement(&mut self, it: &Statement<'a>) {
        if self.walk_depth >= MAX_WALK_DEPTH {
            self.saturated = true;
            return;
        }
        self.walk_depth += 1;
        walk::walk_statement(self, it);
        self.walk_depth -= 1;
    }

    fn visit_variable_declaration(&mut self, it: &oxc_ast::ast::VariableDeclaration<'a>) {
        let saved = self.in_const;
        self.in_const = it.kind == VariableDeclarationKind::Const;
        walk::walk_variable_declaration(self, it);
        self.in_const = saved;
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&it.id, &it.init) {
            let name = id.name.as_str().to_string();
            if self.in_const
                && let Some(value) = constant_string(init, self)
            {
                self.constant_values.insert(name.clone(), value);
            }
            if let Expression::NewExpression(new_expr) = unwrap_awaited_expression(init)
                && transparent_import_constructor(new_expr, self)
            {
                self.wrapper_candidates.push((name, new_expr.span.start));
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_binding_identifier(&mut self, it: &oxc_ast::ast::BindingIdentifier<'a>) {
        *self.writes.entry(it.name.as_str().to_string()).or_default() += 1;
    }

    fn visit_assignment_target(&mut self, it: &AssignmentTarget<'a>) {
        if let AssignmentTarget::AssignmentTargetIdentifier(id) = it {
            *self.writes.entry(id.name.as_str().to_string()).or_default() += 1;
        }
        walk::walk_assignment_target(self, it);
    }

    fn visit_update_expression(&mut self, it: &UpdateExpression<'a>) {
        if let oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &it.argument {
            *self.writes.entry(id.name.as_str().to_string()).or_default() += 1;
        }
        walk::walk_update_expression(self, it);
    }
}

struct DynamicCallCollector<'v> {
    bindings: &'v DynamicBindingCollector,
    wrappers: &'v HashSet<String>,
    facts: &'v mut JsDynamicImportFacts,
    walk_depth: u32,
}

impl<'a> Visit<'a> for DynamicCallCollector<'_> {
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

    fn visit_import_expression(&mut self, it: &oxc_ast::ast::ImportExpression<'a>) {
        if let Some(targets) = literal_targets(&it.source, self.bindings) {
            self.facts.literal_imports.insert(
                it.span.start,
                targets.iter().all(|target| is_node_builtin_module(target)),
            );
        }
        walk::walk_import_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if let Some((loader, callback_expr)) = then_callback(it)
            && let Some(targets) = loader_targets(loader, self.wrappers, self.bindings)
            && let Some((parameter, body)) = callback_parameter_and_body(callback_expr)
            && !callback_reassigns(body, parameter)
        {
            let mut aliases = Vec::with_capacity(targets.len());
            for (index, target) in targets.into_iter().enumerate() {
                let alias = format!("#dynamic-import:{}:{index}", loader_span(loader));
                self.facts.scoped_imports.push(ImportBinding {
                    local: alias.clone(),
                    module: canonical_js_module(&target),
                    imported: None,
                });
                aliases.push(alias);
            }
            self.facts.quiet_calls.insert(it.span.start);
            if let Expression::CallExpression(call) = unwrap_awaited_expression(loader) {
                self.facts.quiet_calls.insert(call.span.start);
            }
            self.facts.callbacks.insert(
                it.span.start,
                JsDynamicImportCallback {
                    parameter: parameter.to_string(),
                    aliases,
                    chained_calls: chained_callback_calls(callback_expr, body, parameter),
                },
            );
        }
        walk::walk_call_expression(self, it);
    }
}

fn transparent_import_constructor(
    new_expr: &NewExpression<'_>,
    bindings: &DynamicBindingCollector,
) -> bool {
    if !is_js_function_constructor(new_expr) {
        return false;
    }
    let Some(parameter) = new_expr
        .arguments
        .first()
        .and_then(|argument| argument.as_expression())
        .and_then(|expr| constant_string(expr, bindings))
    else {
        return false;
    };
    let Some(body) = new_expr
        .arguments
        .get(1)
        .and_then(|argument| argument.as_expression())
        .and_then(|expr| constant_string(expr, bindings))
    else {
        return false;
    };
    if new_expr.arguments.len() != 2 {
        return false;
    }

    let source = format!("function __effinterp({parameter}) {{ {body} }}");
    if crate::lang::depth::js_nesting_exceeds(&source) {
        return false;
    }
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &source, SourceType::mjs()).parse();
    if !parsed.errors.is_empty() {
        return false;
    }
    let [Statement::FunctionDeclaration(function)] = parsed.program.body.as_slice() else {
        return false;
    };
    let Some(function_body) = &function.body else {
        return false;
    };
    if !function_body.directives.is_empty()
        || function_body.statements.len() != 1
        || function.params.items.len() != 1
        || function.params.rest.is_some()
    {
        return false;
    }
    let formal = &function.params.items[0];
    let BindingPattern::BindingIdentifier(param) = &formal.pattern else {
        return false;
    };
    if formal.initializer.is_some() {
        return false;
    }
    let Statement::ReturnStatement(returned) = &function_body.statements[0] else {
        return false;
    };
    let Some(Expression::ImportExpression(import)) =
        returned.argument.as_ref().map(unwrap_awaited_expression)
    else {
        return false;
    };
    matches!(unwrap_awaited_expression(&import.source), Expression::Identifier(source) if source.name == param.name)
        && import.options.is_none()
        && import.phase.is_none()
}

fn constant_string(expr: &Expression<'_>, bindings: &DynamicBindingCollector) -> Option<String> {
    match unwrap_awaited_expression(expr) {
        Expression::StringLiteral(value) => Some(value.value.as_str().to_string()),
        Expression::TemplateLiteral(value) if value.expressions.is_empty() => {
            cooked_template_string(value)
        }
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            (bindings.writes.get(name) == Some(&1))
                .then(|| bindings.constant_values.get(name).cloned())
                .flatten()
        }
        _ => None,
    }
}

fn literal_targets(
    expr: &Expression<'_>,
    bindings: &DynamicBindingCollector,
) -> Option<Vec<String>> {
    fn collect(
        expr: &Expression<'_>,
        bindings: &DynamicBindingCollector,
        out: &mut Vec<String>,
    ) -> Option<()> {
        if out.len() >= MAX_DYNAMIC_IMPORT_TARGETS {
            return None;
        }
        match unwrap_awaited_expression(expr) {
            Expression::ConditionalExpression(conditional) => {
                collect(&conditional.consequent, bindings, out)?;
                collect(&conditional.alternate, bindings, out)
            }
            other => {
                let value = constant_string(other, bindings)?;
                if !out.contains(&value) {
                    out.push(value);
                }
                Some(())
            }
        }
    }

    let mut targets = Vec::new();
    collect(expr, bindings, &mut targets)?;
    (!targets.is_empty()).then_some(targets)
}

fn then_callback<'a>(
    call: &'a CallExpression<'a>,
) -> Option<(&'a Expression<'a>, &'a Expression<'a>)> {
    let Expression::StaticMemberExpression(member) = unwrap_awaited_expression(&call.callee) else {
        return None;
    };
    if member.property.name.as_str() != "then" || call.arguments.len() != 1 {
        return None;
    }
    let callback = call.arguments[0].as_expression()?;
    Some((&member.object, callback))
}

fn loader_targets(
    loader: &Expression<'_>,
    wrappers: &HashSet<String>,
    bindings: &DynamicBindingCollector,
) -> Option<Vec<String>> {
    match unwrap_awaited_expression(loader) {
        Expression::ImportExpression(import)
            if import.options.is_none() && import.phase.is_none() =>
        {
            literal_targets(&import.source, bindings)
        }
        Expression::CallExpression(call) if call.arguments.len() == 1 => {
            let Expression::Identifier(callee) = unwrap_awaited_expression(&call.callee) else {
                return None;
            };
            if !wrappers.contains(callee.name.as_str()) {
                return None;
            }
            literal_targets(call.arguments[0].as_expression()?, bindings)
        }
        _ => None,
    }
}

fn loader_span(loader: &Expression<'_>) -> u32 {
    match unwrap_awaited_expression(loader) {
        Expression::ImportExpression(import) => import.span.start,
        Expression::CallExpression(call) => call.span.start,
        _ => 0,
    }
}

fn callback_parameter_and_body<'a>(
    expr: &'a Expression<'a>,
) -> Option<(&'a str, &'a FunctionBody<'a>)> {
    let (params, body) = match unwrap_awaited_expression(expr) {
        Expression::FunctionExpression(function) => (&function.params, function.body.as_deref()?),
        Expression::ArrowFunctionExpression(function) => (&function.params, function.body.as_ref()),
        _ => return None,
    };
    if params.items.len() != 1 || params.rest.is_some() {
        return None;
    }
    let parameter = &params.items[0];
    let BindingPattern::BindingIdentifier(identifier) = &parameter.pattern else {
        return None;
    };
    if parameter.initializer.is_some() {
        return None;
    }
    Some((identifier.name.as_str(), body))
}

fn callback_reassigns(body: &FunctionBody<'_>, parameter: &str) -> bool {
    struct Writes<'a> {
        parameter: &'a str,
        reassigned: bool,
    }
    impl<'a> Visit<'a> for Writes<'_> {
        fn visit_binding_identifier(&mut self, it: &oxc_ast::ast::BindingIdentifier<'a>) {
            self.reassigned |= it.name.as_str() == self.parameter;
        }

        fn visit_assignment_target(&mut self, it: &AssignmentTarget<'a>) {
            if let AssignmentTarget::AssignmentTargetIdentifier(id) = it {
                self.reassigned |= id.name.as_str() == self.parameter;
            }
            walk::walk_assignment_target(self, it);
        }

        fn visit_update_expression(&mut self, it: &UpdateExpression<'a>) {
            if let oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) =
                &it.argument
            {
                self.reassigned |= id.name.as_str() == self.parameter;
            }
            walk::walk_update_expression(self, it);
        }
    }

    let mut writes = Writes {
        parameter,
        reassigned: false,
    };
    writes.visit_function_body(body);
    writes.reassigned
}

fn chained_callback_calls(
    callback: &Expression<'_>,
    body: &FunctionBody<'_>,
    parameter: &str,
) -> HashSet<u32> {
    struct Returns<'a> {
        parameter: &'a str,
        calls: HashSet<u32>,
    }
    impl<'a> Visit<'a> for Returns<'_> {
        fn visit_return_statement(&mut self, it: &oxc_ast::ast::ReturnStatement<'a>) {
            if let Some(call) = it
                .argument
                .as_ref()
                .and_then(|argument| namespace_member_call(argument, self.parameter))
            {
                self.calls.insert(call.span.start);
            }
            walk::walk_return_statement(self, it);
        }
    }

    let mut returns = Returns {
        parameter,
        calls: HashSet::new(),
    };
    returns.visit_function_body(body);
    if matches!(unwrap_awaited_expression(callback), Expression::ArrowFunctionExpression(function) if function.expression)
        && let [Statement::ExpressionStatement(statement)] = body.statements.as_slice()
        && let Some(call) = namespace_member_call(&statement.expression, parameter)
    {
        returns.calls.insert(call.span.start);
    }
    returns.calls
}

fn namespace_member_call<'a>(
    expr: &'a Expression<'a>,
    parameter: &str,
) -> Option<&'a CallExpression<'a>> {
    let Expression::CallExpression(call) = unwrap_awaited_expression(expr) else {
        return None;
    };
    let Expression::StaticMemberExpression(member) = unwrap_awaited_expression(&call.callee) else {
        return None;
    };
    matches!(unwrap_awaited_expression(&member.object), Expression::Identifier(id) if id.name.as_str() == parameter)
        .then_some(call)
}
