//! Cobra command declarations and the Go callback roots they register.

use std::collections::{BTreeSet, HashMap};

use gosyn::ast::{BlockStmt, DeclStmt, Declaration, Element, Expression, File, Statement};
use gosyn::token::Operator;

use super::callable_declarations::{
    GoCallable, go_function_literal_name, is_go_callback_field, register_go_function_literal,
};
use super::imports::GoImports;
use super::model::string_of;
use super::package_values::go_package_var_names;
use super::returned_instances::go_constructed_class;

/// Cobra command literals register callbacks even when this file never executes the command.
pub(super) fn cobra_registrations(
    file: &File,
    imports: &GoImports,
    funcs: &mut HashMap<String, GoCallable>,
    fact_file: &str,
    max_bytes: u64,
) -> (
    Vec<crate::Registration>,
    BTreeSet<String>,
    Option<&'static str>,
) {
    let mut bytes_left = max_bytes;
    enum CobraScanNode<'a> {
        Expr(&'a Expression),
        Stmt(&'a Statement),
        Block(&'a BlockStmt),
        Literal(&'a gosyn::ast::LiteralValue),
        Shadow(&'a gosyn::ast::Ident, usize),
    }
    let mut stack = Vec::new();
    for declaration in &file.decl {
        match declaration {
            Declaration::Variable(declaration) => {
                for spec in &declaration.specs {
                    stack.extend(spec.values.iter().map(CobraScanNode::Expr));
                }
            }
            Declaration::Function(function) => {
                if let Some(body) = &function.body {
                    stack.push(CobraScanNode::Block(body));
                }
            }
            _ => {}
        }
    }
    let mut shadowed: Vec<(String, usize, usize)> = Vec::new();
    let package_shadows = go_package_var_names(file);
    let mut registrations = Vec::new();
    let mut roots = BTreeSet::new();
    while let Some(node) = stack.pop() {
        match node {
            CobraScanNode::Block(block) => {
                for statement in block.list.iter().rev() {
                    let bindings: Vec<&gosyn::ast::Ident> = match statement {
                        Statement::Assign(assign) if assign.op == Operator::Define => assign
                            .left
                            .iter()
                            .filter_map(|target| match target {
                                Expression::Ident(name) => Some(name),
                                _ => None,
                            })
                            .collect(),
                        Statement::Declaration(DeclStmt::Variable(declaration)) => declaration
                            .specs
                            .iter()
                            .flat_map(|spec| &spec.name)
                            .collect(),
                        Statement::Declaration(DeclStmt::Const(declaration)) => declaration
                            .specs
                            .iter()
                            .flat_map(|spec| &spec.name)
                            .collect(),
                        Statement::Declaration(DeclStmt::Type(declaration)) => {
                            declaration.specs.iter().map(|spec| &spec.name).collect()
                        }
                        _ => Vec::new(),
                    };
                    for binding in bindings {
                        if imports.contains_key(&binding.name) {
                            stack.push(CobraScanNode::Shadow(binding, block.pos.1));
                        }
                    }
                    stack.push(CobraScanNode::Stmt(statement));
                }
            }
            CobraScanNode::Shadow(binding, end) => {
                shadowed.push((binding.name.clone(), binding.pos, end))
            }
            CobraScanNode::Literal(literal) => {
                for field in &literal.values {
                    if let Some(key) = &field.key {
                        match key {
                            Element::Expr(expr) => stack.push(CobraScanNode::Expr(expr)),
                            Element::LitValue(value) => stack.push(CobraScanNode::Literal(value)),
                        }
                    }
                    match &field.val {
                        Element::Expr(expr) => stack.push(CobraScanNode::Expr(expr)),
                        Element::LitValue(value) => stack.push(CobraScanNode::Literal(value)),
                    }
                }
            }
            CobraScanNode::Expr(expr) => match expr {
                Expression::CompositeLit(literal) => {
                    if let Some(typ) = go_constructed_class(expr)
                        && let Some((pkg, "Command")) = typ.split_once('.')
                        && imports
                            .get(pkg)
                            .is_some_and(|path| path == "github.com/spf13/cobra")
                        && !package_shadows.iter().any(|name| name == pkg)
                        && !funcs.values().any(|function| {
                            function.body.pos.0 <= literal.val.pos.0
                                && function.body.pos.1 >= literal.val.pos.1
                                && function.locals.contains(pkg)
                        })
                        && !shadowed.iter().any(|(name, start, end)| {
                            name == pkg && *start <= literal.val.pos.0 && *end >= literal.val.pos.1
                        })
                    {
                        let mut selected_handlers = Vec::new();
                        let mut primary = None;
                        let mut name = None;
                        let mut unresolved = vec!["parent_command_and_inherited_hooks".to_string()];
                        for field in &literal.val.values {
                            let Some(Element::Expr(Expression::Ident(key))) = &field.key else {
                                continue;
                            };
                            if key.name == "Use" {
                                if let Element::Expr(value) = &field.val {
                                    name = string_of(value).and_then(|value| {
                                        value.split_whitespace().next().map(str::to_string)
                                    });
                                }
                            } else if is_go_callback_field(&key.name) {
                                let handler = match &field.val {
                                    Element::Expr(Expression::Ident(name))
                                        if name.name != "nil"
                                            && !funcs.values().any(|function| {
                                                function.body.pos.0 <= literal.val.pos.0
                                                    && function.body.pos.1 >= literal.val.pos.1
                                                    && function.locals.contains(&name.name)
                                            })
                                            && (!package_shadows.contains(&name.name)
                                                || funcs.contains_key(&name.name)) =>
                                    {
                                        Some(name.name.clone())
                                    }
                                    Element::Expr(Expression::FuncLit(literal)) => {
                                        register_go_function_literal(literal, funcs);
                                        Some(go_function_literal_name(literal))
                                    }
                                    _ => None,
                                };
                                if let Some(handler) = handler {
                                    roots.insert(handler.clone());
                                    if matches!(key.name.as_str(), "Run" | "RunE") {
                                        primary = Some(handler.clone());
                                    }
                                    if !selected_handlers.contains(&handler) {
                                        selected_handlers.push(handler);
                                    }
                                } else {
                                    unresolved.push("dynamic_hook".into());
                                }
                            }
                        }
                        if let Some(primary_handler) = primary {
                            if name.is_none() {
                                unresolved.push("dynamic_registration".into());
                            }
                            let owner = funcs
                                .iter()
                                .filter(|(_, function)| {
                                    function.body.pos.0 <= literal.val.pos.0
                                        && function.body.pos.1 >= literal.val.pos.1
                                })
                                .min_by_key(|(name, function)| {
                                    (function.body.pos.1 - function.body.pos.0, *name)
                                })
                                .map(|(name, _)| name.clone())
                                .or_else(|| {
                                    file.decl
                                        .iter()
                                        .filter_map(|declaration| match declaration {
                                            Declaration::Variable(variable) => {
                                                Some(&variable.specs)
                                            }
                                            _ => None,
                                        })
                                        .flatten()
                                        .flat_map(|spec| spec.values.iter().zip(&spec.name))
                                        .filter_map(|(value, name)| {
                                            let start = value.pos();
                                            (start <= literal.val.pos.0)
                                                .then(|| (start, name.name.clone()))
                                        })
                                        .max_by_key(|(start, _)| *start)
                                        .map(|(_, name)| name)
                                })
                                .unwrap_or_else(|| file.pkg_name.name.clone());
                            let registration = crate::Registration {
                                kind: crate::RegistrationKind::Command { name },
                                file: fact_file.to_string(),
                                owner,
                                primary_handler,
                                selected_handlers,
                                spans: vec![(expr.pos() as u32, literal.val.pos.1 as u32)],
                                unresolved,
                            };
                            if let Err(limit) = crate::registration::charge_registration(
                                &mut bytes_left,
                                &registration,
                            ) {
                                return (registrations, roots, Some(limit));
                            }
                            registrations.push(registration);
                        }
                    }
                    stack.push(CobraScanNode::Literal(&literal.val));
                }
                Expression::FuncLit(literal) => stack.push(CobraScanNode::Block(&literal.body)),
                Expression::Call(call) => {
                    stack.push(CobraScanNode::Expr(&call.func));
                    stack.extend(call.args.iter().map(CobraScanNode::Expr));
                }
                Expression::Paren(paren) => stack.push(CobraScanNode::Expr(&paren.expr)),
                Expression::Operation(operation) => {
                    stack.push(CobraScanNode::Expr(&operation.x));
                    if let Some(right) = &operation.y {
                        stack.push(CobraScanNode::Expr(right));
                    }
                }
                Expression::Star(star) => stack.push(CobraScanNode::Expr(&star.right)),
                Expression::Selector(selector) => stack.push(CobraScanNode::Expr(&selector.x)),
                Expression::Index(index) => {
                    stack.push(CobraScanNode::Expr(&index.left));
                    stack.push(CobraScanNode::Expr(&index.index));
                }
                Expression::IndexList(index) => {
                    stack.push(CobraScanNode::Expr(&index.left));
                    stack.extend(index.indices.iter().map(CobraScanNode::Expr));
                }
                Expression::Slice(slice) => {
                    stack.push(CobraScanNode::Expr(&slice.left));
                    stack.extend(
                        slice
                            .index
                            .iter()
                            .flatten()
                            .map(|index| CobraScanNode::Expr(index)),
                    );
                }
                Expression::TypeAssert(assertion) => {
                    stack.push(CobraScanNode::Expr(&assertion.left))
                }
                Expression::List(list) => stack.extend(list.iter().map(CobraScanNode::Expr)),
                _ => {}
            },
            CobraScanNode::Stmt(stmt) => match stmt {
                Statement::Assign(assign) => {
                    stack.extend(assign.right.iter().map(CobraScanNode::Expr))
                }
                Statement::Declaration(DeclStmt::Variable(declaration)) => {
                    for spec in &declaration.specs {
                        stack.extend(spec.values.iter().map(CobraScanNode::Expr));
                    }
                }
                Statement::Expr(expr) => stack.push(CobraScanNode::Expr(&expr.expr)),
                Statement::Return(ret) => stack.extend(ret.ret.iter().map(CobraScanNode::Expr)),
                Statement::Block(block) => stack.push(CobraScanNode::Block(block)),
                Statement::If(branch) => {
                    stack.push(CobraScanNode::Block(&branch.body));
                    stack.push(CobraScanNode::Expr(&branch.cond));
                    if let Some(init) = &branch.init {
                        stack.push(CobraScanNode::Stmt(init));
                    }
                    if let Some(other) = &branch.else_ {
                        stack.push(CobraScanNode::Stmt(other));
                    }
                }
                Statement::For(loop_) => {
                    stack.push(CobraScanNode::Block(&loop_.body));
                    for part in [&loop_.init, &loop_.cond, &loop_.post]
                        .into_iter()
                        .flatten()
                    {
                        stack.push(CobraScanNode::Stmt(part));
                    }
                }
                Statement::Range(loop_) => {
                    stack.push(CobraScanNode::Block(&loop_.body));
                    stack.push(CobraScanNode::Expr(&loop_.expr));
                }
                Statement::Go(go) => {
                    stack.push(CobraScanNode::Expr(&go.call.func));
                    stack.extend(go.call.args.iter().map(CobraScanNode::Expr));
                }
                Statement::Defer(defer) => {
                    stack.push(CobraScanNode::Expr(&defer.call.func));
                    stack.extend(defer.call.args.iter().map(CobraScanNode::Expr));
                }
                Statement::Label(label) => stack.push(CobraScanNode::Stmt(&label.stmt)),
                Statement::Select(select) => {
                    for clause in &select.body.body {
                        if let Some(comm) = &clause.comm {
                            stack.push(CobraScanNode::Stmt(comm));
                        }
                        stack.extend(clause.body.iter().map(CobraScanNode::Stmt));
                    }
                }
                Statement::TypeSwitch(switch) => {
                    for part in [&switch.init, &switch.tag].into_iter().flatten() {
                        stack.push(CobraScanNode::Stmt(part));
                    }
                    for clause in &switch.block.body {
                        stack.extend(clause.body.iter().map(CobraScanNode::Stmt));
                    }
                }
                Statement::Send(send) => {
                    stack.push(CobraScanNode::Expr(&send.chan));
                    stack.push(CobraScanNode::Expr(&send.value));
                }
                Statement::Switch(switch) => {
                    if let Some(init) = &switch.init {
                        stack.push(CobraScanNode::Stmt(init));
                    }
                    if let Some(tag) = &switch.tag {
                        stack.push(CobraScanNode::Expr(tag));
                    }
                    for clause in &switch.block.body {
                        stack.extend(clause.list.iter().map(CobraScanNode::Expr));
                        stack.extend(clause.body.iter().map(CobraScanNode::Stmt));
                    }
                }
                _ => {}
            },
        }
    }
    (registrations, roots, None)
}
