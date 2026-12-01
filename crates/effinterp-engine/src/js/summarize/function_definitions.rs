use std::collections::HashMap;

use oxc_ast::ast::{
    AssignmentTarget, BindingPattern, Declaration, ExportDefaultDeclarationKind, Expression,
    FormalParameters, FunctionBody, Program, Statement, TSType,
};

use super::MAX_FN_COLLECT_DEPTH;
use super::commonjs_exports::is_module_exports;
use crate::js::collect::param_names;
use crate::js::expression_values::unparen;
use crate::js::identifier_references::function_process_scope;

/// A function definition collected from the module or a nested body.
pub(super) struct JsFunctionDefinition<'a> {
    pub(super) name: String,
    pub(super) is_async: bool,
    pub(super) formal_params: &'a FormalParameters<'a>,
    pub(super) params: Vec<String>,
    pub(super) parameter_type_narrowing: Vec<Vec<String>>,
    pub(super) body: &'a FunctionBody<'a>,
    pub(super) process_scope: Option<bool>,
}

/// Every summarized function body by name: nested and block-local helpers
/// may share one, so a body is chosen by the span its reference binds to.
pub(super) type KnownBodies<'a> = HashMap<String, Vec<KnownBody<'a>>>;

/// The exact body and formals used when expanding a callback.
#[derive(Clone, Copy)]
pub(super) struct KnownBody<'a> {
    pub(super) body: &'a FunctionBody<'a>,
    pub(super) formals: &'a FormalParameters<'a>,
    pub(super) process_scope: Option<bool>,
}

/// Parameter narrowing keeps named TypeScript types, including those in supported finite unions.
pub(super) fn parameter_type_narrowing(params: &FormalParameters) -> Vec<Vec<String>> {
    params
        .items
        .iter()
        .map(|item| {
            item.type_annotation
                .as_ref()
                .and_then(|annotation| finite_type_names(&annotation.type_annotation))
                .unwrap_or_default()
        })
        .collect()
}

fn finite_type_names(ty: &TSType<'_>) -> Option<Vec<String>> {
    fn push(ty: &TSType<'_>, names: &mut Vec<String>) -> Option<()> {
        match ty {
            TSType::TSTypeReference(reference) => {
                names.push(reference.type_name.to_string());
                Some(())
            }
            TSType::TSUnionType(union) if union.types.len() <= 4 => {
                for ty in &union.types {
                    push(ty, names)?;
                }
                Some(())
            }
            TSType::TSParenthesizedType(parenthesized) => {
                push(&parenthesized.type_annotation, names)
            }
            TSType::TSNullKeyword(_)
            | TSType::TSUndefinedKeyword(_)
            | TSType::TSNeverKeyword(_)
            | TSType::TSBooleanKeyword(_)
            | TSType::TSNumberKeyword(_)
            | TSType::TSStringKeyword(_) => Some(()),
            _ => None,
        }
    }
    let mut names = Vec::new();
    push(ty, &mut names)?;
    names.sort();
    names.dedup();
    (!names.is_empty()).then_some(names)
}

/// Collect function declarations and `const/let/var` bindings to
/// function/arrow expressions — module scope first, then (bounded)
/// definitions nested inside function bodies (zx's `rmTemp` closure inside
/// `runScript`), so a call edge to a nested helper still resolves. Shallower
/// definitions sort first, and name lookups take the first match, so a
/// module-scope definition stays authoritative over a nested namesake.
pub(super) fn collect_js_function_definitions<'a>(
    program: &'a Program<'a>,
) -> Vec<JsFunctionDefinition<'a>> {
    let mut out = Vec::new();
    collect_stmt_functions(&program.body, &mut out, 0);
    out.sort_by_key(|(depth, _)| *depth);
    out.into_iter().map(|(_, f)| f).collect()
}

fn collect_stmt_functions<'a>(
    stmts: &'a [Statement<'a>],
    out: &mut Vec<(u32, JsFunctionDefinition<'a>)>,
    depth: u32,
) {
    if depth > MAX_FN_COLLECT_DEPTH {
        return;
    }
    // Where the whole-module callable and its nested definitions sit in
    // `out`: a later assignment replaces an earlier one and the helpers only
    // it defined, and stays at its own source position.
    let mut commonjs_default: Option<std::ops::Range<usize>> = None;
    for stmt in stmts {
        // A bare declaration or the declaration inside `export function foo` /
        // `export const bar = ...` — an exported function is still a top-level
        // callable the repository must resolve across files.
        let decl = stmt.as_declaration().or_else(|| match stmt {
            Statement::ExportNamedDeclaration(e) => e.declaration.as_ref(),
            _ => None,
        });
        if let Some(decl) = decl {
            collect_decl_functions(decl, out, depth);
        }
        if let Statement::ExportDefaultDeclaration(e) = stmt {
            collect_default_function(&e.declaration, out, depth);
        }
        // A block's own declarations: a call edge names its callee by body
        // span, so a block-local helper never stands in for a namesake.
        if let Statement::BlockStatement(block) = stmt {
            collect_stmt_functions(&block.body, out, depth + 1);
        }
        if depth == 0
            && let Some(functions) = collect_commonjs_default_function(stmt)
        {
            if let Some(previous) = commonjs_default.take() {
                out.drain(previous);
            }
            let start = out.len();
            out.extend(functions);
            commonjs_default = Some(start..out.len());
        }
    }
}

/// `module.exports = function () {}` / `module.exports = () => {}`: the
/// module's whole value is callable, which is what an ES default import of
/// it binds, so it is summarized as `default` too.
fn collect_commonjs_default_function<'a>(
    stmt: &'a Statement<'a>,
) -> Option<Vec<(u32, JsFunctionDefinition<'a>)>> {
    let Statement::ExpressionStatement(statement) = stmt else {
        return None;
    };
    let Expression::AssignmentExpression(assignment) = unparen(&statement.expression) else {
        return None;
    };
    if !assignment.operator.is_assign()
        || !matches!(&assignment.left, AssignmentTarget::StaticMemberExpression(target) if is_module_exports(target))
    {
        return None;
    }
    let (formal_params, body, is_async) = match unparen(&assignment.right) {
        Expression::FunctionExpression(function) => (
            &function.params,
            &**function.body.as_ref()?,
            function.r#async,
        ),
        Expression::ArrowFunctionExpression(arrow) => (&arrow.params, &*arrow.body, arrow.r#async),
        _ => return None,
    };
    let mut out = Vec::new();
    out.push((
        0,
        JsFunctionDefinition {
            name: "default".to_string(),
            params: param_names(formal_params),
            is_async,
            formal_params,
            parameter_type_narrowing: parameter_type_narrowing(formal_params),
            body,
            process_scope: function_process_scope(body, formal_params),
        },
    ));
    collect_stmt_functions(&body.statements, &mut out, 1);
    Some(out)
}

/// `export default function name()` / `export default () => {}` / an inline
/// function expression: the module's default export is callable as `default`.
fn collect_default_function<'a>(
    decl: &'a ExportDefaultDeclarationKind<'a>,
    out: &mut Vec<(u32, JsFunctionDefinition<'a>)>,
    depth: u32,
) {
    match decl {
        ExportDefaultDeclarationKind::FunctionDeclaration(func) => {
            let Some(body) = &func.body else {
                return;
            };
            let params = param_names(&func.params);
            let parameter_type_narrowing = parameter_type_narrowing(&func.params);
            if let Some(id) = &func.id {
                out.push((
                    depth,
                    JsFunctionDefinition {
                        name: id.name.as_str().to_string(),
                        params: params.clone(),
                        is_async: func.r#async,
                        formal_params: &func.params,
                        parameter_type_narrowing: parameter_type_narrowing.clone(),
                        body,
                        process_scope: function_process_scope(body, &func.params),
                    },
                ));
            }
            out.push((
                depth,
                JsFunctionDefinition {
                    name: "default".to_string(),
                    params,
                    formal_params: &func.params,
                    is_async: func.r#async,
                    parameter_type_narrowing,
                    body,
                    process_scope: function_process_scope(body, &func.params),
                },
            ));
            collect_stmt_functions(&body.statements, out, depth + 1);
        }
        ExportDefaultDeclarationKind::FunctionExpression(func) => {
            let Some(body) = &func.body else {
                return;
            };
            out.push((
                depth,
                JsFunctionDefinition {
                    name: "default".to_string(),
                    params: param_names(&func.params),
                    formal_params: &func.params,
                    is_async: func.r#async,
                    parameter_type_narrowing: parameter_type_narrowing(&func.params),
                    body,
                    process_scope: function_process_scope(body, &func.params),
                },
            ));
            collect_stmt_functions(&body.statements, out, depth + 1);
        }
        ExportDefaultDeclarationKind::ArrowFunctionExpression(a) => {
            out.push((
                depth,
                JsFunctionDefinition {
                    name: "default".to_string(),
                    params: param_names(&a.params),
                    is_async: a.r#async,
                    formal_params: &a.params,
                    parameter_type_narrowing: parameter_type_narrowing(&a.params),
                    body: &a.body,
                    process_scope: function_process_scope(&a.body, &a.params),
                },
            ));
            collect_stmt_functions(&a.body.statements, out, depth + 1);
        }
        _ => {}
    }
}

fn collect_decl_functions<'a>(
    decl: &'a Declaration<'a>,
    out: &mut Vec<(u32, JsFunctionDefinition<'a>)>,
    depth: u32,
) {
    match decl {
        Declaration::FunctionDeclaration(func) => {
            if let (Some(id), Some(body)) = (&func.id, &func.body) {
                out.push((
                    depth,
                    JsFunctionDefinition {
                        name: id.name.as_str().to_string(),
                        params: param_names(&func.params),
                        formal_params: &func.params,
                        is_async: func.r#async,
                        parameter_type_narrowing: parameter_type_narrowing(&func.params),
                        body,
                        process_scope: function_process_scope(body, &func.params),
                    },
                ));
                collect_stmt_functions(&body.statements, out, depth + 1);
            }
        }
        Declaration::VariableDeclaration(v) => {
            for d in &v.declarations {
                if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&d.id, &d.init) {
                    let f = match init {
                        Expression::FunctionExpression(f) => f.body.as_ref().map(|b| {
                            (
                                param_names(&f.params),
                                f.r#async,
                                &*f.params,
                                parameter_type_narrowing(&f.params),
                                &**b,
                                function_process_scope(b, &f.params),
                            )
                        }),
                        Expression::ArrowFunctionExpression(a) => Some((
                            param_names(&a.params),
                            a.r#async,
                            &*a.params,
                            parameter_type_narrowing(&a.params),
                            &*a.body,
                            function_process_scope(&a.body, &a.params),
                        )),
                        _ => None,
                    };
                    if let Some((
                        params,
                        is_async,
                        formal_params,
                        parameter_type_narrowing,
                        body,
                        process_scope,
                    )) = f
                    {
                        out.push((
                            depth,
                            JsFunctionDefinition {
                                name: id.name.as_str().to_string(),
                                params,
                                formal_params,
                                is_async,
                                parameter_type_narrowing,
                                body,
                                process_scope,
                            },
                        ));
                        collect_stmt_functions(&body.statements, out, depth + 1);
                    }
                }
            }
        }
        _ => {}
    }
}
