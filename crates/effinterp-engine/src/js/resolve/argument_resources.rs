//! Filesystem, network and executable identities denoted by JavaScript arguments.

use effinterp_proto::{PathPlatform, ResourceExpr, ResourceIdentity};
use oxc_ast::ast::{Argument, BindingPattern, Declaration, Expression, NewExpression, Program};

use super::JsResourceBindings;
use super::callee_resolution::resolve_js_api_callee;
use super::process_inputs::{
    JsLiteralEnvironmentRead, is_process_env, is_process_object, literal_environment_read,
    process_argv_index, process_env_name,
};
use crate::js::bindings::Bindings;
use crate::js::call_arguments::argument_expr;
use crate::js::expression_values::{cooked_template_string, unwrap_awaited_expression};
use crate::js::source_string::is_home_directory_call;
use crate::js::source_string_state::SourceStringState;
use crate::js::walker::JsWalker;
use crate::js::{MAX_WALK_DEPTH, literal_members};
use crate::summary::is_resolvable;
use crate::value::{fs_path_resource, parse_url_endpoint, unresolved_resource};

/// Lower a filesystem-path argument expression to a resource. `path.join(...)`
/// becomes a join expression; templates keep symbolic parts; an identifier
/// bound to a caller argument (a function parameter) resolves to that
/// argument's expression, which is how argument substitution flows into a
/// callee's effects.
pub(in crate::js) fn js_fs_resource(
    expr: &Expression,
    runtime_cwd: Option<ResourceExpr>,
    source_cwd: Option<&str>,
    env: &JsResourceBindings,
    bindings: &Bindings,
) -> ResourceExpr {
    match unwrap_awaited_expression(expr) {
        Expression::ComputedMemberExpression(member) if bindings.process_runtime() => {
            process_argv_index(member)
                .and_then(|index| env.get(&format!("process.argv[{index}]")))
                .map(|operand| match operand {
                    // A literal operand names a path under the current cwd.
                    ResourceExpr::Literal { value } => {
                        crate::paths::resolve_fs_path_with_cwd(value, runtime_cwd.clone())
                    }
                    operand => operand.clone(),
                })
                .or_else(|| {
                    is_process_env(&member.object)
                        .then(|| literal_members::literal_property_name(&member.expression))
                        .flatten()
                        .and_then(|name| {
                            environment_variable_path(
                                &name,
                                member.span.start,
                                runtime_cwd.clone(),
                                bindings,
                            )
                        })
                })
                .unwrap_or(unresolved_resource("filesystem"))
        }
        Expression::StaticMemberExpression(member) if bindings.process_runtime() => {
            process_env_name(member)
                .and_then(|name| {
                    environment_variable_path(&name, member.span.start, runtime_cwd, bindings)
                })
                .unwrap_or(unresolved_resource("filesystem"))
        }
        Expression::StringLiteral(s) => {
            crate::paths::resolve_fs_path_with_cwd(s.value.as_str(), runtime_cwd)
        }
        Expression::Identifier(id) => match env.get(id.name.as_str()) {
            Some(bound) => bound.clone(),
            None => unresolved_resource("filesystem"),
        },
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            let Some(text) = cooked_template_string(t) else {
                return unresolved_resource("filesystem");
            };
            crate::paths::resolve_fs_path_with_cwd(&text, runtime_cwd)
        }
        Expression::TemplateLiteral(t) => {
            // Interleave literal quasis and symbolic expressions in order.
            let mut parts = Vec::new();
            for (i, quasi) in t.quasis.iter().enumerate() {
                let raw = quasi.value.raw.as_str();
                if !raw.is_empty() {
                    parts.push(if i == 0 {
                        crate::paths::resolve_fs_path_with_cwd(raw, runtime_cwd.clone())
                    } else {
                        fs_path_resource(raw)
                    });
                }
                if let Some(e) = t.expressions.get(i) {
                    parts.push(js_fs_resource(e, None, source_cwd, env, bindings));
                }
            }
            match parts.len() {
                0 => unresolved_resource("filesystem"),
                1 => parts.pop().unwrap(),
                _ => ResourceExpr::Join { parts },
            }
        }
        Expression::CallExpression(call)
            if bindings.process_runtime()
                && call.arguments.is_empty()
                && matches!(unwrap_awaited_expression(&call.callee), Expression::StaticMemberExpression(member)
                    if is_process_object(&member.object) && member.property.name.as_str() == "cwd") =>
        {
            runtime_cwd.unwrap_or_else(|| ResourceExpr::Parameter {
                name: "cwd".to_string(),
            })
        }
        Expression::CallExpression(call) if is_home_directory_call(call, bindings) => {
            environment_variable_path("HOME", call.span.start, runtime_cwd, bindings)
                .map(crate::value::home_directory_resource)
                .unwrap_or(unresolved_resource("filesystem"))
        }
        Expression::CallExpression(call) => {
            if let Some(callee) =
                resolve_js_api_callee(unwrap_awaited_expression(&call.callee), bindings)
                && matches!(callee.module.as_str(), "path" | "path/posix")
                && matches!(callee.function.as_str(), "join" | "resolve")
            {
                let mut parts: Vec<ResourceExpr> = call
                    .arguments
                    .iter()
                    .filter_map(|a| a.as_expression())
                    .map(|e| {
                        let mut text = String::new();
                        if append_literal_path_text(e, &mut text, 0).is_some() {
                            fs_path_resource(&text)
                        } else {
                            js_fs_resource(e, None, source_cwd, env, bindings)
                        }
                    })
                    .collect();
                if !parts.is_empty() {
                    let first_is_relative = matches!(
                        parts.first(),
                        Some(ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path },
                        }) if !effinterp_proto::is_absolute_path(path, PathPlatform::Posix)
                    );
                    if first_is_relative {
                        parts.insert(
                            0,
                            runtime_cwd.unwrap_or_else(|| ResourceExpr::Parameter {
                                name: "cwd".to_string(),
                            }),
                        );
                    }
                    return effinterp_proto::normalize_resource(
                        ResourceExpr::Join { parts },
                        PathPlatform::Posix,
                    );
                }
            }
            unresolved_resource("filesystem")
        }
        // `new URL('../package.json', import.meta.url)` — the first argument
        // is the path when it is a relative/absolute file specifier, not a URL.
        Expression::NewExpression(new_expr) => {
            url_file_resource(new_expr, source_cwd, env, bindings)
                .unwrap_or(unresolved_resource("filesystem"))
        }
        _ => unresolved_resource("filesystem"),
    }
}

/// A path read at `span` from an environment variable (`process.env.HOME`,
/// or `os.homedir()`, which returns `$HOME` whenever it is set). The variable
/// stays symbolic for the effect site to resolve from the host context; a
/// literal module-scope write before the read is its value. A module that can
/// rewrite the environment otherwise leaves the path unresolved.
fn environment_variable_path(
    name: &str,
    span: u32,
    cwd: Option<ResourceExpr>,
    bindings: &Bindings,
) -> Option<ResourceExpr> {
    if name.is_empty() {
        return None;
    }
    if bindings.environment_rewrites_are_literal() {
        return match literal_environment_read(name, span) {
            None | Some(JsLiteralEnvironmentRead::Host) => Some(ResourceExpr::Environment {
                name: name.to_string(),
            }),
            Some(JsLiteralEnvironmentRead::Value(value)) => {
                Some(crate::paths::resolve_fs_path_with_cwd(&value, cwd))
            }
            Some(JsLiteralEnvironmentRead::Unknown) => None,
        };
    }
    (!bindings.environment_is_rewritten()).then(|| ResourceExpr::Environment {
        name: name.to_string(),
    })
}

/// Record module-level `const/let/var NAME = <path>` constants whose value
/// lowers to a usable resource (a literal, a template, a `path.join`). Later
/// declarations win, and an earlier constant is visible to a later one. Used to
/// resolve a constant referenced inside a helper's return or effect
/// (e.g. `path.join(BASE, t)`).
pub(in crate::js) fn collect_js_path_constants(
    program: &Program,
    runtime_cwd: Option<ResourceExpr>,
    source_cwd: Option<&str>,
    bindings: &Bindings,
) -> JsResourceBindings {
    let mut env = JsResourceBindings::new();
    for stmt in &program.body {
        let Some(Declaration::VariableDeclaration(v)) = stmt.as_declaration() else {
            continue;
        };
        for d in &v.declarations {
            if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&d.id, &d.init) {
                let resolved =
                    js_fs_resource(init, runtime_cwd.clone(), source_cwd, &env, bindings);
                if is_resolvable(&resolved) {
                    env.insert(id.name.as_str().to_string(), resolved);
                }
            }
        }
    }
    env
}

/// Lower a URL argument to a network endpoint only when its text is available.
pub(in crate::js) fn js_url_resource(expr: &Expression) -> ResourceExpr {
    let url = match unwrap_awaited_expression(expr) {
        Expression::StringLiteral(url) => url.value.as_str().to_string(),
        Expression::TemplateLiteral(template) if template.expressions.is_empty() => {
            let Some(url) = cooked_template_string(template) else {
                return unresolved_resource("network");
            };
            url
        }
        _ => {
            return unresolved_resource("network");
        }
    };
    parse_url_endpoint(&url)
        .map(|identity| ResourceExpr::Concrete { identity })
        .unwrap_or(unresolved_resource("network"))
}

/// `new URL('../package.json', import.meta.url)` (or any `new URL` whose first
/// argument is a file specifier, not a scheme URL): the string is the path.
fn url_file_resource(
    new_expr: &NewExpression,
    source_cwd: Option<&str>,
    env: &JsResourceBindings,
    bindings: &Bindings,
) -> Option<ResourceExpr> {
    let Expression::Identifier(id) = unwrap_awaited_expression(&new_expr.callee) else {
        return None;
    };
    if id.name.as_str() != "URL" {
        return None;
    }
    let first = new_expr.arguments.first()?.as_expression()?;
    match unwrap_awaited_expression(first) {
        Expression::StringLiteral(s) => {
            let text = s.value.as_str();
            if text.contains("://") {
                return None;
            }
            Some(crate::paths::resolve_fs_path(text, source_cwd))
        }
        other => {
            let source_cwd_resource = source_cwd.map(|path| ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath {
                    path: path.to_string(),
                },
            });
            let resolved = js_fs_resource(other, source_cwd_resource, source_cwd, env, bindings);
            is_resolvable(&resolved).then_some(resolved)
        }
    }
}

/// The process an exec-shaped call names: the first argument when it is a
/// string literal (`exec("git", ...)` / `execFile("npm", ...)`).
pub(in crate::js) fn js_process_resource(expr: &Expression) -> ResourceExpr {
    match unwrap_awaited_expression(expr) {
        Expression::StringLiteral(s) => {
            let name = s.value.as_str();
            if name.is_empty() {
                return unresolved_resource("process");
            }
            ResourceExpr::Concrete {
                identity: ResourceIdentity::Process {
                    executable: name.to_string(),
                    path: None,
                    argv: Vec::new(),
                    cwd: None,
                },
            }
        }
        _ => unresolved_resource("process"),
    }
}

fn append_literal_path_text(expr: &Expression<'_>, text: &mut String, depth: u32) -> Option<()> {
    if depth >= MAX_WALK_DEPTH {
        return None;
    }
    match unwrap_awaited_expression(expr) {
        Expression::StringLiteral(value) => text.push_str(value.value.as_str()),
        Expression::TemplateLiteral(value) if value.expressions.is_empty() => {
            text.push_str(&cooked_template_string(value)?);
        }
        Expression::BinaryExpression(binary) if binary.operator.as_str() == "+" => {
            append_literal_path_text(&binary.left, text, depth + 1)?;
            append_literal_path_text(&binary.right, text, depth + 1)?;
        }
        _ => return None,
    }
    Some(())
}

impl<'a> JsWalker<'_, 'a> {
    /// Lower an argument in the saved source-string state when one is supplied.
    pub(in crate::js) fn argument_path_resource(
        &self,
        argument: &Expression<'a>,
        state: Option<&SourceStringState>,
    ) -> ResourceExpr {
        js_fs_resource(
            argument,
            self.runtime_cwd_resource.clone(),
            self.source_cwd,
            state.map_or(&self.param_env, |state| &state.param_env),
            self.bindings,
        )
    }

    /// Lower an argument as a path for callee parameter binding without applying the runtime cwd.
    pub(in crate::js) fn argument_path_without_cwd(&self, arg: &Argument<'a>) -> ResourceExpr {
        match argument_expr(arg) {
            Some(expr) => js_fs_resource(
                expr,
                None,
                self.source_cwd,
                &self.cwd_param_env,
                self.bindings,
            ),
            None => unresolved_resource("filesystem"),
        }
    }
}
