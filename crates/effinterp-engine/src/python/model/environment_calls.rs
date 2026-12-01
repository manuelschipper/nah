//! Environment reads and mutations from Python API calls and subscripts.

use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};
use rustpython_parser::ast::{self, Expr};
use rustpython_parser::text_size::TextRange;

use super::PythonWalker;
use crate::python::resolve::str_literal;
use crate::value::unresolved_resource;

impl PythonWalker<'_, '_> {
    /// Environment API calls retain a variable name only with literal or
    /// class-string evidence.
    pub(super) fn model_environment_call(
        &mut self,
        name: &str,
        call: &ast::ExprCall,
        span: TextRange,
    ) {
        let operation = if name == "os.getenv" || name == "os.environ.get" {
            "environment.read"
        } else {
            "environment.write"
        };
        let resource = call
            .args
            .first()
            .and_then(|arg| {
                str_literal(arg).or_else(|| {
                    let Expr::Attribute(attr) = arg else {
                        return None;
                    };
                    let class = match attr.value.as_ref() {
                        Expr::Name(name) if name.id.as_str() == "self" => {
                            self.current_class.as_ref()?
                        }
                        Expr::Name(name) => name.id.as_str(),
                        _ => return None,
                    };
                    self.class_strings
                        .get(&(class.to_string(), attr.attr.to_string()))
                        .cloned()
                })
            })
            .filter(|name| !name.is_empty())
            .map(|name| ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name },
            })
            .unwrap_or_else(|| unresolved_resource("environment"));
        let node = self.span_node(span);
        let unset = matches!(name, "os.unsetenv" | "os.environ.pop" | "os.environ.clear");
        self.emit(operation, resource, &[("unset", unset)], node);
    }

    pub(super) fn model_environment_update(&mut self, call: &ast::ExprCall, span: TextRange) {
        let node = self.span_node(span);
        for argument in &call.args {
            let Expr::Dict(dict) = argument else {
                self.emit(
                    "environment.write",
                    unresolved_resource("environment"),
                    &[],
                    node,
                );
                continue;
            };
            for key in &dict.keys {
                let resource = key
                    .as_ref()
                    .and_then(str_literal)
                    .filter(|name| !name.is_empty())
                    .map(|name| ResourceExpr::Concrete {
                        identity: ResourceIdentity::EnvironmentVariable { name },
                    })
                    .unwrap_or_else(|| unresolved_resource("environment"));
                self.emit("environment.write", resource, &[], node);
            }
        }
        for keyword in &call.keywords {
            let resource = keyword
                .arg
                .as_ref()
                .map(|name| name.to_string())
                .filter(|name| !name.is_empty())
                .map(|name| ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable { name },
                })
                .unwrap_or_else(|| unresolved_resource("environment"));
            self.emit("environment.write", resource, &[], node);
        }
    }

    /// `os.environ[k] = v` — an environment write via subscript assignment.
    pub(in crate::python) fn env_subscript_write(&mut self, target: &Expr, unset: bool) {
        let Expr::Subscript(sub) = target else {
            return;
        };
        if self.imports.resolve_callee(&sub.value).as_deref() != Some("os.environ") {
            return;
        }
        let resource = str_literal(&sub.slice)
            .filter(|name| !name.is_empty())
            .map(|name| ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name },
            })
            .unwrap_or_else(|| unresolved_resource("environment"));
        let node = self.span_node(sub.range);
        self.emit("environment.write", resource, &[("unset", unset)], node);
    }

    /// Path expansion reads only the environment names present in the lowered path.
    pub(super) fn model_environment_path_expansion(
        &mut self,
        call: &ast::ExprCall,
        node: ProvenanceRef,
    ) -> bool {
        let Some(resource) = self.modeled_path(&Expr::Call(call.clone())) else {
            return false;
        };
        if matches!(resource, ResourceExpr::Unresolved { .. }) {
            return false;
        }
        fn names(resource: &ResourceExpr, out: &mut std::collections::BTreeSet<String>) {
            match resource {
                ResourceExpr::Environment { name } => {
                    out.insert(name.clone());
                }
                ResourceExpr::Join { parts } => {
                    for part in parts {
                        names(part, out);
                    }
                }
                _ => {}
            }
        }
        let mut env = std::collections::BTreeSet::new();
        names(&resource, &mut env);
        for name in env {
            self.emit(
                "environment.read",
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable { name },
                },
                &[],
                node,
            );
        }
        true
    }
}
