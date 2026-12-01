//! Effects and value substitution for the runtime's process environment.

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    Effect, Modality, Operation, ProvenanceKind, ProvenanceRef, ResourceExpr, ResourceIdentity,
};
use oxc_ast::ast::{CallExpression, Expression};
use oxc_span::Span;

use super::object_literals::{JsObjectLiteralBindings, js_object_literal};
use crate::js::call_arguments::logical_call_argument;
use crate::js::expression_values::unparen;
use crate::js::resolve;
use crate::js::walker::JsWalker;
use crate::value::unresolved_resource;

/// Detect Object.assign when its first logical argument is the process environment.
pub(in crate::js) fn object_assigns_process_env(call: &CallExpression<'_>) -> bool {
    let Expression::StaticMemberExpression(callee) = unparen(&call.callee) else {
        return false;
    };
    if callee.property.name.as_str() != "assign"
        || !matches!(unparen(&callee.object), Expression::Identifier(id) if id.name == "Object")
    {
        return false;
    }
    logical_call_argument(&call.arguments, 0)
        .and_then(|(target, _)| target)
        .is_some_and(resolve::is_process_env)
}

/// Recover process environment keys from an object, with a hole for each unknown contributor.
pub(in crate::js) fn object_env_keys(
    expr: &Expression<'_>,
    bindings: &JsObjectLiteralBindings,
) -> Option<Vec<Option<String>>> {
    match unparen(expr) {
        Expression::Identifier(id) => bindings
            .get(id.name.as_str())
            .map(|literal| literal.env_keys.clone()),
        Expression::ObjectExpression(_) => {
            js_object_literal(expr, bindings).map(|literal| literal.env_keys)
        }
        _ => None,
    }
}

impl<'a> JsWalker<'_, 'a> {
    /// Record each known key Object.assign writes to process.env. An open source
    /// contributes an unresolved environment write.
    pub(super) fn model_process_env_assign(&mut self, call: &CallExpression<'a>) -> bool {
        if !object_assigns_process_env(call) {
            return false;
        }
        if !self.process_runtime {
            self.unsupported_process_receiver(call.span);
            return true;
        }
        for argument in call.arguments.iter().skip(1) {
            let Some(keys) = argument
                .as_expression()
                .and_then(|source| object_env_keys(source, &self.object_literal_vars))
            else {
                self.unknown_env_effect("environment.write", false, call.span);
                continue;
            };
            for key in keys {
                match key {
                    Some(name) => self.env_effect("environment.write", &name, false, call.span),
                    None => self.unknown_env_effect("environment.write", false, call.span),
                }
            }
        }
        true
    }

    /// An environment write records the name for child inheritance when it sets a value.
    pub(in crate::js) fn env_effect(
        &mut self,
        operation: &str,
        name: &str,
        unset: bool,
        span: Span,
    ) {
        if name.is_empty() {
            self.unknown_env_effect(operation, unset, span);
            return;
        }
        if operation == "environment.write" && !unset {
            self.written_environment.insert(name.to_string());
        }
        let node = self.span_node(span);
        self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource: ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable {
                    name: name.to_string(),
                },
            },
            attributes: unset
                .then(|| ("unset".to_string(), AttrValue::Bool(true)))
                .into_iter()
                .collect(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node],
        });
    }

    pub(in crate::js) fn unknown_env_effect(&mut self, operation: &str, unset: bool, span: Span) {
        let node = self.span_node(span);
        self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource: unresolved_resource("environment"),
            attributes: unset
                .then(|| ("unset".to_string(), AttrValue::Bool(true)))
                .into_iter()
                .collect(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node],
        });
    }

    /// A whole-environment read (`process.env` handed to a callee).
    pub(in crate::js) fn whole_env_read(&mut self, span: Span) {
        let node = self.span_node(span);
        self.builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("environment.read"),
            resource: unresolved_resource("environment"),
            attributes: Default::default(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![node],
        });
    }

    /// Report partial environment coverage once when the process receiver lacks runtime backing.
    pub(in crate::js) fn unsupported_process_receiver(&mut self, span: Span) {
        if self.unsupported_process_receiver_reported {
            return;
        }
        self.unsupported_process_receiver_reported = true;
        let node = self.span_node(span);
        self.builder
            .declare_coverage(Domain::new("environment"), CoverageLevel::Partial);
        self.builder.boundary(Boundary {
            reason: BoundaryReason::PARTIAL_ANALYSIS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new("environment")],
            provenance: vec![node],
            limit: None,
            detail: Some("process receiver is not runtime-backed".to_string()),
        });
    }

    /// Replace an environment reference with the value the host supplied for
    /// it, so a path built from `process.env.HOME` resolves as precisely as
    /// the same path written out. Every substituted name contributes the
    /// provenance of the binding it came from.
    pub(super) fn resolve_host_environment(
        &mut self,
        resource: &mut ResourceExpr,
        provenance: &mut Vec<ProvenanceRef>,
    ) {
        match resource {
            ResourceExpr::Property { base, name }
                if name == crate::value::HOME_DIRECTORY_PROPERTY =>
            {
                let mut home = (**base).clone();
                if self.builder.is_host_realm()
                    && self.nest.current_environment_unsets().contains("HOME")
                    && matches!(&home, ResourceExpr::Environment { name } if name == "HOME")
                    && (!self.bindings.environment_is_rewritten()
                        || self.bindings.environment_rewrites_are_literal())
                {
                    home = self.nest.home_directory_value();
                    provenance.push(self.builder.node(
                        ProvenanceKind::HostContext {
                            name: "account_home".into(),
                        },
                        &[],
                    ));
                } else {
                    self.resolve_host_environment(&mut home, provenance);
                }
                *resource = home;
            }
            ResourceExpr::Environment { name } => {
                let Some(value) = self.host_environment_value(name) else {
                    return;
                };
                if let Some(node) = self.nest.current_environment_node(name) {
                    provenance.push(node);
                } else {
                    provenance.push(self.builder.node(
                        ProvenanceKind::HostContext {
                            name: format!("env.{name}"),
                        },
                        &[],
                    ));
                }
                *resource = value;
            }
            ResourceExpr::Join { parts }
            | ResourceExpr::Union {
                alternatives: parts,
            } => {
                for part in parts {
                    self.resolve_host_environment(part, provenance);
                }
            }
            ResourceExpr::Property { base, .. } => self.resolve_host_environment(base, provenance),
            _ => {}
        }
    }

    pub(super) fn substitute_host_literals(&self, resource: &mut ResourceExpr) {
        match resource {
            ResourceExpr::Property { base, name }
                if name == crate::value::HOME_DIRECTORY_PROPERTY =>
            {
                let mut home = (**base).clone();
                if self.builder.is_host_realm()
                    && self.nest.current_environment_unsets().contains("HOME")
                    && matches!(&home, ResourceExpr::Environment { name } if name == "HOME")
                    && (!self.bindings.environment_is_rewritten()
                        || self.bindings.environment_rewrites_are_literal())
                {
                    home = self.nest.home_directory_value();
                }
                self.substitute_host_literals(&mut home);
                *resource = home;
            }
            ResourceExpr::Environment { name } => {
                // Inline code takes host values; other launches retain their
                // symbolic operands for argument substitution.
                if self.builder.current_launch_is_inline()
                    && let Some(ResourceExpr::Literal { value }) = self.host_environment_value(name)
                {
                    *resource = ResourceExpr::Literal { value };
                }
            }
            ResourceExpr::Join { parts }
            | ResourceExpr::Union {
                alternatives: parts,
            } => {
                for part in parts.iter_mut() {
                    self.substitute_host_literals(part);
                }
            }
            ResourceExpr::Property { base, .. } => self.substitute_host_literals(base),
            _ => {}
        }
    }

    pub(super) fn host_environment_value(&self, name: &str) -> Option<ResourceExpr> {
        // Under literal writes alone, a variable still symbolic here was read
        // before every write to it, so it holds the host's value.
        if (self.bindings.environment_is_rewritten()
            && !self.bindings.environment_rewrites_are_literal())
            || self.nest.current_environment_unsets().contains(name)
        {
            return None;
        }
        if let Some(value) = self
            .nest
            .environments
            .borrow()
            .last()
            .and_then(|environment| environment.get(name))
        {
            return value.clone();
        }
        self.nest
            .context
            .and_then(|context| context.env.get(name))
            .map(|value| ResourceExpr::Literal {
                value: value.clone(),
            })
    }
}
