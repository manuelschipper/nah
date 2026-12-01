//! Execution-local and supplied host environment for a declarative invocation.

use effinterp_model_schema::EnvironmentGateDeclaration;
use effinterp_proto::ResourceExpr;

use crate::models::InvocationCtx;
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use super::ParsedInvocation;

impl ParsedInvocation {
    /// Host values are supplied only in a host realm that tracks the host context environment.
    pub(in crate::models::registry) fn with_invocation_environment(
        mut self,
        ctx: &InvocationCtx<'_>,
        host_realm: bool,
    ) -> Self {
        self.environment = ctx
            .nest
            .environments
            .borrow()
            .last()
            .cloned()
            .unwrap_or_default();
        self.environment_unsets = ctx.nest.current_environment_unsets();
        if host_realm && ctx.tracks_host_context_environment() {
            self.host_environment = ctx.nest.context.map(|context| {
                context
                    .env
                    .keys()
                    .filter_map(|name| match ctx.host_env(name) {
                        Some(ResourceExpr::Literal { value }) => Some((name.clone(), value)),
                        _ => None,
                    })
                    .collect()
            });
        }
        self
    }

    /// An execution-local unset takes precedence over a supplied host value.
    pub(super) fn effective_environment(&self, name: &str) -> Option<ResourceExpr> {
        if self.environment_unsets.contains(name) {
            return None;
        }
        if let Some(value) = self.environment.get(name) {
            return Some(value.clone().unwrap_or(unresolved_resource("value")));
        }
        self.host_environment
            .as_ref()
            .and_then(|env| env.get(name))
            .map(|value| ResourceExpr::Literal {
                value: value.clone(),
            })
    }

    /// How the subject's supplied environment answers for one name: `None`
    /// when nothing enumerated it, `Some(None)` when it is proven unset.
    pub(super) fn supplied_environment(&self, name: &str) -> Option<Option<ResourceExpr>> {
        if self.environment_unsets.contains(name) {
            return Some(None);
        }
        if let Some(value) = self.environment.get(name) {
            return Some(Some(value.clone().unwrap_or(unresolved_resource("value"))));
        }
        let host = self.host_environment.as_ref()?;
        Some(host.get(name).map(|value| ResourceExpr::Literal {
            value: value.clone(),
        }))
    }

    /// Whether every gated name is unset or holds an accepted value; `None`
    /// when the supplied environment leaves one of them undecided.
    pub(super) fn environment_gate(&self, gate: &EnvironmentGateDeclaration) -> Option<bool> {
        let mut accepted = true;
        for name in &gate.names {
            accepted &= match self.supplied_environment(name)? {
                None => true,
                Some(ResourceExpr::Literal { value }) => gate.values.iter().any(|allowed| {
                    self.literal_value(allowed, None)
                        .is_some_and(|allowed| allowed == value)
                }),
                Some(_) => false,
            };
        }
        Some(accepted)
    }

    /// The word stays symbolic if local bindings and supplied host values leave the name unknown.
    pub(super) fn environment_word(&self, name: &str, default: &str) -> Word {
        if self.environment_unsets.contains(name) {
            return Word::literal(default);
        }
        if let Some(value) = self.environment.get(name) {
            return match value {
                Some(ResourceExpr::Literal { value }) => Word::literal(value.clone()),
                Some(ResourceExpr::Environment { name }) => {
                    Word::new(vec![WordPart::Env(name.clone())])
                }
                Some(_) | None => Word::new(vec![WordPart::Unknown]),
            };
        }
        match &self.host_environment {
            Some(environment) => environment
                .get(name)
                .cloned()
                .map(Word::literal)
                .unwrap_or_else(|| Word::literal(default)),
            None => Word::new(vec![WordPart::Env(name.to_string())]),
        }
    }

    /// A local environment binding can supply a structured resource expression.
    pub(super) fn environment_expr(&self, name: &str, default: &str) -> ResourceExpr {
        if self.environment_unsets.contains(name) {
            return ResourceExpr::Literal {
                value: default.to_string(),
            };
        }
        if let Some(value) = self.environment.get(name) {
            return value.clone().unwrap_or(unresolved_resource("unknown"));
        }
        match &self.host_environment {
            Some(environment) => environment
                .get(name)
                .cloned()
                .map(|value| ResourceExpr::Literal { value })
                .unwrap_or_else(|| ResourceExpr::Literal {
                    value: default.to_string(),
                }),
            None => ResourceExpr::Environment {
                name: name.to_string(),
            },
        }
    }
}
