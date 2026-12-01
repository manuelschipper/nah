//! Environment inheritance tracks unsets and provenance across transitions.
//! Crossing from the host into a foreign realm isolates default inheritance.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{HostContext, ProvenanceRef, ResourceExpr};

use super::{Nest, Transition};
use crate::value::unresolved_resource;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EnvironmentInheritance {
    Inherit,
    Reset,
    Independent,
    // A foreign realm starts without host mutations or explicit host unsets.
    Isolated,
}

/// The `environment_nodes` key recording a wrapper that injects variables
/// under names it does not state. No variable is named `*`, and the key is
/// inherited, replaced and cleared with the environment like a named node.
pub(crate) const INJECTED_ENVIRONMENT: &str = "*";

/// The environment values, their provenance, and the exported names a
/// transition passes to the nested execution.
pub(super) type InheritedEnvironment = (
    BTreeMap<String, Option<ResourceExpr>>,
    BTreeMap<String, ProvenanceRef>,
    BTreeSet<String>,
    BTreeSet<String>,
);

impl Nest<'_> {
    pub(crate) fn host_environment_context(&self) -> Option<&HostContext> {
        self.context.filter(|_| !self.independent_environment.get())
    }

    /// Whether nested shells must preserve overrides of supplied host values.
    pub(crate) fn tracks_host_context_environment(&self) -> bool {
        self.host_environment_context()
            .is_some_and(|context| !context.env.is_empty() || !context.env_unset.is_empty())
    }

    pub(crate) fn environment_is_closed(&self) -> bool {
        self.environment_closed
            .borrow()
            .last()
            .copied()
            .unwrap_or(false)
    }

    /// The wrapper that injected variables this execution's environment does
    /// not name, such as `doppler run`: a disclosed name the environment binds
    /// no node for may be one it injected.
    pub(crate) fn injected_environment_node(&self) -> Option<ProvenanceRef> {
        self.current_environment_node(INJECTED_ENVIRONMENT)
    }

    /// The injection that may define `name` in this execution: the name is
    /// unbound, or keeps the binding it had in the execution the injection
    /// entered. A name rebound after the injection holds only the later value.
    pub(crate) fn injected_environment_node_for(&self, name: &str) -> Option<ProvenanceRef> {
        let frames = self.environment_nodes.borrow();
        let injection = *frames.last()?.get(INJECTED_ENVIRONMENT)?;
        let injected = frames
            .iter()
            .find(|nodes| nodes.get(INJECTED_ENVIRONMENT) == Some(&injection))?;
        (frames.last()?.get(name) == injected.get(name)).then_some(injection)
    }

    pub(crate) fn current_environment_node(&self, name: &str) -> Option<ProvenanceRef> {
        self.environment_nodes
            .borrow()
            .last()
            .and_then(|nodes| nodes.get(name).copied())
    }

    /// The exact effective environment value visible to the current execution.
    pub(crate) fn environment_value(&self, name: &str) -> Option<ResourceExpr> {
        if self.current_environment_unsets().contains(name) {
            return None;
        }
        self.bound_environment_value(name).or_else(|| {
            self.host_environment_context()
                .and_then(|context| context.env.get(name))
                .map(|value| ResourceExpr::Literal {
                    value: value.clone(),
                })
        })
    }

    /// An explicit binding in the current execution, independent of host defaults.
    pub(crate) fn bound_environment_value(&self, name: &str) -> Option<ResourceExpr> {
        self.environments
            .borrow()
            .last()
            .and_then(|environment| environment.get(name))
            .map(|value| value.clone().unwrap_or(unresolved_resource("value")))
    }

    /// The HOME value or, after an unset, the original host home that an
    /// account-home fallback may still select. This never sets HOME again.
    pub(crate) fn home_directory_value(&self) -> ResourceExpr {
        self.environment_value("HOME")
            .or_else(|| {
                self.context
                    .and_then(|context| context.env.get("HOME"))
                    .map(|value| ResourceExpr::Literal {
                        value: value.clone(),
                    })
            })
            .unwrap_or_else(|| ResourceExpr::Environment {
                name: "HOME".into(),
            })
    }

    /// The host account's home from the initial context, independent of
    /// environment assignments made by the invocation.
    pub(crate) fn account_home(&self) -> Option<&str> {
        self.context
            .and_then(|context| context.env.get("HOME"))
            .filter(|home| !home.is_empty())
            .map(String::as_str)
    }

    /// The names [`Self::environment_value`] can answer for the current
    /// execution: its own bindings and the supplied host values, less the
    /// names it unset.
    pub(crate) fn environment_names(&self) -> BTreeSet<String> {
        let unsets = self.current_environment_unsets();
        self.environments
            .borrow()
            .last()
            .into_iter()
            .flat_map(|environment| environment.keys().cloned())
            .chain(
                self.host_environment_context()
                    .into_iter()
                    .flat_map(|context| context.env.keys().cloned()),
            )
            .filter(|name| !unsets.contains(name))
            .collect()
    }

    pub(crate) fn current_environment_unsets(&self) -> BTreeSet<String> {
        self.environment_unsets
            .borrow()
            .last()
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn current_environment_concealed(&self) -> BTreeSet<String> {
        self.environment_concealed
            .borrow()
            .last()
            .cloned()
            .unwrap_or_default()
    }

    /// Rebinding a name discards the previous provenance and concealment.
    pub(super) fn inherited_environment(&self, transition: &Transition) -> InheritedEnvironment {
        let mut environment = if transition.inherit_environment == EnvironmentInheritance::Inherit {
            self.environments
                .borrow()
                .last()
                .cloned()
                .unwrap_or_default()
        } else if transition.inherit_environment == EnvironmentInheritance::Reset {
            self.host_environment_context()
                .map(|context| {
                    context
                        .env
                        .keys()
                        .cloned()
                        .map(|name| (name, None))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Default::default()
        };
        let mut nodes = if transition.inherit_environment == EnvironmentInheritance::Inherit {
            self.environment_nodes
                .borrow()
                .last()
                .cloned()
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        let mut unsets = if transition.inherit_environment == EnvironmentInheritance::Inherit {
            self.current_environment_unsets()
        } else if transition.inherit_environment == EnvironmentInheritance::Reset {
            self.host_environment_context()
                .map(|context| context.env.keys().cloned().collect())
                .unwrap_or_default()
        } else {
            Default::default()
        };
        let mut concealed = if transition.inherit_environment == EnvironmentInheritance::Inherit {
            self.current_environment_concealed()
        } else {
            BTreeSet::new()
        };
        // An injection may define any name, including one the parent unset:
        // such a name is no longer bound to its absence.
        if transition
            .environment_nodes
            .contains_key(INJECTED_ENVIRONMENT)
        {
            for name in std::mem::take(&mut unsets) {
                environment.remove(&name);
                nodes.remove(&name);
            }
        }
        for name in transition.environment.keys() {
            nodes.remove(name);
            unsets.remove(name);
            // A rebind replaces the prior capture; the transition re-adds the
            // name below only when its new value is itself concealed.
            concealed.remove(name);
        }
        environment.extend(transition.environment.clone());
        nodes.extend(transition.environment_nodes.clone());
        unsets.extend(transition.environment_unsets.clone());
        concealed.extend(transition.environment_concealed.clone());
        (environment, nodes, unsets, concealed)
    }
}
