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

    /// The exact effective environment value visible to the current
    /// execution. On a Windows host the name matches without regard to case
    /// ([`Self::windows_environment_value`]).
    pub(crate) fn environment_value(&self, name: &str) -> Option<ResourceExpr> {
        if self.windows_environment_names() {
            return self.windows_environment_value(name);
        }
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

    /// Whether environment names match without regard to case: on a Windows
    /// host, in cmd (`%userprofile%`), PowerShell (`$env:userprofile`) and the
    /// process environment alike.
    /// Unsupported: a POSIX realm (a container) under a Windows host, whose
    /// names also match without regard to case here.
    pub(crate) fn windows_environment_names(&self) -> bool {
        self.context
            .is_some_and(|context| context.os_dialect == effinterp_proto::OsDialect::Windows)
    }

    /// `name`'s value where Windows matches environment names without regard
    /// to case. A POSIX shell or `env` launching the program may hold names
    /// that differ only in case (`export FOO=…` beside an unset `foo`); the
    /// Windows environment block the program receives holds the set ones, so
    /// a set variant answers before an unset one, and set variants that
    /// disagree answer as each of their values. With no binding of any case,
    /// the host's value answers unless a variant was unset.
    fn windows_environment_value(&self, name: &str) -> Option<ResourceExpr> {
        let unsets = self.current_environment_unsets();
        let same = |candidate: &String| candidate.eq_ignore_ascii_case(name);
        let mut values = Vec::new();
        let mut unset = unsets.iter().any(same);
        if let Some(environment) = self.environments.borrow().last() {
            for (key, value) in environment.iter().filter(|(key, _)| same(key)) {
                if unsets.contains(key) {
                    unset = true;
                    continue;
                }
                let value = value.clone().unwrap_or(unresolved_resource("value"));
                if !values.contains(&value) {
                    values.push(value);
                }
            }
        }
        match values.len() {
            0 if unset => None,
            0 => self.host_environment_context().and_then(|context| {
                context
                    .env
                    .get(name)
                    .or_else(|| {
                        context
                            .env
                            .iter()
                            .find(|(key, _)| same(key))
                            .map(|(_, value)| value)
                    })
                    .map(|value| ResourceExpr::Literal {
                        value: value.clone(),
                    })
            }),
            1 => values.pop(),
            _ => Some(ResourceExpr::Union {
                alternatives: values,
            }),
        }
    }

    /// Forget every binding, unset and concealment of a name that differs
    /// from `name` only in case, where Windows matches environment names
    /// without regard to case: a binding of `name` made after them replaces
    /// them in the environment the program receives (`env USERPROFILE=a env
    /// userprofile=b` leaves `b`). Elsewhere nothing changes.
    pub(crate) fn forget_environment_case_variants(
        &self,
        name: &str,
        environment: &mut BTreeMap<String, Option<ResourceExpr>>,
        nodes: &mut BTreeMap<String, ProvenanceRef>,
        unsets: &mut BTreeSet<String>,
        concealed: &mut BTreeSet<String>,
    ) {
        if !self.windows_environment_names() {
            return;
        }
        let variant = |key: &String| key != name && key.eq_ignore_ascii_case(name);
        environment.retain(|key, _| !variant(key));
        nodes.retain(|key, _| !variant(key));
        unsets.retain(|key| !variant(key));
        concealed.retain(|key| !variant(key));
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

    /// Change the current execution's own environment, as a process that
    /// sets a variable of its own does (PowerShell's `$env:NAME = VALUE`): the
    /// variable holds `value` (`None` where the analysis cannot recover it)
    /// from `node` on, for its own later reads and every program it launches
    /// after. `value` is `Err(())` where the process removes the variable.
    /// Where Windows matches names without regard to case, either change
    /// replaces every case variant of the name
    /// ([`Self::forget_environment_case_variants`]).
    pub(crate) fn set_current_environment_value(
        &self,
        name: &str,
        value: Result<Option<ResourceExpr>, ()>,
        node: ProvenanceRef,
    ) {
        let mut environments = self.environments.borrow_mut();
        let mut nodes = self.environment_nodes.borrow_mut();
        let mut unsets = self.environment_unsets.borrow_mut();
        let mut concealed_frames = self.environment_concealed.borrow_mut();
        let (Some(environment), Some(nodes), Some(unsets)) =
            (environments.last_mut(), nodes.last_mut(), unsets.last_mut())
        else {
            return;
        };
        let mut no_concealed = BTreeSet::new();
        let concealed = concealed_frames.last_mut().unwrap_or(&mut no_concealed);
        self.forget_environment_case_variants(name, environment, nodes, unsets, concealed);
        concealed.remove(name);
        match value {
            Ok(value) => {
                environment.insert(name.to_string(), value);
                nodes.insert(name.to_string(), node);
                unsets.remove(name);
            }
            Err(()) => {
                environment.remove(name);
                nodes.remove(name);
                unsets.insert(name.to_string());
            }
        }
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
        for (name, value) in &transition.environment {
            nodes.remove(name);
            unsets.remove(name);
            // A rebind replaces the prior capture; the transition re-adds the
            // name below only when its new value is itself concealed.
            concealed.remove(name);
            if value.is_some() {
                self.forget_environment_case_variants(
                    name,
                    &mut environment,
                    &mut nodes,
                    &mut unsets,
                    &mut concealed,
                );
            }
        }
        environment.extend(transition.environment.clone());
        nodes.extend(transition.environment_nodes.clone());
        unsets.extend(transition.environment_unsets.clone());
        concealed.extend(transition.environment_concealed.clone());
        (environment, nodes, unsets, concealed)
    }
}
