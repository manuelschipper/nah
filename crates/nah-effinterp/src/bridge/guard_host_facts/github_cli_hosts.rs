//! GitHub CLI host-configuration queries and observed host checks.

use nah_proto::observation::{Observation, ObservationValue};

use crate::plan_view::PlanView;

/// Whether the policy asks GitHub CLI's hosts file about a gh token the call
/// sends in an authentication header: one gh prints for its default host, or
/// for a named host other than github.com that a request goes to.
pub(in crate::bridge) fn needs_github_cli_hosts(plan: &effinterp_proto::Plan) -> bool {
    use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity};

    let requests = || {
        plan.effects
            .iter()
            .filter_map(|request| match &request.resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::NetworkEndpoint { host, .. },
                } if request.realm.is_host()
                    && request.attributes.contains_key("authentication_argument") =>
                {
                    Some(host.to_ascii_lowercase())
                }
                _ => None,
            })
    };
    plan.effects.iter().any(|effect| {
        effect.realm.is_host()
            && effect.operation.as_str() == "credential.read_request"
            && match &effect.resource {
                ResourceExpr::Concrete {
                    identity:
                        ResourceIdentity::CredentialStore {
                            provider, store, ..
                        },
                } if provider == "gh" => match store {
                    None => {
                        effect.attributes.get("default_host") == Some(&AttrValue::Bool(true))
                            && requests().next().is_some()
                    }
                    Some(store) => {
                        let store = store.to_ascii_lowercase();
                        store != "github.com"
                            && store != "api.github.com"
                            && requests().any(|target| {
                                target == store
                                    || target.strip_prefix("api.") == Some(store.as_str())
                            })
                    }
                },
                _ => false,
            }
    })
}

/// Whether GitHub CLI's observed hosts file configures `host` (ASCII
/// case-insensitive) without in-call environment overrides (`HOME` or
/// `GITHUB_CLI_AUTH_OVERRIDES`) or filesystem mutations outside `/dev/null`.
/// False for startup code.
pub(super) fn github_cli_configures_host(
    view: &PlanView<'_>,
    observation: &Observation,
    startup_code: bool,
    host: &str,
) -> bool {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    use nah_proto::observation::GITHUB_CLI_AUTH_OVERRIDES;

    let plan = view.plan();
    !startup_code
        && !plan.execution_graph.nodes.iter().any(|execution| {
            execution.environment.keys().any(|name| {
                name == "HOME" || GITHUB_CLI_AUTH_OVERRIDES.contains(&name.as_str())
            })
        })
        // The host fact predates this call. A mutation in the same call
        // could replace the hosts file, a parent or a link to it.
        && plan.effects.iter().all(|effect| {
            !effect.operation.as_str().starts_with("filesystem.")
                || effect.operation.as_str() == "filesystem.read"
                || effect.operation.as_str() == "filesystem.write"
                    && matches!(&effect.resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } if path == "/dev/null")
        })
        && observation.facts().iter().any(|fact| {
            matches!(fact.value(), ObservationValue::GitHubCliHosts { hosts }
                if hosts.iter().any(|known| known.eq_ignore_ascii_case(host)))
        })
}
