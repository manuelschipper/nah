//! Follow each route for a credential's bytes to see whether it stays private
//! or reaches an authentication input for its intended recipient.

use std::collections::{BTreeMap, BTreeSet};

use nah_proto::effinterp_proto::{
    AttrValue, Boundary, BoundaryReason, BoundaryScope, CausalAssurance, CausalReason,
    CoverageLevel, Effect, ExecutionAssurance, ExecutionEdgeKind, ExecutionNodeRef, OccurrenceKind,
    OccurrenceNode, Plan, Port, ProvenanceKind, ResourceExpr, ResourceIdentity,
};
use nah_proto::guard_host::GuardHostFacts;

use super::causal_plan_index::CausalPlanIndex;

#[derive(Clone, Copy)]
enum Input {
    Header(u32),
    Stdin,
    /// The request itself: a frontend bound the variable's read straight to
    /// it as its one authentication header (`authentication_bound`), as a
    /// PowerShell `-Headers` hashtable does.
    Bound,
}

/// Every credential route must stay private or reach an established authentication input.
/// Excuse check: an invocation gap or partial causal coverage defeats it.
pub(super) fn only_private_credential_use(
    index: &CausalPlanIndex<'_>,
    host: &dyn GuardHostFacts,
    source: usize,
) -> bool {
    let plan = index.plan;
    let effect = &plan.effects[source];
    let Some(recipient) = credential_recipient(plan, host, effect) else {
        return false;
    };
    if !effect.realm.is_host()
        || !host.model_identity_established(source)
        // An invocation gap can hide another use of a shell value.
        || plan.boundaries.iter().any(|boundary| {
            boundary.scope != BoundaryScope::Environment
                && !separate_cloud_command(plan, boundary, effect.execution)
        })
    {
        return false;
    }
    // An export can hide another use of a captured value. An exact route
    // ending at /dev/null leaves no value for an export to pick up.
    let has_environment_write = plan
        .effects
        .iter()
        .any(|effect| effect.operation.as_str() == "environment.write");
    let certified = plan
        .effects
        .iter()
        .enumerate()
        .filter_map(|(i, effect)| {
            let input = authentication_input(effect, &recipient)?;
            // An excuse relies on the recipient being the program its model
            // names, which a named launch (`"$d/curl"`) does not establish.
            (effect.realm.is_host()
                && host.model_identity_established(i)
                && index.effect_program_identified(i))
            .then_some((effect.execution, (i, input)))
        })
        .collect::<Vec<_>>();
    // Every certified request of an execution is a sink: HTTPie states both
    // a request and an upload for one call, each carrying the header.
    let sink_effects = certified
        .iter()
        .map(|(execution, (i, _))| (*execution, *i))
        .collect::<BTreeSet<_>>();
    let bound_sinks = certified
        .iter()
        .filter(|(_, (_, input))| matches!(input, Input::Bound))
        .map(|(_, (i, _))| *i)
        .collect::<BTreeSet<_>>();
    let sinks: BTreeMap<_, _> = certified.into_iter().collect();
    let mut headers = BTreeMap::new();
    for (&execution, &(_, input)) in &sinks {
        if let Input::Header(argument) = input {
            headers.insert((execution, argument), execution);
            if let Some(forwarded) = timeout_header(plan, execution, argument) {
                headers.insert(forwarded, execution);
            }
        }
    }
    let Some(origin) = index.effect_interaction(source) else {
        return false;
    };
    let mut accepted = false;
    let mut seen = BTreeSet::new();
    let mut pending: Vec<(&OccurrenceNode, Option<ExecutionNodeRef>)> = vec![(origin, None)];
    while let Some((node, via)) = pending.pop() {
        if !seen.insert((&node.id, via)) {
            continue;
        }
        if !node.realm.is_host()
            || node.execution == Some(plan.execution_graph.entry)
                && matches!(
                    node.occurrence,
                    OccurrenceKind::Port {
                        port: Port::Stdout | Port::Stderr
                    }
                )
        {
            return false;
        }
        let input = node.execution.and_then(|execution| match &node.occurrence {
            OccurrenceKind::Port {
                port: Port::Arg(argument),
            } => headers.get(&(execution, *argument)).copied(),
            OccurrenceKind::Port { port: Port::Stdin }
                if matches!(sinks.get(&execution), Some((_, Input::Stdin))) =>
            {
                Some(execution)
            }
            OccurrenceKind::Port {
                port: Port::HttpRequestBody,
            } if via == Some(execution) => Some(execution),
            _ => None,
        });
        if input.is_some() && has_environment_write {
            return false;
        }
        if let Some(via) = via
            && let Some((_, kind)) = sinks.get(&via)
        {
            if node
                .occurrence
                .interaction_effect()
                .is_some_and(|effect| sink_effects.contains(&(via, effect.index())))
            {
                // The response is a new value. It does not carry the
                // request's credential merely because the request precedes it.
                accepted = true;
                continue;
            }
            if matches!(kind, Input::Stdin)
                && node.execution == Some(via)
                && matches!(&node.occurrence, OccurrenceKind::ResourceInteraction { operation, attributes, .. }
                    if operation.as_str() == "credential.write"
                        && attributes.get("input") == Some(&AttrValue::String("stdin".into()))
                        && attributes.get("output") == Some(&AttrValue::String("none".into())))
            {
                // Docker may save the password as part of the reviewed login.
                continue;
            }
        }
        if plan.causality.coverage.level == CoverageLevel::Full
            && matches!(&node.occurrence,
                OccurrenceKind::ResourceInteraction { operation, resource, .. }
                if operation.as_str() == "filesystem.write"
                    && matches!(resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path }
                    } if path == "/dev/null"))
            && index
                .outgoing_edges(&node.id)
                .all(|edge| !carries_value(edge.reason))
        {
            accepted = true;
            continue;
        }
        if input.is_none() && recipient.expanded_variable && nested_shell_code_argument(index, node)
        {
            // The code text of `bash -c "..."` is not a use of the value:
            // the engine attaches it to each word of that code that holds
            // its bytes, and those uses are walked on their own.
            continue;
        }
        if input.is_none()
            && node.id != origin.id
            && !matches!(
                node.occurrence,
                OccurrenceKind::Port {
                    port: Port::Stdout | Port::Stdin
                }
            )
            // The shell's expansion of the variable, on its way to the
            // arguments that hold it.
            && !(recipient.expanded_variable
                && node.execution == origin.execution
                && matches!(node.occurrence, OccurrenceKind::Port { port: Port::Value }))
        {
            return false;
        }
        let mut carried = false;
        for edge in index
            .outgoing_edges(&node.id)
            .filter(|edge| carries_value(edge.reason))
        {
            let Some(next) = index.causal_node(&edge.to) else {
                return false;
            };
            // Marking the read sent leaves its edges conservative, as the
            // expanded value's edge below.
            if node.id == origin.id
                && next
                    .occurrence
                    .interaction_effect()
                    .is_some_and(|effect| bound_sinks.contains(&effect.index()))
            {
                // The read's bytes reach the request whose one authentication
                // header holds them; its response is a new value.
                if has_environment_write {
                    return false;
                }
                accepted = true;
                carried = true;
                continue;
            }
            if let Some(execution) = input {
                if launch_of_header_consumer(node, next, execution) {
                    continue;
                }
                if next.execution != Some(execution) {
                    return false;
                }
            } else if edge.assurance != CausalAssurance::Exact
                && !(recipient.expanded_variable && node.id == origin.id)
            {
                // A variable's read reaches its expanded value conservatively.
                return false;
            }
            pending.push((next, input));
            carried = true;
        }
        if !carried {
            if has_environment_write
                || plan.causality.coverage.level != CoverageLevel::Full
                || !matches!(node.occurrence, OccurrenceKind::Port { port: Port::Stdout })
                || !node
                    .execution
                    .is_some_and(|execution| host.shell_capture_use(execution, false))
            {
                return false;
            }
            accepted = true;
        }
    }
    accepted
}

/// Who may receive a credential's bytes as authentication, and how the
/// walk reaches them from the read.
#[derive(Clone, Copy)]
struct CredentialRecipient<'a> {
    provider: &'a str,
    public_github: Option<&'a str>,
    enterprise_github: Option<&'a str>,
    gcloud_identity: bool,
    audience: Option<&'a str>,
    scoped_header: bool,
    /// A credential variable read: its value reaches the request through
    /// the shell's expansion of it.
    expanded_variable: bool,
}

/// The recipient of a credential CLI's printed token, or of a credential
/// variable the engine saw sent in a request (`sent_in_request`). Any other
/// source has none.
fn credential_recipient<'a>(
    plan: &'a Plan,
    host: &dyn GuardHostFacts,
    effect: &'a Effect,
) -> Option<CredentialRecipient<'a>> {
    match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::EnvironmentVariable { name },
        } if effect.operation.as_str() == "environment.read"
            && effect.attributes.get("sent_in_request") == Some(&AttrValue::Bool(true))
            && !effect.attributes.contains_key("output") =>
        {
            let provider = variable_provider(name)?;
            Some(CredentialRecipient {
                provider,
                public_github: (provider == "gh").then_some("github.com"),
                enterprise_github: None,
                gcloud_identity: false,
                audience: None,
                scoped_header: false,
                expanded_variable: true,
            })
        }
        ResourceExpr::Concrete {
            identity:
                ResourceIdentity::CredentialStore {
                    provider, store, ..
                },
        } if effect.operation.as_str() == "credential.read_request"
            && text(effect, "output") == Some("stdout")
            && matches!(
                provider.as_str(),
                "gcloud-auth" | "aws-sts" | "az-account" | "gh" | "1password"
            ) =>
        {
            let gcloud_identity = provider == "gcloud-auth"
                && text(effect, "credential_kind") == Some("identity_token");
            let audience = text(effect, "audience_host").filter(|_| gcloud_identity);
            // Without a named host, gh prints the token of its default host.
            // That is github.com whenever its hosts file lists github.com.
            let gh_host = store
                .as_deref()
                .or_else(|| {
                    (effect.attributes.get("default_host") == Some(&AttrValue::Bool(true))
                        && host.github_cli_configures_host("github.com"))
                    .then_some("github.com")
                })
                .filter(|_| provider == "gh");
            let gh_enterprise = gh_host
                .filter(|name| !public_github_host(name) && host.github_cli_configures_host(name));
            let scoped_header = (audience.is_some() || gh_enterprise.is_some())
                && plan.execution_graph.edges.iter().any(|edge| {
                    edge.to == effect.execution && host.shell_capture_use(edge.from, true)
                });
            Some(CredentialRecipient {
                provider,
                public_github: gh_host.filter(|name| public_github_host(name)),
                enterprise_github: gh_enterprise.filter(|_| scoped_header),
                gcloud_identity,
                audience,
                scoped_header,
                expanded_variable: false,
            })
        }
        _ => None,
    }
}

/// The provider whose own API a catalogued credential variable
/// authenticates to, as `provider_host` and `public_github_host` name its
/// hosts. A variable with no single public provider (`VAULT_TOKEN`,
/// `DATABASE_URL`, a GitHub Enterprise token) has none: every request that
/// sends it is an upload.
fn variable_provider(name: &str) -> Option<&'static str> {
    match name {
        "GITHUB_TOKEN" | "GH_TOKEN" => Some("gh"),
        "GITLAB_TOKEN" => Some("gitlab"),
        "OPENAI_API_KEY" => Some("openai"),
        "ANTHROPIC_API_KEY" => Some("anthropic"),
        "NPM_TOKEN" => Some("npm"),
        "AWS_SESSION_TOKEN" => Some("aws-sts"),
        _ => None,
    }
}

fn carries_value(reason: CausalReason) -> bool {
    matches!(
        reason,
        CausalReason::ValueDependency | CausalReason::ResourceTransfer | CausalReason::Alias
    )
}

fn launch_of_header_consumer(
    argument: &OccurrenceNode,
    target: &OccurrenceNode,
    consumer: ExecutionNodeRef,
) -> bool {
    // The launch records the authenticated command's argv. Its response and
    // any additional uses of the argument are separate occurrences.
    matches!(
        argument.occurrence,
        OccurrenceKind::Port { port: Port::Arg(_) }
    ) && match &target.occurrence {
        OccurrenceKind::Port { port: Port::Code } => target.execution == argument.execution,
        OccurrenceKind::ResourceInteraction { operation, .. } => {
            operation.as_str() == "process.exec"
                && (target.execution == argument.execution || target.execution == Some(consumer))
        }
        _ => false,
    }
}

fn timeout_header(
    plan: &Plan,
    execution: ExecutionNodeRef,
    argument: u32,
) -> Option<(ExecutionNodeRef, u32)> {
    let graph = &plan.execution_graph;
    let child = &graph.nodes[execution.0 as usize];
    let edge = graph.edges.iter().find(|edge| {
        edge.to == execution
            && edge.kind == ExecutionEdgeKind::ToolModel
            && edge.evidence.iter().any(|reference| {
                matches!(&plan.provenance[reference.0 as usize].kind,
                    ProvenanceKind::ModelApplication { model } if model == "util-linux/timeout@v0")
            })
    })?;
    let parent = &graph.nodes[edge.from.0 as usize];
    (parent.assurance == ExecutionAssurance::Exact
        && child.assurance == ExecutionAssurance::Exact
        && parent.argv.ends_with(&child.argv))
    .then(|| {
        (
            edge.from,
            argument + (parent.argv.len() - child.argv.len()) as u32,
        )
    })
}

/// Whether `node` is the argument a Bourne shell launch runs as its code
/// (`bash -c CODE`) and nothing else consumes: the launch, its program text
/// and its code execution. The shell frontend carries each value expanded
/// into that text to the words parsed from it, so a value reaches its uses
/// there and not through the argument.
fn nested_shell_code_argument(index: &CausalPlanIndex<'_>, node: &OccurrenceNode) -> bool {
    let (Some(execution), OccurrenceKind::Port { port: Port::Arg(_) }) =
        (node.execution, &node.occurrence)
    else {
        return false;
    };
    execution_runs_model(index.plan, execution, "posix/shell@v0")
        && index
            .outgoing_edges(&node.id)
            .filter(|edge| carries_value(edge.reason))
            .all(|edge| {
                index.causal_node(&edge.to).is_some_and(|next| {
                    next.execution == Some(execution)
                        && match &next.occurrence {
                            OccurrenceKind::Port { port: Port::Code } => true,
                            OccurrenceKind::ResourceInteraction { operation, .. } => matches!(
                                operation.as_str(),
                                "process.exec" | "process.code_execution"
                            ),
                            _ => false,
                        }
                })
            })
}

/// Whether the command model `model` was applied to `execution`'s launch:
/// its model application names an argument of that execution.
fn execution_runs_model(plan: &Plan, execution: ExecutionNodeRef, model: &str) -> bool {
    plan.provenance.iter().any(|node| {
        matches!(&node.kind, ProvenanceKind::ModelApplication { model: applied } if applied == model)
            && node.antecedents.iter().any(|argument| {
                plan.provenance[argument.0 as usize]
                    .antecedents
                    .iter()
                    .any(|owner| {
                        matches!(plan.provenance[owner.0 as usize].kind,
                            ProvenanceKind::Execution { node } if node == execution.0)
                    })
            })
    })
}

fn separate_cloud_command(plan: &Plan, boundary: &Boundary, source: ExecutionNodeRef) -> bool {
    if boundary.reason != BoundaryReason::PARTIAL_ANALYSIS
        && boundary.reason != BoundaryReason::UNMODELED_SUBCOMMAND
    {
        return false;
    }
    // A separate cloud CLI with literal argv cannot see an unexported shell
    // assignment. The graph walk still checks whether its stdin carries it.
    let [model] = boundary.provenance.as_slice() else {
        return false;
    };
    let model = &plan.provenance[model.0 as usize];
    if !matches!(&model.kind, ProvenanceKind::ModelApplication { model }
        if matches!(model.as_str(), "cloud/aws@v0" | "cloud/az@v0"))
    {
        return false;
    }
    let [head] = model.antecedents.as_slice() else {
        return false;
    };
    let [owner] = plan.provenance[head.0 as usize].antecedents.as_slice() else {
        return false;
    };
    let ProvenanceKind::Execution { node } = plan.provenance[owner.0 as usize].kind else {
        return false;
    };
    let execution = &plan.execution_graph.nodes[node as usize];
    node != source.0
        && execution.realm.is_host()
        && execution.assurance == ExecutionAssurance::Exact
        && !execution.argv.is_empty()
        && execution
            .argv
            .iter()
            .all(|arg| matches!(arg, ResourceExpr::Literal { .. }))
}

fn text<'a>(effect: &'a Effect, name: &str) -> Option<&'a str> {
    match effect.attributes.get(name)? {
        AttrValue::String(value) => Some(value),
        _ => None,
    }
}

fn authentication_input(effect: &Effect, recipient: &CredentialRecipient<'_>) -> Option<Input> {
    let CredentialRecipient {
        provider,
        public_github,
        enterprise_github,
        gcloud_identity,
        audience,
        scoped_header,
        ..
    } = *recipient;
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::NetworkEndpoint {
            host, scheme, port, ..
        },
    } = &effect.resource
    else {
        return None;
    };
    let cloud_run = gcloud_identity
        && host
            .to_ascii_lowercase()
            .strip_suffix(".run.app")
            .is_some_and(|service| !service.is_empty());
    let gh_provider = public_github.is_some() && public_github_host(host)
        || enterprise_github.is_some_and(|store| {
            let host = host.to_ascii_lowercase();
            let store = store.to_ascii_lowercase();
            host == store || host.strip_prefix("api.") == Some(store.as_str())
        });
    if !scheme
        .as_deref()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
        || !matches!(port, None | Some(443))
    {
        return None;
    }
    let provider_endpoint = provider_host(provider, host) || gh_provider;
    if provider_endpoint
        && effect.operation.as_str() == "network.upload"
        && effect.attributes.get("authentication_stdin") == Some(&AttrValue::Bool(true))
    {
        return Some(Input::Stdin);
    }
    if !(matches!(
        effect.operation.as_str(),
        "network.request" | "network.upload" | "network.download"
    ) && (provider_endpoint
        || audience.map_or(cloud_run, |audience| {
            scoped_header && host.eq_ignore_ascii_case(audience)
        }))
        && (text(effect, "authentication_header") == Some("bearer")
            || provider == "gh" && text(effect, "authentication_header") == Some("token")
            || provider == "aws-sts"
                && text(effect, "authentication_header") == Some("aws_session_token")
            || provider == "anthropic" && text(effect, "authentication_header") == Some("api_key")))
    {
        return None;
    }
    match effect.attributes.get("authentication_argument") {
        Some(AttrValue::Int(argument)) => u32::try_from(*argument).ok().map(Input::Header),
        _ if recipient.expanded_variable
            && effect.attributes.get("authentication_bound") == Some(&AttrValue::Bool(true)) =>
        {
            Some(Input::Bound)
        }
        _ => None,
    }
}

fn public_github_host(host: &str) -> bool {
    ["github.com", "api.github.com", "uploads.github.com"]
        .iter()
        .any(|name| host.eq_ignore_ascii_case(name))
}

fn provider_host(provider: &str, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let within = |domain: &str| {
        host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    };
    match provider {
        "gcloud-auth" => ["googleapis.com", "gcr.io", "pkg.dev"]
            .into_iter()
            .any(within),
        "aws-sts" => within("amazonaws.com"),
        "gitlab" => host == "gitlab.com",
        "openai" => host == "api.openai.com",
        "anthropic" => host == "api.anthropic.com",
        "npm" => host == "registry.npmjs.org",
        "az-account" => {
            within("azurecr.io")
                || matches!(
                    host.as_str(),
                    "management.azure.com"
                        | "login.azure.com"
                        | "login.microsoft.com"
                        | "login.microsoftonline.com"
                        | "management.microsoft.com"
                )
        }
        _ => false,
    }
}
