use effinterp_proto::{BoundaryReason, ProcessTable, ProvenanceRef, ResourceExpr};

use effinterp_proto::ScopeValue;

use super::container_runtime;
use crate::builder::PlanBuilder;
use crate::models::args::parse_go_cli_bool;
use crate::models::common::arg_node;
use crate::models::resource_scope_options::{scope_boundary, scope_option};
use crate::models::{InvocationCtx, infrastructure};

/// Which container daemon an invocation talks to, as far as its global
/// options and the caller's environment say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DaemonTransport {
    /// A local socket or named pipe (`unix://`, `npipe://`), or a runtime
    /// such as nerdctl that only talks to a local daemon.
    Local,
    /// Nothing names a daemon: the CLI's default, this machine's daemon.
    /// Unsupported: the current context a configuration file selects
    /// (`docker context use`) is not read.
    Default,
    /// A network endpoint (`tcp://`, `http(s)://`, `ssh://`): another
    /// machine's daemon.
    Remote,
    /// A context or connection name other than Docker's `default`, or an
    /// endpoint the analysis cannot read.
    Unestablished,
}

impl DaemonTransport {
    /// The process table a container on this daemon draws on, entered from
    /// an execution whose table is `parent`. A local daemon's container
    /// shares the caller's kernel, so it keeps `parent`, bounded where the
    /// invocation sets a process-count limit (`pids_limited`).
    pub(super) fn process_table(self, parent: ProcessTable, pids_limited: bool) -> ProcessTable {
        match self {
            Self::Local | Self::Default if pids_limited && parent == ProcessTable::Host => {
                ProcessTable::HostLimited
            }
            Self::Local | Self::Default => parent,
            Self::Remote => ProcessTable::Separate,
            Self::Unestablished => ProcessTable::Unknown,
        }
    }
}

/// Daemon transport comes from global options and the caller's environment.
pub(super) fn model_daemon_transport(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    end: usize,
) -> DaemonTransport {
    // A nested command owns its own argv, so read only the launcher's global options.
    let global = InvocationCtx {
        argv: &ctx.argv[..end],
        cwd_resource: ctx.cwd_resource.clone(),
        model_stack: ctx.model_stack.clone(),
        ..*ctx
    };
    let mut provenance = vec![model];
    let docker_pull = ctx.argv.get(end).and_then(crate::word::Word::as_literal) == Some("pull")
        && container_runtime(ctx) == "docker";
    let endpoint = scope_option_with_attached_short(
        builder,
        &global,
        &mut provenance,
        if docker_pull {
            &["-H", "--host"]
        } else {
            &["-H", "--host", "--url"]
        },
    );
    let context = scope_option_with_attached_short(
        builder,
        &global,
        &mut provenance,
        if docker_pull {
            &["-c", "--context"]
        } else {
            &["-c", "--context", "--connection"]
        },
    );
    // Docker's `default` context is the daemon DOCKER_HOST or the default
    // socket names; any other context or Podman connection is configured
    // outside the invocation.
    let selected_context = context.as_ref().map(|context| {
        let default = container_runtime(ctx) == "docker"
            && matches!(
                context,
                effinterp_proto::ScopeValue::Value(value)
                    if matches!(value.as_ref(), ResourceExpr::Literal { value } if value == "default")
            );
        if default {
            DaemonTransport::Default
        } else {
            DaemonTransport::Unestablished
        }
    });
    let endpoint = match selected_context {
        Some(DaemonTransport::Unestablished) => None,
        Some(_) => daemon_host_environment(builder, ctx, &mut provenance),
        None => endpoint.or_else(|| daemon_host_environment(builder, ctx, &mut provenance)),
    };
    let endpoint_named = endpoint.is_some();
    if let Some(effinterp_proto::ScopeValue::Value(value)) = endpoint {
        let prefix = match value.as_ref() {
            ResourceExpr::Literal { value } => Some(value.as_str()),
            ResourceExpr::Join { parts } => parts.first().and_then(|part| match part {
                ResourceExpr::Literal { value } => Some(value.as_str()),
                _ => None,
            }),
            _ => None,
        };
        if let Some(prefix) = prefix {
            if prefix.starts_with("unix://") || prefix.starts_with("npipe://") {
                return DaemonTransport::Local;
            }
            if ["tcp://", "http://", "https://", "ssh://"]
                .iter()
                .any(|scheme| prefix.starts_with(scheme))
            {
                let mut scope = effinterp_proto::ResourceScope::new(
                    effinterp_proto::NamespaceKind::Unsupported,
                );
                crate::models::resource_scope_options::endpoint_evidence(
                    &mut scope,
                    effinterp_proto::ScopeEvidenceKind::Endpoint,
                    effinterp_proto::ScopeValue::Value(value),
                );
                infrastructure::emit(
                    builder,
                    &provenance,
                    "network.connect",
                    crate::models::resource_scope_options::network_resource(&scope),
                );
                return DaemonTransport::Remote;
            }
        }
    }
    let transport = if endpoint_named
        || selected_context == Some(DaemonTransport::Unestablished)
        || selected_context.is_none() && daemon_selected_outside_options(&global)
    {
        DaemonTransport::Unestablished
    } else {
        DaemonTransport::Default
    };
    infrastructure::environment_gap(
        builder,
        &provenance,
        &["network"],
        BoundaryReason::DAEMON_TRANSPORT,
        "container daemon transport is not established",
    );
    transport
}

/// The value of a daemon selector option. pflag also reads a short option's
/// value attached to it (`-Htcp://h`, `-H=tcp://h`, `-cstaging`), which
/// `scope_option` does not; a value it cannot read, or two that differ,
/// is unknown.
fn scope_option_with_attached_short(
    builder: &mut PlanBuilder,
    global: &InvocationCtx,
    provenance: &mut Vec<ProvenanceRef>,
    names: &[&str],
) -> Option<ScopeValue> {
    let detached = scope_option(builder, global, provenance, names, true, "network");
    let short = names
        .iter()
        .find(|name| name.len() == 2 && !name.starts_with("--"));
    let mut attached = Vec::new();
    for (index, word) in global.argv.iter().enumerate().skip(1) {
        let Some(short) = short else { break };
        let Some(rest) = word.literal_prefix().strip_prefix(short) else {
            continue;
        };
        if rest.is_empty() && word.as_literal().is_some() {
            continue;
        }
        provenance.push(arg_node(builder, global, index as u32));
        attached.push(match word.as_literal() {
            Some(_) => ScopeValue::value(ResourceExpr::Literal {
                value: rest.strip_prefix('=').unwrap_or(rest).to_string(),
            }),
            None => ScopeValue::Unknown,
        });
    }
    // `scope_option` has already recorded the boundary of a detached value
    // it could not read.
    if detached == Some(ScopeValue::Unknown) {
        return detached;
    }
    let mut values = detached.into_iter().chain(attached);
    let first = values.next()?;
    if values.any(|value| value != first) || first == ScopeValue::Unknown {
        scope_boundary(builder, provenance, "network");
        return Some(ScopeValue::Unknown);
    }
    Some(first)
}

/// `DOCKER_HOST`, or Podman's `CONTAINER_HOST`; an empty value is unset, as
/// both CLIs read it.
fn daemon_host_environment(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    provenance: &mut Vec<ProvenanceRef>,
) -> Option<ScopeValue> {
    let name = if container_runtime(ctx) == "podman" {
        "CONTAINER_HOST"
    } else {
        "DOCKER_HOST"
    };
    let value = ctx
        .environment_value(name)
        .filter(|value| !matches!(value, ResourceExpr::Literal { value } if value.is_empty()))?;
    if let Some(node) = ctx.nest.current_environment_node(name) {
        provenance.push(node);
    } else if ctx.tracks_host_context_environment() {
        provenance.push(builder.node(
            effinterp_proto::ProvenanceKind::HostContext {
                name: format!("env.{name}"),
            },
            &[],
        ));
    }
    Some(ScopeValue::value(value))
}

/// A daemon chosen outside the selector options, when none of them and no
/// host variable names one: Docker's `DOCKER_CONTEXT` other than `default`,
/// Podman's `CONTAINER_CONNECTION`, or Podman's `--remote` (`-r`), which
/// talks to whatever connection its configuration makes the default.
fn daemon_selected_outside_options(global: &InvocationCtx) -> bool {
    let named = |name: &str, default: Option<&str>| {
        global.environment_value(name).is_some_and(|value| {
            !matches!(&value, ResourceExpr::Literal { value } if value.is_empty() || Some(value.as_str()) == default)
        })
    };
    match container_runtime(global).as_str() {
        "docker" => named("DOCKER_CONTEXT", Some("default")),
        "podman" => {
            named("CONTAINER_CONNECTION", None)
                || global.argv.iter().skip(1).any(|word| {
                    let Some(text) = word.as_literal() else {
                        return false;
                    };
                    match text.split_once('=') {
                        Some(("--remote" | "-r", value)) => parse_go_cli_bool(value) != Some(false),
                        _ => matches!(text, "--remote" | "-r"),
                    }
                })
        }
        _ => false,
    }
}
