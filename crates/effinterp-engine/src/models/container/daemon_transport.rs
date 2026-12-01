use effinterp_proto::{BoundaryReason, ProvenanceRef, ResourceExpr};

use super::container_runtime;
use crate::builder::PlanBuilder;
use crate::models::{InvocationCtx, infrastructure};

/// Daemon transport comes from global options and the caller's environment.
pub(super) fn model_daemon_transport(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    end: usize,
) {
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
    let endpoint = crate::models::resource_scope_options::scope_option(
        builder,
        &global,
        &mut provenance,
        if docker_pull {
            &["-H", "--host"]
        } else {
            &["-H", "--host", "--url"]
        },
        true,
        "network",
    );
    let context = crate::models::resource_scope_options::scope_option(
        builder,
        &global,
        &mut provenance,
        if docker_pull {
            &["-c", "--context"]
        } else {
            &["-c", "--context", "--connection"]
        },
        true,
        "network",
    );
    let endpoint = if context.is_some() {
        None
    } else {
        endpoint.or_else(|| {
            let name = if container_runtime(ctx) == "podman" {
                "CONTAINER_HOST"
            } else {
                "DOCKER_HOST"
            };
            let value = ctx.environment_value(name)?;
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
            Some(effinterp_proto::ScopeValue::value(value))
        })
    };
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
                return;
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
                return;
            }
        }
    }
    infrastructure::environment_gap(
        builder,
        &provenance,
        &["network"],
        BoundaryReason::DAEMON_TRANSPORT,
        "container daemon transport is not established",
    );
}
