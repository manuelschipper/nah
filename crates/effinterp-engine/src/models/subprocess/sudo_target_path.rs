use super::nest_wrapped_command;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::arg_node;
use crate::nest::{Transition, word_resource};
use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, ByteSpan, Condition, ConditionKind,
    Domain, ExecutionEdgeKind, ProvenanceRef, ResourceExpr, ResourceIdentity,
};
use std::collections::BTreeMap;

/// The process boundary keeps both modeled choices of sudo's target possible.
pub const SUDO_TARGET_PATH_BOUNDARY_DETAIL: &str =
    "sudo target selection depends on sudoers secure_path and exemptions";

/// sudoers selects `secure_path` when configured and the caller is subject
/// to it. Otherwise sudo searches the caller's PATH. Analyze both choices
/// while keeping the effects of each search conditional on that choice.
pub(super) fn nest_sudo_target(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    start: usize,
) {
    let arg = arg_node(builder, ctx, start as u32);
    let caller_path = ctx.environment_value("PATH");
    let affected_resource = (caller_path.is_none()
        && builder.is_host_realm()
        && ctx.nest.host_environment_context().is_some())
    .then(|| ResourceExpr::Concrete {
        identity: ResourceIdentity::EnvironmentVariable {
            name: "PATH".into(),
        },
    });
    let mut domains = vec![Domain::new("process")];
    domains.extend(affected_resource.iter().map(|_| Domain::new("environment")));
    builder.boundary(Boundary {
        reason: BoundaryReason::UNREAD_CONFIG,
        class: BoundaryClass::Unresolved,
        scope: BoundaryScope::Invocation,
        domains,
        affected_resource,
        callee: None,
        provenance: vec![model_node, arg],
        limit: None,
        detail: Some(SUDO_TARGET_PATH_BOUNDARY_DETAIL.into()),
    });
    let Some(caller_path) =
        caller_path.filter(|path| *path != crate::exec::host_configured_search_path())
    else {
        nest_wrapped_command(builder, ctx, model_node, start);
        return;
    };
    let caller_path = match caller_path {
        ResourceExpr::Literal { value } => {
            // sudoers considers an empty entry or `.` only after the rest of PATH.
            let directories = value.split(':');
            let is_dot = |directory: &str| directory.is_empty() || directory == ".";
            let dot = directories.clone().any(is_dot).then_some(".");
            let value = directories
                .filter(|directory| !is_dot(directory))
                .chain(dot)
                .collect::<Vec<_>>()
                .join(":");
            ResourceExpr::Literal { value }
        }
        path => path,
    };
    let selection = "sudo uses the caller's PATH";
    let invocation = builder.current_execution().0;
    let mut arms = Vec::new();
    let mut digest = String::new();
    // Only one search runs, so the second meets the files as the first found
    // them; the commands after sudo meet what either may have changed.
    let entry = ctx.nest.budget.region_entry_filesystem();
    for (arm, search_path) in [Some(caller_path), None].into_iter().enumerate() {
        let mut condition = Condition::from_source(
            selection,
            ByteSpan {
                start: 0,
                end: selection.len() as u32,
            },
            ConditionKind::Branch,
            arm as u32,
            2,
            true,
            false,
        );
        if let Condition::Atom { atom } = &mut condition {
            atom.origin.ordinal = invocation;
            digest.clone_from(&atom.origin.source_digest);
        }
        builder.push_condition(condition);
        let effects = builder.effects_len();
        if arm == 0 {
            nest_privileged_target_with_path(builder, ctx, model_node, start, search_path);
        } else {
            ctx.nest.budget.walk_from_region_entry(&entry, || {
                nest_privileged_target_with_path(builder, ctx, model_node, start, search_path)
            });
        }
        arms.push(effects..builder.effects_len());
        builder.pop_condition();
    }
    // What the command does under both searches it does whichever one
    // sudo makes, so those effects do not wait on the choice.
    builder.establish_agreed_effects(&arms, |atom| {
        atom.origin.kind == ConditionKind::Branch
            && atom.origin.ordinal == invocation
            && atom.origin.source_digest == digest
    });
}

/// An explicit search path applies only to the target lookup. Under host
/// configuration the target's descendants also get an unobserved PATH.
pub(super) fn nest_privileged_target_with_path(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    start: usize,
    search_path: Option<ResourceExpr>,
) {
    let rest = &ctx.argv[start..];
    let arg = arg_node(builder, ctx, start as u32);
    let argv_provenance = ctx.argv_provenance_range(builder, start..ctx.argv.len());
    let transition = Transition::exec(rest.iter().map(word_resource).collect(), rest.to_vec())
        .exec_cwd(ctx.cwd)
        .cwd(ctx.cwd_resource(), ctx.cwd_node)
        .runtime_cwd(ctx.runtime_cwd)
        .stdin(ctx.stdin)
        .argv_provenance(Some(argv_provenance.as_slice()))
        .kind(ExecutionEdgeKind::ToolModel);
    let transition = match search_path {
        Some(path) => transition.command_search_path(path),
        None => transition.environment(
            BTreeMap::from([(
                "PATH".into(),
                Some(crate::exec::host_configured_search_path()),
            )]),
            Default::default(),
            Default::default(),
        ),
    };
    ctx.nest
        .nest(builder, transition, &[model_node, arg], ctx.depth);
}
