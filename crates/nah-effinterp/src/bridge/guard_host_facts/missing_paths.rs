//! Missing-path preservation for reads and key-file writes, and the
//! flag-only gap check for literal path options.

use nah_proto::observation::PathKind;

use super::observed_paths::{changes_elsewhere, observed_target_kind};
use crate::bridge::git_loss::{discard_invocation_preserves, leaves_repositories_unchanged};
use crate::bridge::shell_order::{AfterDelete, runs_after_command, shell_effects_spelled_in_order};
use crate::plan_view::PlanView;

/// A flag-only gap from the model that names a literal path still leaves the
/// selection established. A model can also name the exact launch that selects
/// the path, as when a literal socat address launches a file reader.
pub(in crate::bridge) fn literal_path_option_gap(
    view: &PlanView<'_>,
    effect: &effinterp_proto::Effect,
    boundary: &effinterp_proto::Boundary,
) -> bool {
    use effinterp_proto::{
        BoundaryClass, BoundaryReason, BoundaryScope, ExecutionAssurance, ExecutionEdgeKind,
        ProvenanceKind, ResourceExpr, ResourceIdentity, Subject,
    };
    let [model] = boundary.provenance.as_slice() else {
        return false;
    };
    let plan = view.plan();
    let literal_launch = |execution: effinterp_proto::ExecutionNodeRef| {
        let node = &plan.execution_graph.nodes[execution.0 as usize];
        node.assurance == ExecutionAssurance::Exact
            && !node.argv.is_empty()
            && node
                .argv
                .iter()
                .all(|arg| matches!(arg, ResourceExpr::Literal { .. }))
    };
    let argument = |reference: &effinterp_proto::ProvenanceRef| matches!(plan.provenance[reference.0 as usize].kind, ProvenanceKind::Argument { index } if index > 0);
    if !(matches!(
        effect.resource,
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { .. }
        }
    ) && boundary.reason == BoundaryReason::UNRECOGNIZED_ARGUMENTS
        && boundary.class == BoundaryClass::Unmodeled
        && boundary.scope == BoundaryScope::Invocation
        && boundary.affected_resource.is_none()
        && boundary.detail.as_deref().is_some_and(|detail| {
            detail
                .strip_prefix("unrecognized flags: ")
                .is_some_and(|flags| !flags.contains(';'))
        })
        && matches!(
            plan.provenance[model.0 as usize].kind,
            ProvenanceKind::ModelApplication { .. }
        )
        && literal_launch(effect.execution)
        && effect.provenance.iter().any(argument))
    {
        return false;
    }
    if effect.provenance.contains(model) {
        return true;
    }
    // A literal address can launch a shell body, which then launches the
    // reader. Cross only an exact shell launch on the way back to the model.
    std::iter::successors(view.parent_edge(effect.execution), |edge| {
        let parent = &plan.execution_graph.nodes[edge.from.0 as usize];
        (edge.kind == ExecutionEdgeKind::Launch
            && !edge.cycle
            && parent.assurance == ExecutionAssurance::Exact
            && matches!(parent.subject, Subject::Shell { .. }))
        .then(|| view.parent_edge(edge.from))
        .flatten()
    })
    .any(|edge| {
        matches!(
            edge.kind,
            ExecutionEdgeKind::Launch | ExecutionEdgeKind::ToolModel
        ) && !edge.cycle
            && edge.evidence.contains(model)
            && edge.evidence.iter().any(argument)
            && literal_launch(edge.from)
    })
}

/// Whether the read at `effect_index` targets a concrete host file the host
/// observed missing and nothing in the invocation can create it before the
/// read runs. False for startup code.
pub(super) fn reads_missing_file(
    view: &PlanView<'_>,
    startup_code: bool,
    effect_index: usize,
    model_identity_established: impl Fn(usize) -> bool,
) -> bool {
    let read = &view.plan().effects[effect_index];
    finds_missing_file(view, startup_code, effect_index, "filesystem.read")
        && (missing_until(
            view,
            effect_index,
            &|index, other| index == effect_index || runs_after_command(view, read, other),
            &|_, _| false,
        ) || guarded_source_stays_missing(view, read, &model_identity_established))
}

/// Whether the write at `effect_index` creates a private-key file that the
/// host observed missing and nothing else in the invocation can populate
/// before the write runs. False for startup code.
pub(super) fn creates_missing_key_file(
    view: &PlanView<'_>,
    startup_code: bool,
    private_key: bool,
    effect_index: usize,
) -> bool {
    use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity};
    let plan = view.plan();
    let write = &plan.effects[effect_index];
    if !private_key || !finds_missing_file(view, startup_code, effect_index, "filesystem.write") {
        return false;
    }
    // Nothing that starts after the write's command has finished can
    // put a file there first, and neither can a transform of a stream's
    // bytes (`base64 -d` feeding the redirect), a directory created at
    // another path (`mkdir -p ~/.ssh`), or a write of a path the host
    // places elsewhere (the public key or `known_hosts` beside it).
    let after =
        AfterDelete::new(view, write).or_else(|| AfterDelete::after_entry_effect(view, write));
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &write.resource
    else {
        return false;
    };
    missing_until(
        view,
        effect_index,
        &|index, other| {
            index == effect_index
                || changes_elsewhere(view, other, path)
                || other.operation.as_str() == "process.stream_transform"
                || other.operation.as_str() == "filesystem.create"
                    && other.attributes.get("directory") == Some(&AttrValue::Bool(true))
                    && other.resource != write.resource
                    && matches!(
                        &other.resource,
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { .. },
                        }
                    )
                || shell_effects_spelled_in_order(plan, write, other)
                || after.as_ref().is_some_and(|after| after.effect(other))
        },
        &|index, boundary| {
            after
                .as_ref()
                .is_some_and(|after| after.boundary(index, boundary))
        },
    )
}

/// The effect is a trusted model's host `operation` on one concrete path
/// the observation found missing. Only a trusted model's effect is the
/// one the program makes.
fn finds_missing_file(
    view: &PlanView<'_>,
    startup_code: bool,
    effect_index: usize,
    operation: &str,
) -> bool {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    let plan = view.plan();
    let effect = &plan.effects[effect_index];
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &effect.resource
    else {
        return false;
    };
    !startup_code
        && effect.operation.as_str() == operation
        && effect.realm.is_host()
        && !crate::bridge::model_identity::model_identity_unestablished(
            plan,
            effect,
            view.authority().platform(),
        )
        && observed_target_kind(view, path) == Some(PathKind::Missing)
}

/// Nothing else the invocation does may put anything at the effect's
/// path before it: only another effect of the call that leaves the path
/// as observed, or one `spared` establishes cannot reach it first, keeps
/// it missing, and only an incomplete analysis of the path's own option
/// or one `boundary_spared` places too late leaves nothing unknown. One
/// merely ordered after the effect may still run before it, in a later
/// pass of a loop or beside it in a background job.
/// Excuse check: a gap is spared only where it is the path option's own or `boundary_spared` places it after.
fn missing_until(
    view: &PlanView<'_>,
    effect_index: usize,
    spared: &dyn Fn(usize, &effinterp_proto::Effect) -> bool,
    boundary_spared: &dyn Fn(usize, &effinterp_proto::Boundary) -> bool,
) -> bool {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    let effect = &view.plan().effects[effect_index];
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &effect.resource
    else {
        return false;
    };
    discard_invocation_preserves(
        view,
        spared,
        |index, boundary| {
            literal_path_option_gap(view, effect, boundary) || boundary_spared(index, boundary)
        },
        |_, other| leaves_repositories_unchanged(view, other, &[path.as_str()]),
    )
}

/// The only filesystem gaps belong to the guarded file itself: the
/// engine could not follow it because it was missing. Neither those
/// gaps nor the call's other effects can make the file appear.
/// Excuse check: any other filesystem, Git or process gap defeats it.
fn guarded_source_stays_missing(
    view: &PlanView<'_>,
    read: &effinterp_proto::Effect,
    model_identity_established: &impl Fn(usize) -> bool,
) -> bool {
    use effinterp_proto::{BoundaryReason, ExecutionContent, ExecutionInputReason};

    let plan = view.plan();
    if read.condition.is_none() {
        return false;
    }
    let Some(missing) = plan.execution_graph.nodes.iter().find_map(|node| {
        let input = node.input.as_ref()?;
        let index = node.boundary?.0 as usize;
        let boundary = &plan.boundaries[index];
        (input.requester == read.execution
            && input.requester_component == "shell"
            && input.selected.as_ref() == Some(&read.resource)
            && boundary.reason == BoundaryReason::UNRECOVERABLE_SOURCE
            && boundary.affected_resource.as_ref() == Some(&read.resource)
            && input.content
                == (ExecutionContent::Unobserved {
                    reason: ExecutionInputReason::Missing,
                }))
        .then_some(index)
    }) else {
        return false;
    };
    plan.boundaries.iter().enumerate().all(|(index, boundary)| {
        index == missing
            || boundary.reason == BoundaryReason::UNRESOLVED_SOURCE
                && !boundary.provenance.is_empty()
                && boundary
                    .provenance
                    .iter()
                    .all(|node| read.provenance.contains(node))
            || !boundary
                .domains
                .iter()
                .any(|domain| matches!(domain.0.as_str(), "filesystem" | "git" | "process"))
    }) && plan
        .effects
        .iter()
        .enumerate()
        .all(|(index, effect)| match effect.operation.as_str() {
            "process.exec" => model_identity_established(index),
            "filesystem.read" | "environment.read" | "process.code_execution" => true,
            _ => runs_after_command(view, read, effect),
        })
}
