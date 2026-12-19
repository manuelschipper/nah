use super::git_hook_boundaries::git_hook_boundary;
use crate::bridge::gap_classes::GapCheck;
use crate::bridge::missing_delete::invocation_file_output;
use crate::bridge::shell_order::{
    AfterDelete, runs_after_command, shell_boundary_runs_after_delete, shell_effect_span,
    shell_source, shell_unmerged_checkout_finishes_before,
};
use nah_proto::guard_host::boundary_names_git_pathspec;
use nah_proto::observation::PathKind;

/// The shell recognizes this stream before it walks a deferred pipeline
/// producer. Require the actual Git model at that source site as well, so
/// a different executable selected by dispatch never supplies the proof.
pub(super) fn unmerged_listing_producer(
    view: &crate::plan_view::PlanView<'_>,
    effect: &effinterp_proto::Effect,
) -> bool {
    use effinterp_proto::{AttrValue, ExecutionEdgeKind, Subject};
    use nah_proto::observation::GitReadRepository;
    let plan = view.plan();
    let Some(AttrValue::Int(start)) = effect.attributes.get("unmerged_listing_start") else {
        return false;
    };
    let Some(shell) = std::iter::successors(Some(effect.execution), |node| {
        view.parent_edge(*node).map(|edge| edge.from)
    })
    .find(|node| shell_source(plan, *node).is_some()) else {
        return false;
    };
    plan.effects.iter().any(|producer| {
        producer.operation.as_str() == "git.read"
            && producer.realm == effect.realm
            && producer.resource == effect.resource
            && producer.attributes.get("git_repository_unknown") != Some(&AttrValue::Bool(true))
            && GitReadRepository::from_attributes(&producer.attributes)
                == GitReadRepository::from_attributes(&effect.attributes)
            && matches!(
                &plan.execution_graph.nodes[producer.execution.0 as usize].subject,
                Subject::Exec { argv, .. }
                    if matches!(argv.as_slice(), [git, diff, ..] if git == "git" && diff == "diff")
            )
            && view.parent_edge(producer.execution).is_some_and(|edge| {
                edge.kind == ExecutionEdgeKind::Launch
                    && (edge.from == shell
                        || shell_source(plan, edge.from).is_some()
                            && view.parent_edge(edge.from).is_some_and(|parent| {
                                parent.from == shell && parent.kind == ExecutionEdgeKind::Launch
                            }))
            })
            && shell_effect_span(plan, producer, shell)
                .is_some_and(|span| i64::from(span.0) == *start)
    })
}

/// Whether nothing that may run before the command of the effect at
/// `effect_index` can change what it takes: every effect of another command
/// that does not start only after it finished (`after`) is
/// `unchanged`, and every boundary `check` weighs that leaves filesystem,
/// Git or process effects unknown is of the command's own Git hooks, names
/// a pathspec its command states, or is tied only to effects that start
/// after it. The proof that a discard loses nothing is an excuse and weighs
/// every gap; the one that it loses observed work is a danger check and
/// weighs only its own command's.
pub(super) fn discard_state_unchanged_before(
    view: &crate::plan_view::PlanView<'_>,
    effect_index: usize,
    check: GapCheck,
    unchanged: &dyn Fn(&effinterp_proto::Effect) -> bool,
) -> bool {
    let plan = view.plan();
    let effect = &plan.effects[effect_index];
    let unmerged_listing = effect.attributes.contains_key("unmerged_listing_relative");
    let after = |other: &effinterp_proto::Effect| {
        if unmerged_listing {
            shell_unmerged_checkout_finishes_before(plan, effect, other)
        } else {
            runs_after_command(view, effect, other)
        }
    };
    plan.boundaries.iter().enumerate().all(|(index, boundary)| {
        let tied = plan
            .effects
            .iter()
            .filter(|other| {
                !boundary.provenance.is_empty()
                    && boundary
                        .provenance
                        .iter()
                        .all(|node| other.provenance.contains(node))
            })
            .collect::<Vec<_>>();
        !check.weighs(plan, effect, index)
            || !boundary
                .domains
                .iter()
                .any(|domain| matches!(domain.0.as_str(), "filesystem" | "git" | "process"))
            || git_hook_boundary(plan, index, effect)
            || unmerged_listing && bound_xargs_items(view, effect, boundary)
            || plan.effects.iter().any(|other| {
                other.execution == effect.execution && boundary_names_git_pathspec(boundary, other)
            })
            || !tied.is_empty() && tied.iter().all(|other| after(other))
    }) && plan
        .effects
        .iter()
        .filter(|other| other.execution != effect.execution)
        .all(|other| unchanged(other) || after(other))
}

/// The path is still unknown to the xargs model. For this checkout, the
/// request and the observation establish that these operands are whole names.
fn bound_xargs_items(
    view: &crate::plan_view::PlanView<'_>,
    effect: &effinterp_proto::Effect,
    boundary: &effinterp_proto::Boundary,
) -> bool {
    use effinterp_proto::{BoundaryReason, ExecutionEdgeKind, ProvenanceKind};
    let [node] = boundary.provenance.as_slice() else {
        return false;
    };
    boundary.reason == BoundaryReason::PARTIAL_ANALYSIS
        && matches!(
            &view.plan().provenance[node.0 as usize].kind,
            ProvenanceKind::ModelApplication { model } if model == "findutils/xargs@v0"
        )
        && view.parent_edge(effect.execution).is_some_and(|edge| {
            edge.kind == ExecutionEdgeKind::ToolModel && edge.evidence.contains(node)
        })
}

/// Whether nothing the invocation does besides the effects it `spared` (by
/// index) can put work where a discard takes it, in the trees that start at
/// `top_levels` (for a delete, the paths it deletes): no boundary leaves
/// filesystem, Git or process effects unknown but one naming a pathspec Git
/// matched or, for the delete at index `after`, one of a program that runs
/// after it (`shell_boundary_runs_after_delete`), and every other effect
/// leaves those trees as they were observed.
pub(in crate::bridge) fn invocation_adds_no_discarded_work(
    view: &crate::plan_view::PlanView<'_>,
    spared: &dyn Fn(usize, &effinterp_proto::Effect) -> bool,
    after: Option<usize>,
    top_levels: &[&str],
) -> bool {
    discard_invocation_preserves(
        view,
        spared,
        |_, boundary| {
            after.is_some_and(|delete| shell_boundary_runs_after_delete(view, boundary, delete))
        },
        |_, other| leaves_repositories_unchanged(view, other, top_levels),
    )
}

/// Excuse check: a gap is spared only where `boundary_spared` proves it cannot
/// run first, and an effect of a program whose identity is not established
/// (`model_identity_unestablished`) only where `spared` proves it, since what
/// that program does is unknown.
pub(in crate::bridge) fn discard_invocation_preserves(
    view: &crate::plan_view::PlanView<'_>,
    spared: &dyn Fn(usize, &effinterp_proto::Effect) -> bool,
    boundary_spared: impl Fn(usize, &effinterp_proto::Boundary) -> bool,
    unchanged: impl Fn(usize, &effinterp_proto::Effect) -> bool,
) -> bool {
    let plan = view.plan();
    let platform = view.authority().platform();
    view.boundaries().all(|(boundary_index, boundary)| {
        !boundary
            .domains
            .iter()
            .any(|domain| matches!(domain.0.as_str(), "filesystem" | "git" | "process"))
            || boundary_spared(boundary_index, boundary)
            || plan.effects.iter().enumerate().any(|(index, other)| {
                boundary_names_git_pathspec(boundary, other) && spared(index, other)
            })
    }) && plan.effects.iter().enumerate().all(|(index, other)| {
        unchanged(index, other)
            && !crate::bridge::model_identity::model_identity_unestablished(plan, other, platform)
            || spared(index, other)
    })
}

/// The ignore and index facts must still hold when this delete starts. Git
/// can read configuration or an excludes file at any path. In one delete,
/// every other operand must independently qualify as ignored build output.
pub(in crate::bridge) fn ignored_directory_inputs_unchanged(
    view: &crate::plan_view::PlanView<'_>,
    index: usize,
    ignored_build_output_target: impl Fn(usize) -> bool,
) -> bool {
    let delete = &view.plan().effects[index];
    let after = AfterDelete::new(view, delete);
    discard_invocation_preserves(
        view,
        &|other_index, other| {
            other_index == index
                || other.execution == delete.execution
                    && other.operation == delete.operation
                    && ignored_build_output_target(other_index)
                || after.as_ref().is_some_and(|order| order.effect(other))
        },
        |boundary_index, boundary| {
            after
                .as_ref()
                .is_some_and(|order| order.boundary(boundary_index, boundary))
        },
        |_, other| reads_only_for_ref_loss(other),
    )
}

/// An invocation's output can add bytes for a discard to take, but a
/// discard proved lossless in the initial state cannot lose earlier bytes
/// at this path. The write must leave Git's inputs alone.
pub(super) fn writes_only_invocation_output(
    view: &crate::plan_view::PlanView<'_>,
    effect: &effinterp_proto::Effect,
    excludes: &[&str],
    preexisting_is_clean: impl FnOnce(&str) -> bool,
) -> bool {
    let Some(path) = file_output_path(effect) else {
        return false;
    };
    let Some(observed) = view.observed_path(path) else {
        return false;
    };
    if !matches!(observed.kind(), PathKind::File | PathKind::Missing) {
        return false;
    }
    let Some(real) = observed.realpath() else {
        return false;
    };
    let identity = nah_proto::labels::lexical_path::PathIdentity::new(
        view.authority().platform(),
        observed.folds_case(),
    );
    let is_git_input = |path: &str| {
        path.split(['/', '\\']).any(|part| {
            [
                ".git",
                ".gitignore",
                ".gitattributes",
                ".gitmodules",
                ".gitconfig",
            ]
            .iter()
            .any(|name| identity.same_name(part, name))
        })
    };
    !is_git_input(path)
        && !is_git_input(real.as_str())
        && !excludes.iter().any(|exclude| {
            nah_proto::labels::lexical_path::same_path(exclude, real.as_str(), identity)
        })
        && invocation_file_output(view, effect)
        && (observed.kind() == PathKind::Missing
            || nah_proto::labels::lexical_path::same_path(path, real.as_str(), identity)
                && preexisting_is_clean(path))
}

pub(super) fn file_output_path(effect: &effinterp_proto::Effect) -> Option<&str> {
    use effinterp_proto::{ResourceExpr, ResourceIdentity};
    match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if effect.operation.as_str() == "filesystem.write" && effect.realm.is_host() => {
            Some(path)
        }
        _ => None,
    }
}

/// Whether `effect` only reads, runs a program whose own effects are stated
/// beside it, or reaches the network.
pub(super) fn reads_only_for_ref_loss(effect: &effinterp_proto::Effect) -> bool {
    matches!(
        effect.operation.as_str(),
        "process.exec"
            | "process.code_execution"
            | "environment.read"
            | "filesystem.read"
            | "git.read"
    ) || effect.operation.as_str().starts_with("network.")
}

/// Whether `effect` cannot add uncommitted work or a stash entry to the
/// working trees that start at `top_levels`: it reads, runs a program (whose
/// own effects are stated beside it or left behind a boundary), fetches,
/// removes, or changes a path the host observed to lie outside every one of
/// them. The host can place even a missing path by resolving its ancestors.
/// The path's spelling alone does not establish where it lies.
pub(in crate::bridge) fn leaves_repositories_unchanged(
    view: &crate::plan_view::PlanView<'_>,
    effect: &effinterp_proto::Effect,
    top_levels: &[&str],
) -> bool {
    let platform = view.authority().platform();
    use effinterp_proto::{AttrValue, ResourceExpr, ResourceIdentity};
    match effect.operation.as_str() {
        // A removal adds nothing a discard could take: a tracked file it
        // deletes is one the discard puts back.
        "process.exec"
        | "process.code_execution"
        | "environment.read"
        | "filesystem.read"
        | "filesystem.delete"
        | "git.read" => true,
        "git.remote_sync" => effect.attributes.get("fetch") == Some(&AttrValue::Bool(true)),
        // A shell variable changes no file, unless it is one Git reads to
        // choose the repository, index or work tree.
        "environment.write" => matches!(
            &effect.resource,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name },
            } if !name.starts_with("GIT_")
        ),
        // Moving or deleting a ref touches no working tree; the stash ref is
        // the one that holds work.
        "git.ref_update" | "git.ref_delete_request" => {
            effect.attributes.get("stash") != Some(&AttrValue::Bool(true))
                && effect.attributes.get("ref") != Some(&AttrValue::String("refs/stash".into()))
        }
        operation if operation.starts_with("network.") => true,
        operation if operation.starts_with("filesystem.") => match &effect.resource {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => {
                // A redirect's effect names the followed target. The engine
                // records that observation under the spelling it opened, so
                // the bridge need not request a second fact for the target.
                let recorded =
                    crate::observation_request::effect_path_observation(view.plan(), effect);
                let real = match recorded {
                    Some((_, effinterp_proto::ObservationOutcome::Path(fact))) => fact
                        .followed
                        .known()
                        .filter(|target| target.path == *path)
                        .map(|target| target.path.as_str()),
                    Some((_, outcome))
                        if !crate::observation_request::refused_by_limit(outcome) =>
                    {
                        None
                    }
                    _ => view
                        .observed_path_for(effect, path)
                        .and_then(|observed| observed.realpath())
                        .map(|real| real.as_str()),
                };
                real.is_some_and(|real| {
                    // A macOS volume ignores case by default, so `.ENV`
                    // there is `.env`; folding only adds overlaps.
                    let key = |path: &str| match platform {
                        nah_proto::ctx::Platform::Macos => path.to_lowercase(),
                        _ => path.to_owned(),
                    };
                    let real = key(real);
                    top_levels.iter().all(|top_level| {
                        let top_level = key(top_level);
                        !nah_proto::labels::lexically_contains(&top_level, &real, platform)
                            && !nah_proto::labels::lexically_contains(&real, &top_level, platform)
                    })
                })
            }
            _ => false,
        },
        _ => false,
    }
}
