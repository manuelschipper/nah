use effinterp_matcher::{QueryLimits, Truth, success_path};
use nah_proto::effinterp_proto::{
    CausalAssurance, CausalReason, Effect, ExecutionAssurance, ExecutionNodeRef, OccurrenceKind,
    Plan, RequestAssurance, ResourceExpr, ResourceIdentity,
};
use nah_proto::guard_host::GuardHostFacts;
use nah_proto::labels::lexical_path::{PathIdentity, fold_path_spelling};

use super::{Qualification, causal_plan_index::CausalPlanIndex};

mod git_code_path;
mod git_metadata;

use git_code_path::{
    may_name_code_path, reaches_observed_git_code_path, unresolved_write_from_git_directory,
};
use git_metadata::git_metadata_path;

/// Which part of a Git directory a filesystem change must select.
#[derive(Clone, Copy)]
pub(super) enum GitPath {
    /// Durable history metadata: the `.git` directory itself, or its `logs`,
    /// `objects`, `packed-refs`, `refs` or `worktrees`.
    Metadata,
    /// What Git runs code from: the `hooks` directory or an entry in it, the
    /// hook directory the call's repository configures, and the
    /// repository's `config` file, whose settings name commands.
    Code,
}

/// A filesystem change selecting `part` of a Git directory, directly or
/// through an exact move into it. Queries cannot state it: it reads the
/// observed spellings of each path (as requested, resolved and real), the
/// repository's own `git_dir` from another effect, and a move's causal
/// destination, none of which a resource predicate over one effect sees.
pub(super) fn git_path_qualifies(
    index: &CausalPlanIndex<'_>,
    host: &dyn GuardHostFacts,
    effect_index: usize,
    part: GitPath,
) -> Qualification {
    let effect = &index.plan.effects[effect_index];
    if !matches!(
        effect.operation.as_str(),
        "filesystem.move"
            | "filesystem.write"
            | "filesystem.create"
            | "filesystem.delete"
            | "filesystem.metadata"
    ) || !host.model_identity_established(effect_index)
        || !git_path_effect_is_exact(index.plan, effect, part)
    {
        return Qualification::NoMatch;
    }
    if matches!(part, GitPath::Code) && host.writes_git_command(effect_index) {
        return Qualification::Match;
    }
    let recursive = host.selects_recursively(effect_index);
    // Moving an entry out of the hook directory plants nothing: only where a
    // move lands is code Git may run.
    let source_counts =
        !matches!(part, GitPath::Code) || effect.operation.as_str() != "filesystem.move";
    if source_counts
        && (git_path_resource(
            index.plan,
            host,
            &effect.resource,
            effect.operation.as_str(),
            recursive,
            part,
            Some(effect.execution),
        ) || matches!(part, GitPath::Code)
            && unresolved_write_from_git_directory(index.plan, host, effect))
        && !(matches!(part, GitPath::Metadata) && host.removes_fresh_clone_output(effect_index))
    {
        return Qualification::Match;
    }
    if effect.operation.as_str() != "filesystem.move" {
        return Qualification::NoMatch;
    }
    let Some(causality) = &index.plan.causality.graph else {
        return Qualification::Indeterminate;
    };
    // Only a proven success path counts: an unknown answer from the matcher's
    // success-path rule, as for a widened condition, collapses to false.
    let mut saw_source = false;
    for node in causality.nodes.iter().filter(|node| {
        node.execution == Some(effect.execution)
            && node.realm == effect.realm
            && node.condition == effect.condition
            && node.modality == effect.modality
            && node.provenance == effect.provenance
            && matches!(&node.occurrence, OccurrenceKind::ResourceInteraction {
                operation,
                resource,
                attributes,
            } if operation == &effect.operation
                && resource == &effect.resource
                && attributes == &effect.attributes)
    }) {
        saw_source = true;
        for edge in index.outgoing_edges(&node.id).filter(|edge| {
            edge.reason == CausalReason::ResourceTransfer
                && edge.assurance == CausalAssurance::Exact
                && success_path(edge.condition.as_ref(), QueryLimits::default()) == Ok(Truth::True)
        }) {
            let Some(destination) = index.causal_node(&edge.to) else {
                continue;
            };
            let OccurrenceKind::ResourceInteraction {
                operation,
                resource,
                ..
            } = &destination.occurrence
            else {
                continue;
            };
            if destination.realm.is_host()
                && success_path(destination.condition.as_ref(), QueryLimits::default())
                    == Ok(Truth::True)
                && operation.domain() == "filesystem"
                && git_path_resource(
                    index.plan,
                    host,
                    resource,
                    operation.as_str(),
                    false,
                    part,
                    destination.execution,
                )
            {
                return Qualification::Match;
            }
        }
    }
    if causality.nodes.is_empty() || !saw_source {
        Qualification::Indeterminate
    } else {
        Qualification::NoMatch
    }
}

fn git_path_effect_is_exact(plan: &Plan, effect: &Effect, part: GitPath) -> bool {
    // A hook or config path is protected unless the request provably avoids
    // it, so any exactly executed write counts there, whatever its resource
    // names: a pattern, or a path the shell computes, may name a hook. Which
    // history a write destroys depends on what it names exactly.
    let selected = match effect.resource {
        ResourceExpr::Concrete { .. } => true,
        _ => matches!(part, GitPath::Code),
    };
    (effect.request_assurance == RequestAssurance::Exact
        && !matches!(effect.resource, ResourceExpr::Unresolved { .. }))
        || (selected
            && plan.execution_graph.nodes[effect.execution.0 as usize].assurance
                == ExecutionAssurance::Exact)
}

fn git_path_resource(
    plan: &Plan,
    host: &dyn GuardHostFacts,
    resource: &ResourceExpr,
    operation: &str,
    recursive: bool,
    part: GitPath,
    execution: Option<ExecutionNodeRef>,
) -> bool {
    host.observed_path_spellings(resource)
        .into_iter()
        .any(|path| match part {
            GitPath::Metadata => {
                git_metadata_path(plan, &path, operation, recursive, host.path_identity(&path))
            }
            GitPath::Code => {
                reaches_observed_git_code_path(plan, host, &path, operation, recursive)
            }
        })
        || matches!(part, GitPath::Code)
            && !matches!(resource, ResourceExpr::Concrete { .. })
            && may_name_code_path(plan, host, resource, execution)
}

/// Whether `path` is or lies below the `git_dir` a host effect of the plan
/// names, with `accepts` taking the part below it split at its first
/// separator: `None` for the directory itself.
fn repository_path_query(
    plan: &Plan,
    path: &str,
    identity: PathIdentity,
    accepts: fn(Option<&str>, Option<&str>) -> bool,
) -> bool {
    let path = fold_path_spelling(path, identity);
    plan_git_directories(plan).any(|git_dir| {
        let git_dir = fold_path_spelling(git_dir, identity);
        path == git_dir && accepts(None, None)
            || path
                .strip_prefix(&git_dir)
                .and_then(|tail| tail.strip_prefix('/'))
                .is_some_and(|tail| {
                    let mut components = tail.split('/');
                    let component = components.next();
                    accepts(component, components.next())
                })
    })
}

fn plan_git_directories(plan: &Plan) -> impl Iterator<Item = &str> {
    plan.effects.iter().filter_map(|effect| {
        if !effect.realm.is_host() {
            return None;
        }
        let ResourceExpr::Concrete {
            identity:
                ResourceIdentity::GitRepository {
                    git_dir: Some(git_dir),
                    ..
                },
        } = &effect.resource
        else {
            return None;
        };
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: git_dir },
        } = git_dir.as_ref()
        else {
            return None;
        };
        Some(git_dir.as_str())
    })
}
