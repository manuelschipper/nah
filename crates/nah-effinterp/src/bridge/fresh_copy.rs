//! Excuse check: a delete takes only an entry of a fresh copy, as in
//! `rm -rf ROOT && mkdir -p ROOT && cp -r SOURCE ROOT/COPY && rm -rf ROOT/COPY/.git`.
//!
//! The staging root was missing when the call started, so the copy lands in
//! an empty folder the call made and holds only copies of what it read.
//! Each deleted entry is a direct child of the copy whose original in the
//! source is a real directory, which the copy leaves where it was. A `.git`
//! file that points elsewhere, or a link, gives no such original.

use effinterp_proto::{
    AttrValue, CausalReason, Effect, Plan, ProvenanceKind, ResourceExpr, ResourceIdentity, Subject,
};
use nah_proto::ctx::Platform;
use nah_proto::labels::lexically_contains;
use nah_proto::observation::PathKind;

use super::shell_order::{
    AfterDelete, shell_boundary_runs_after_delete, successful_command_precedes,
};
use crate::observation_request::parent_directory;
use crate::plan_view::PlanView;

/// The recursive copy whose direct entry a delete names: plan indices of
/// the copy's read and write, and the paths the proof observes.
struct FreshCopy<'a> {
    read: usize,
    write: usize,
    source: &'a str,
    root: &'a str,
    root_parent: &'a str,
    entry: &'a str,
}

/// Paths the fresh-copy excuse needs observed beyond those the plan's
/// effects name: the staging root's parent and, in the copy's source, the
/// entry each delete names. Asked only for a plan of that shape.
pub(crate) fn fresh_copy_observation_paths(plan: &Plan) -> Vec<String> {
    (0..plan.effects.len())
        .filter_map(|index| fresh_copy_of_delete(plan, index))
        .flat_map(|copy| {
            [
                copy.root_parent.to_owned(),
                format!("{}/{}", copy.source, copy.entry),
            ]
        })
        .collect()
}

/// Excuse check: whether the delete at `index` takes only a direct entry of
/// a fresh recursive copy whose source keeps a real directory of that name.
/// Any gap that can run before the delete defeats it.
pub(super) fn removes_fresh_copy_entry(
    view: &PlanView<'_>,
    index: usize,
    model_identity_established: impl Fn(usize) -> bool,
) -> bool {
    let plan = view.plan();
    if view.authority().platform() == Platform::Windows {
        return false;
    }
    let Some(copy) = fresh_copy_of_delete(plan, index) else {
        return false;
    };
    let delete = &plan.effects[index];
    let write = &plan.effects[copy.write];
    // The reset and the mkdir are each one modeled command with no other
    // filesystem effect, run before the copy.
    let sole_step = |operation: &str, model: &str, attribute: &str| {
        (0..copy.write).find(|&step| {
            let effect = &plan.effects[step];
            effect.operation.as_str() == operation
                && host_path(effect) == Some(copy.root)
                && flag(effect, attribute)
                && applies_model(plan, effect, model)
                && filesystem_effects(plan, effect).count() == 1
        })
    };
    let (Some(reset), Some(create)) = (
        sole_step("filesystem.delete", "coreutils/rm@v1#", "recursive"),
        sole_step("filesystem.create", "coreutils/mkdir@v1#", "directory"),
    ) else {
        return false;
    };
    let steps = [reset, create, copy.read, copy.write, index];
    if !steps.iter().all(|&step| {
        let effect = &plan.effects[step];
        model_identity_established(step)
            && !effect.attributes.contains_key("spelled_path")
            && !effect
                .condition
                .as_ref()
                .is_some_and(effinterp_proto::Condition::is_widened)
            && plain_operands(plan, effect)
    }) || !copy_command(plan, write)
        || !transfers(view, copy.read, copy.write)
        || !successful_command_precedes(view, &plan.effects[reset], &plan.effects[create])
        || !successful_command_precedes(view, &plan.effects[create], write)
        || !successful_command_precedes(view, write, delete)
    {
        return false;
    }

    // Call-start state: the root was missing below a real directory, so the
    // reset erased nothing and the copy made the destination afresh; the
    // source and its entry are real directories outside the root.
    let real_directory = |path: &str| {
        view.observed_path(path).is_some_and(|observed| {
            observed.kind() == PathKind::Directory
                && observed.resolved().as_str() == path
                && observed.realpath() == Some(observed.resolved())
        })
    };
    let identity = view.path_identity(copy.source);
    let fresh_root = view
        .observed_path(copy.root)
        .is_some_and(|observed| observed.kind() == PathKind::Missing);
    if !(fresh_root
        && real_directory(copy.root_parent)
        && real_directory(copy.source)
        && real_directory(&format!("{}/{}", copy.source, copy.entry)))
        || lexically_contains(copy.root, copy.source, identity)
        || lexically_contains(copy.source, copy.root, identity)
    {
        return false;
    }

    // Nothing but reads, launches and the steps themselves runs before the
    // delete, and no gap of any domain can run before it: neither an engine
    // boundary nor the bridge's model identity gap, which says a program
    // run by an untrusted path may do more than its model states.
    let after = AfterDelete::new(view, delete);
    view.boundaries().all(|(boundary_index, boundary)| {
        after
            .as_ref()
            .is_some_and(|order| order.boundary(boundary_index, boundary))
            || shell_boundary_runs_after_delete(view, boundary, index)
    }) && plan.effects.iter().enumerate().all(|(other_index, other)| {
        after.as_ref().is_some_and(|order| order.effect(other))
            || model_identity_established(other_index)
                && (steps.contains(&other_index)
                    || other.execution == delete.execution
                        && other.operation.as_str() == "filesystem.delete"
                    || matches!(other.operation.as_str(), "process.exec" | "filesystem.read"))
    })
}

/// The shape alone: a recursive delete of a direct entry of a recursive
/// `cp` write whose execution reads one source recursively and touches no
/// other path.
fn fresh_copy_of_delete(plan: &Plan, index: usize) -> Option<FreshCopy<'_>> {
    let delete = &plan.effects[index];
    if delete.operation.as_str() != "filesystem.delete" || !flag(delete, "recursive") {
        return None;
    }
    let (destination, entry) = host_path(delete)?.rsplit_once('/')?;
    let root = parent_directory(destination).filter(|root| *root != "/")?;
    let root_parent = parent_directory(root)?;
    if matches!(entry, "" | "." | "..") {
        return None;
    }
    plan.effects[..index]
        .iter()
        .enumerate()
        .find_map(|(write, effect)| {
            if effect.operation.as_str() != "filesystem.write"
                || !flag(effect, "recursive")
                || host_path(effect) != Some(destination)
                || !applies_model(plan, effect, "coreutils/cp@v1#")
            {
                return None;
            }
            let mut touched = filesystem_effects(plan, effect);
            let (Some(first), Some(second), None) =
                (touched.next(), touched.next(), touched.next())
            else {
                return None;
            };
            let read = [first, second]
                .into_iter()
                .find(|(_, other)| other.operation.as_str() == "filesystem.read")?;
            (flag(read.1, "recursive") && [first.0, second.0].contains(&write)).then_some(())?;
            Some(FreshCopy {
                read: read.0,
                write,
                source: host_path(read.1)?,
                root,
                root_parent,
                entry,
            })
        })
}

/// The copy is `cp` with one recursive option and two operands, so its
/// read and write are the source and destination it names.
fn copy_command(plan: &Plan, write: &Effect) -> bool {
    matches!(&plan.execution_graph.nodes[write.execution.0 as usize].subject,
        Subject::Exec { argv, .. } if matches!(argv.as_slice(),
            [_, option, source, destination]
                if matches!(option.as_str(), "-r" | "-R" | "-a")
                    && !source.starts_with('-')
                    && !destination.starts_with('-')))
}

/// Operands of the command hold no parent segment and no trailing
/// separator, so the modeled path is the one the command opens, even after
/// the copy brings links into the tree.
fn plain_operands(plan: &Plan, effect: &Effect) -> bool {
    matches!(&plan.execution_graph.nodes[effect.execution.0 as usize].subject,
    Subject::Exec { argv, .. } if argv.iter().skip(1).all(|operand| {
        !operand.ends_with('/') && !operand.split('/').any(|part| part == "..")
    }))
}

/// The engine records the copy's write (at `write` in the plan's effects) as
/// a transfer of what its read (at `read`) took.
fn transfers(view: &PlanView<'_>, read: usize, write: usize) -> bool {
    view.effect_interaction(write)
        .into_iter()
        .flat_map(|node| view.incoming_edges(&node.id))
        .filter(|edge| edge.reason == CausalReason::ResourceTransfer)
        .filter_map(|edge| view.causal_node(&edge.from))
        .any(|source| {
            source
                .occurrence
                .interaction_effect()
                .is_some_and(|effect| effect.index() == read)
        })
}

fn filesystem_effects<'a>(
    plan: &'a Plan,
    effect: &'a Effect,
) -> impl Iterator<Item = (usize, &'a Effect)> {
    plan.effects.iter().enumerate().filter(move |(_, other)| {
        other.execution == effect.execution && other.operation.domain() == "filesystem"
    })
}

fn host_path(effect: &Effect) -> Option<&str> {
    match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if effect.realm.is_host() && path.starts_with('/') => Some(path),
        _ => None,
    }
}

fn applies_model(plan: &Plan, effect: &Effect, model: &str) -> bool {
    effect.provenance.iter().any(|reference| {
        matches!(&plan.provenance[reference.0 as usize].kind,
            ProvenanceKind::ModelApplication { model: applied } if applied.starts_with(model))
    })
}

fn flag(effect: &Effect, name: &str) -> bool {
    effect.attributes.get(name) == Some(&AttrValue::Bool(true))
}
