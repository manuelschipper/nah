//! Excuse check for deleting or renaming output created by a fresh `git clone`
//! in the same invocation.

use nah_proto::labels::lexically_contains;
use nah_proto::observation::PathKind;

use super::observed_paths::observed_target_kind;
use crate::bridge::git_loss::invocation_adds_no_discarded_work;
use crate::bridge::shell_order::{AfterDelete, clone_precedes_change};
use crate::plan_view::PlanView;

/// Whether the host delete or move at `index` removes only the root, direct
/// entry, or `.git` entry of a repository freshly cloned into a missing path
/// earlier in the same invocation, with no unspared work added to it first.
/// False for startup code.
pub(super) fn removes_fresh_clone_output(
    view: &PlanView<'_>,
    startup_code: bool,
    index: usize,
    model_identity_established: impl Fn(usize) -> bool,
) -> bool {
    use effinterp_proto::{AttrValue, ProvenanceKind, ResourceExpr, ResourceIdentity, Subject};
    let plan = view.plan();
    let platform = view.authority().platform();
    let removal = &plan.effects[index];
    if startup_code
        || !removal.realm.is_host()
        || !matches!(
            removal.operation.as_str(),
            "filesystem.delete" | "filesystem.move"
        )
    {
        return false;
    }
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &removal.resource
    else {
        return false;
    };
    if !view
        .effects_exact("git.remote_sync")
        .any(|effect| effect.attributes.get("clone") == Some(&AttrValue::Bool(true)))
    {
        return false;
    }
    let is_move = removal.operation.as_str() == "filesystem.move";
    let moving = is_move || crate::observation_request::stated_by_move(plan, removal);
    let selects_output = |root: &str, target: &str| {
        let relative = target
            .strip_prefix(root)
            .and_then(|rest| rest.strip_prefix('/'));
        if moving {
            return relative == Some(".git");
        }
        // Removing an entry does not follow its final link. A deeper
        // path can cross a link the checkout itself creates.
        let direct_entry = |name: &str| !matches!(name, "" | "." | "..") && !name.contains('/');
        root == target
            || relative.is_some_and(|rest| {
                direct_entry(rest) || rest.strip_prefix(".git/").is_some_and(direct_entry)
            })
    };
    let spelled_target = crate::annotate::spelled_path(removal).unwrap_or(path);
    let Some((clone_index, clone, root)) = view
        .effect_indices_exact("filesystem.write")
        .take_while(|&candidate| candidate < index)
        .find_map(|candidate| {
            let effect = &plan.effects[candidate];
            let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: root },
            } = &effect.resource
            else {
                return None;
            };
            (effect.realm.is_host()
                && effect.attributes.get("git_clone_worktree") == Some(&AttrValue::Bool(true))
                && selects_output(root, path)
                && selects_output(
                    crate::annotate::spelled_path(effect).unwrap_or(root),
                    spelled_target,
                ))
            .then_some((candidate, effect, root.as_str()))
        })
    else {
        return false;
    };
    // The modeled resource normalizes path components. A parent segment
    // or a slash after a final link can change the lookup once cloned.
    // Leading parent segments, as in `../tools`, step out through folders
    // that existed before the clone, so they resolve as they did then.
    // The clone itself creates both the root and its .git directory.
    let clone_directory = path == root || !moving && path.strip_prefix(root) == Some("/.git");
    if !matches!(&plan.execution_graph.nodes[removal.execution.0 as usize].subject,
    Subject::Exec { argv, .. } if argv.iter().skip(1).all(|arg| {
        arg.split(['/', '\\']).skip_while(|part| *part == "..").all(|part| part != "..")
            && (clone_directory || !arg.ends_with(['/', '\\']))
    })) {
        return false;
    }
    if observed_target_kind(view, root) != Some(PathKind::Missing)
        || observed_target_kind(view, path) != Some(PathKind::Missing)
        || !model_identity_established(clone_index)
        || !model_identity_established(index)
        || !clone_precedes_change(view, clone, removal)
    {
        return false;
    }

    let after = AfterDelete::new(view, removal);
    // A symbolic copy keeps referring to its source after the clone. Its
    // destination carrying no bytes of its own does not make the source disposable.
    if view.effects_exact("filesystem.create").any(|effect| {
        effect.realm.is_host()
            && effect.attributes.get("symlink") == Some(&AttrValue::Bool(true))
            && effect.provenance.iter().any(|reference| {
                matches!(&plan.provenance[reference.0 as usize].kind,
                    ProvenanceKind::ModelApplication { model } if model.starts_with("coreutils/cp@v1#"))
            })
            && clone_precedes_change(view, clone, effect)
            && after.as_ref().is_none_or(|after| !after.effect(effect))
            && matches!(
                effinterp_engine::created_link_target(
                    effect,
                    &plan.execution_graph.nodes[effect.execution.0 as usize],
                    &|_| None,
                ),
                Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: target },
                }) if lexically_contains(path, &target, platform)
            )
    }) {
        return false;
    }
    // A move also states the deletion of its source and the writing of
    // its destination. The guard checks the destination separately.
    if moving {
        let mut writes = plan.effects.iter().filter(|other| {
            other.execution == removal.execution && other.operation.as_str() == "filesystem.write"
        });
        // Before the clone, mv cannot observe its destination as a
        // directory entry. Accept a rename within the same fresh clone.
        if !writes.next().is_some_and(|write| {
            matches!(&write.resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } if path.rsplit_once('/').is_some_and(|(parent, _)| parent == root)
                && observed_target_kind(view, path) == Some(PathKind::Missing))
        }) || writes.next().is_some()
        {
            return false;
        }
    }
    // A plain copy out of the successful clone leaves its original in
    // place. The copy model may name the receiving directory as the
    // write, as in `cp clone/LICENSE .`.
    let copies_clone_file = |other_index, other: &effinterp_proto::Effect| {
        other.operation.as_str() == "filesystem.write"
            && other.realm.is_host()
            && other.provenance.iter().any(|reference| {
                matches!(&plan.provenance[reference.0 as usize].kind,
                    ProvenanceKind::ModelApplication { model } if model.starts_with("coreutils/cp@v1#"))
            })
            && model_identity_established(other_index)
            && clone_precedes_change(view, clone, other)
            && matches!(&plan.execution_graph.nodes[other.execution.0 as usize].subject,
                Subject::Exec { argv, .. } if {
                    let mut operands = argv.iter().skip(1).map(String::as_str).peekable();
                    while operands.next_if_eq(&"-p").is_some() {}
                    let terminated = operands.next_if_eq(&"--").is_some();
                    matches!((operands.next(), operands.next(), operands.next()),
                        (Some(source), Some(dest), None)
                            if terminated || !source.starts_with('-') && !dest.starts_with('-'))
                })
            && view.effects_for_execution(other.execution).any(|effect| {
                effect.operation.as_str() == "filesystem.read"
                    && matches!(&effect.resource,
                        ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } }
                            if path != root && lexically_contains(root, path, platform))
            })
    };
    let spared = |other_index, other: &effinterp_proto::Effect| {
        other_index == index
            || other_index == clone_index
            || other.execution == clone.execution
                && other.operation.as_str() == "git.remote_sync"
                && other.attributes.get("clone") == Some(&AttrValue::Bool(true))
            || other.execution == removal.execution
                && moving
                && (other.operation.as_str() == "filesystem.write"
                    || other.operation.as_str() == "filesystem.move"
                        && other.resource == removal.resource)
            || after.as_ref().is_some_and(|after| after.effect(other))
            || copies_clone_file(other_index, other)
    };
    // The working-tree loss check permits ref updates and fetches. Here
    // they can add new refs or objects to the Git data being removed.
    !plan.effects.iter().enumerate().any(|(index, effect)| {
        matches!(
            effect.operation.as_str(),
            "git.ref_update" | "git.remote_sync"
        ) && !spared(index, effect)
    }) && invocation_adds_no_discarded_work(view, &spared, Some(index), &[root])
}
