use nah_proto::observation::{Observation, RefDeletion};

use super::discard_invocation::reads_only_for_ref_loss;
use super::{host_selected_worktree, observed_git_states};

/// The refs a local `git.ref_delete_request` deletes, as its request names
/// them: a branch or tag in the namespace git finds it in, which git deletes
/// itself even when symbolic, a ref by its own name (`git update-ref -d`,
/// which follows a symbolic one unless `--no-deref`), or a remote's
/// remote-tracking refs. `None`
/// for any other effect, a stash drop, and a request whose name Nah cannot
/// read.
pub(super) fn ref_deletion(effect: &effinterp_proto::Effect) -> Option<RefDeletion> {
    use effinterp_proto::AttrValue;
    let text = |name| match effect.attributes.get(name) {
        Some(AttrValue::String(value)) => Some(value.as_str()),
        _ => None,
    };
    let flag = |name| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
    if effect.operation.as_str() != "git.ref_delete_request" || flag("stash") || flag("prune") {
        return None;
    }
    match (text("ref"), text("remote")) {
        (Some(name), None) if !name.is_empty() => Some(match text("namespace") {
            Some(namespace) => RefDeletion::Itself(format!("{namespace}{name}")),
            None if flag("no_deref") => RefDeletion::Itself(name.to_owned()),
            None => RefDeletion::Ref(name.to_owned()),
        }),
        (None, Some(remote)) if !remote.is_empty() => Some(RefDeletion::Remote(remote.to_owned())),
        _ => None,
    }
}

/// Whether `deleted` is `refs/stash`, followed or not, which a stash drop
/// beside it states.
pub(super) fn deletes_stash(deleted: &RefDeletion) -> bool {
    matches!(deleted, RefDeletion::Ref(name) | RefDeletion::Itself(name) if name == "refs/stash")
}

/// The stash entry, `n` of `stash@{n}`, a `git stash drop` request drops;
/// `None` for one that drops every entry (`git stash clear`), and for one
/// whose entry Nah cannot tell, which may be any.
pub(super) fn dropped_stash_entry(effect: &effinterp_proto::Effect) -> Option<usize> {
    use effinterp_proto::AttrValue;
    let attribute = |name| effect.attributes.get(name);
    if attribute("scope") != Some(&AttrValue::String("selected".into()))
        || attribute("target_complete") != Some(&AttrValue::Bool(true))
    {
        return None;
    }
    let target = match attribute("target") {
        None => return Some(0),
        Some(AttrValue::String(target)) => target.as_str(),
        Some(_) => return None,
    };
    // Git reads a number as an entry of `refs/stash`; a date, or any other
    // revision, may name another entry or none.
    let entry = ["refs/stash@{", "stash@{"]
        .iter()
        .find_map(|prefix| target.strip_prefix(prefix)?.strip_suffix('}'))
        .unwrap_or(target);
    (!entry.is_empty() && entry.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| entry.parse().ok())
        .flatten()
}

/// Whether `effect` requests the delete of a local branch without
/// `--force`, with every option known. Git deletes one only where its
/// upstream, or else `HEAD`, reaches its commit when the delete runs, and
/// refuses otherwise. A remote-tracking branch or a tag it deletes
/// unchecked.
pub(super) fn unforced_branch_delete(effect: &effinterp_proto::Effect) -> bool {
    use effinterp_proto::AttrValue;
    let flag = |name| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
    effect.operation.as_str() == "git.ref_delete_request"
        && effect.attributes.get("namespace") == Some(&AttrValue::String("refs/heads/".into()))
        && !flag("force")
        && !flag("options_unknown")
        && !flag("discard_state_override")
        && !flag("stash")
}

/// Whether the unforced branch delete `effect` loses nothing. Git's check
/// holds when the delete runs, whatever the call did before, so only a step
/// that may run after it can lose the commits, by moving or deleting the
/// ref that keeps them: a fetch that prunes the upstream, a reset of
/// `HEAD`. Every other step must only read or finish before the delete, and
/// no step Nah cannot follow may touch files, Git or processes; otherwise
/// the delete is judged as any ref delete. A repository Nah could not read
/// keeps that judgment too, as everything else Nah answers of it does.
/// Excuse check: any gap that may touch files, Git or processes defeats it.
pub(super) fn unforced_branch_delete_keeps(
    plan: &effinterp_proto::Plan,
    observation: &Observation,
    effect: &effinterp_proto::Effect,
) -> bool {
    unforced_branch_delete(effect)
        && host_selected_worktree(effect).is_some_and(|(worktree, repository)| {
            let no_replace = effect.attributes.get("no_replace_objects")
                == Some(&effinterp_proto::AttrValue::Bool(true));
            observed_git_states(observation, worktree, repository, false, no_replace)
                .next()
                .is_some()
        })
        && plan.boundaries.iter().all(|boundary| {
            !boundary
                .domains
                .iter()
                .any(|domain| matches!(domain.0.as_str(), "filesystem" | "git" | "process"))
        })
        && plan
            .effects
            .iter()
            .filter(|other| other.execution != effect.execution)
            .all(|other| {
                reads_only_for_ref_loss(other)
                    || crate::bridge::git_content_selection::finishes_before(plan, other, effect)
            })
}
