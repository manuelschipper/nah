use nah_proto::effinterp_proto::Plan;

use super::repository_path_query;
use nah_proto::labels::lexical_path::{PathIdentity, fold_path_spelling};

/// Git metadata can be named by its spelling or by the Git directory a plan
/// effect identifies, including a Git directory outside the worktree.
pub(super) fn git_metadata_path(
    plan: &Plan,
    path: &str,
    operation: &str,
    recursive: bool,
    identity: PathIdentity,
) -> bool {
    metadata_path_query(path, operation == "filesystem.delete", recursive, identity)
        || repository_path_query(plan, path, identity, metadata_component)
}

/// Whether the part of a path after its Git directory, split at its first
/// separator, names history metadata or the directory itself.
fn metadata_component(component: Option<&str>, _rest: Option<&str>) -> bool {
    component.is_none_or(|component| {
        matches!(
            component,
            "logs" | "objects" | "packed-refs" | "refs" | "worktrees"
        )
    })
}

/// A path spelled with a `.git` (or `<name>.git`) directory, at any depth,
/// that is the directory itself or names history metadata below it. Every
/// such component counts, so a checkout inside a `<name>.git` folder still
/// has its own `.git` judged.
fn metadata_path_query(path: &str, delete: bool, recursive: bool, identity: PathIdentity) -> bool {
    let path = fold_path_spelling(path, identity);
    let components = path.split('/').collect::<Vec<_>>();
    components.iter().enumerate().any(|(index, component)| {
        if *component != ".git" && !component.ends_with(".git") {
            return false;
        }
        match components.get(index + 1).copied() {
            None => *component == ".git" || delete && recursive,
            Some(
                "logs" | "objects" | "packed-refs" | "refs" | "worktrees" | "*" | "**" | "{*,.*}",
            ) => true,
            Some(first) => first
                .strip_prefix('{')
                .and_then(|value| value.strip_suffix('}'))
                .is_some_and(|choices| {
                    choices.split(',').any(|choice| {
                        matches!(
                            choice,
                            "logs" | "objects" | "packed-refs" | "refs" | "worktrees"
                        )
                    })
                }),
        }
    })
}
