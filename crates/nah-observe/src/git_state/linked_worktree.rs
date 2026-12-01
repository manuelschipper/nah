//! Bind a worktree-removal state query to the selected administering repository.

use super::{GIT_STATE_OUTPUT_MAX_BYTES, RepositoryGit};
use crate::io_paths::canonical_absolute;
use crate::roots::GitWait;
use nah_proto::observation::{GitReadRepository, ObservationFailure};
use std::path::Path;

/// Establish that the named tree is a linked member of the selected
/// repository, then pin its own metadata and index (not the caller's index).
pub(super) fn linked_worktree_repository(
    owner: &RepositoryGit<'_>,
    owner_directory: &str,
    target: &str,
    wait: GitWait,
) -> Result<GitReadRepository, ObservationFailure> {
    let unavailable = ObservationFailure::Unavailable;
    if ![owner_directory, target]
        .iter()
        .all(|path| Path::new(path).is_absolute() && !path.contains('\0'))
    {
        return Err(unavailable);
    }
    let target = canonical_absolute(Path::new(target))?;
    let (code, members) = owner.run(
        owner_directory,
        &["worktree", "list", "--porcelain", "-z"],
        GIT_STATE_OUTPUT_MAX_BYTES,
        wait,
        &[],
    )?;
    if code != Some(0) || !members.ends_with(b"\0\0") {
        return Err(unavailable);
    }
    let members = std::str::from_utf8(&members).map_err(|_| ObservationFailure::NonUnicode)?;
    // Git lists the main tree first; it cannot be removed as a linked tree.
    let mut matched = false;
    for record in members.split("\0\0").skip(1) {
        if wait.timeout().is_zero() {
            return Err(ObservationFailure::Timeout);
        }
        let mut attributes = record.split('\0');
        if attributes
            .next()
            .and_then(|field| field.strip_prefix("worktree "))
            .and_then(|path| canonical_absolute(Path::new(path)).ok())
            .as_ref()
            == Some(&target)
            && !attributes.any(|field| field == "bare" || field.starts_with("prunable"))
        {
            if matched {
                return Err(unavailable);
            }
            matched = true;
        }
    }
    if !matched {
        return Err(unavailable);
    }

    let (code, common) = owner.run(
        owner_directory,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        GIT_STATE_OUTPUT_MAX_BYTES,
        wait,
        &[],
    )?;
    let common = std::str::from_utf8(&common).map_err(|_| ObservationFailure::NonUnicode)?;
    let [common] = common.lines().collect::<Vec<_>>()[..] else {
        return Err(unavailable);
    };
    if code != Some(0) || !Path::new(common).is_absolute() {
        return Err(unavailable);
    }
    let common = canonical_absolute(Path::new(common))?;

    // Discover from the member itself with the sanitized ordinary reader.
    // Its .git pointer must still lead into the same administration area.
    let (code, identity) = RepositoryGit::ordinary(owner.program()).run(
        target.as_str(),
        &[
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--git-common-dir",
            "--absolute-git-dir",
        ],
        GIT_STATE_OUTPUT_MAX_BYTES,
        wait,
        &[],
    )?;
    let identity = std::str::from_utf8(&identity).map_err(|_| ObservationFailure::NonUnicode)?;
    let [top, member_common, admin] = identity.lines().collect::<Vec<_>>()[..] else {
        return Err(unavailable);
    };
    if code != Some(0)
        || ![top, member_common, admin]
            .iter()
            .all(|path| Path::new(path).is_absolute())
    {
        return Err(unavailable);
    }
    let admin = canonical_absolute(Path::new(admin))?;
    if canonical_absolute(Path::new(top))? != target
        || canonical_absolute(Path::new(member_common))? != common
        || Path::new(admin.as_str()).parent()
            != Some(Path::new(common.as_str()).join("worktrees").as_path())
    {
        return Err(unavailable);
    }
    Ok(GitReadRepository {
        git_dir: Some(admin.as_str().to_owned()),
        work_tree: Some(target.as_str().to_owned()),
        ..Default::default()
    })
}
