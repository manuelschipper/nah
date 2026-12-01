//! Observes the directory a Git repository runs its hooks from.

use crate::git_state::{RepositoryGit, ordinary_repository_environment_redirected};
use crate::io_paths::{absolute_from_path, dataless};
use crate::roots::GitWait;
use nah_proto::ctx::AbsolutePath;
use nah_proto::observation::{ObservationFailure, Observed};
use std::fs;
use std::path::Path;

/// Most bytes of `git rev-parse` output read.
const MAX_BYTES: u64 = 64 * 1024;

/// The hook directory of the repository Git finds from `directory`, as Git
/// itself resolves it: `core.hooksPath` from any configuration file Git
/// reads, a relative value taken from the work tree's top level, or else the
/// Git directory's `hooks`. An answer that exists and is no directory, such
/// as `core.hooksPath = /dev/null`, the usual way to turn hooks off, is no
/// hook directory: Git runs nothing from it, so it is `NotFound`. One that
/// does not exist yet still counts, since a write may create it.
///
/// This describes the ordinary repository owning the observed path, not a
/// selected Git invocation. Inherited worktree or metadata path redirections
/// make that location uncertain; unrelated Git modes are not forwarded.
pub(crate) fn observe_git_hooks(
    directory: &str,
    git: &Path,
    wait: GitWait,
) -> Observed<AbsolutePath> {
    match hook_directory(directory, git, wait) {
        Ok(value) => Observed::Ok { value },
        Err(error) => Observed::Error { error },
    }
}

pub(crate) fn hook_directory(
    directory: &str,
    git: &Path,
    wait: GitWait,
) -> Result<AbsolutePath, ObservationFailure> {
    if ordinary_repository_environment_redirected() {
        return Err(ObservationFailure::Unavailable);
    }
    selected_hook_directory(
        directory,
        &RepositoryGit::new(git, Default::default()),
        wait,
    )
}

/// Read the hook directory using the same selected metadata and worktree as
/// the state proof, not the repository the observer would otherwise discover.
pub(crate) fn selected_hook_directory(
    directory: &str,
    git: &RepositoryGit<'_>,
    wait: GitWait,
) -> Result<AbsolutePath, ObservationFailure> {
    // `--path-format` needs Git 2.31. An older Git prints the option back
    // as an argument, which the line checks below refuse.
    let (code, output) = git.run(
        directory,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
            "--absolute-git-dir",
            "--git-path",
            "hooks",
        ],
        MAX_BYTES,
        wait,
        &[],
    )?;
    if code != Some(0) {
        return Err(ObservationFailure::Unavailable);
    }
    let text = String::from_utf8(output).map_err(|_| ObservationFailure::NonUnicode)?;
    let [common, git_dir, hooks] = text.lines().collect::<Vec<_>>()[..] else {
        return Err(ObservationFailure::Unavailable);
    };
    let (common, git_dir, hooks) = (Path::new(common), Path::new(git_dir), Path::new(hooks));
    if !common.is_absolute()
        || !git_dir.is_absolute()
        || !hooks.is_absolute()
        || text.contains('\r')
    {
        return Err(ObservationFailure::Unavailable);
    }
    // Git reads a configuration it cannot read, as it cannot read a
    // dataless one, as empty: its answer is then the default directory.
    if [common.join("config"), git_dir.join("config.worktree")]
        .iter()
        .any(|config| {
            fs::symlink_metadata(config).is_ok_and(|metadata| dataless(config, &metadata))
        })
    {
        return Err(ObservationFailure::Unavailable);
    }
    if fs::metadata(hooks).is_ok_and(|metadata| !metadata.is_dir()) {
        return Err(ObservationFailure::NotFound);
    }
    absolute_from_path(hooks)
}
