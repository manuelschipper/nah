use super::GIT_STATE_OUTPUT_MAX_BYTES;
use super::git_subprocess::RepositoryGit;
use crate::io_paths::{canonical_absolute, dataless};
use crate::roots::GitWait;
use nah_proto::ctx::AbsolutePath;
use nah_proto::observation::{GitReadRepository, ObservationFailure};
use std::fs;
use std::path::Path;

/// The last completed repository discovery in this decision. Pathspecs do
/// not enter this Git command. Keep only its bounded output; each state
/// query still checks the config, stash files and canonical work tree.
pub(crate) struct RepositoryProbe {
    directory: String,
    repository: GitReadRepository,
    code: i32,
    output: Vec<u8>,
}

impl RepositoryProbe {
    /// Repository discovery reuses the previous output for the same
    /// directory only while the observation still has time left.
    pub(super) fn read<'a>(
        last: &'a mut Option<Self>,
        git: &RepositoryGit<'_>,
        directory: &str,
        wait: GitWait,
    ) -> Result<&'a Self, ObservationFailure> {
        if wait.timeout().is_zero() {
            return Err(ObservationFailure::Timeout);
        }
        if last
            .as_ref()
            .is_none_or(|probe| probe.directory != directory || probe.repository != git.repository)
        {
            let mut args = vec!["rev-parse", "--show-toplevel", "--git-common-dir"];
            if !git.repository.is_default() {
                args.push("--absolute-git-dir");
            }
            args.extend(["--verify", "--quiet", "refs/stash"]);
            let (code, output) =
                git.run(directory, &args, GIT_STATE_OUTPUT_MAX_BYTES, wait, &[])?;
            *last = Some(Self {
                directory: directory.to_owned(),
                repository: git.repository.clone(),
                code: code.ok_or(ObservationFailure::Unavailable)?,
                output,
            });
        }
        Ok(last.as_ref().expect("repository discovery completed"))
    }

    /// Returns the canonical work tree, optional stash tip, and (for an
    /// explicit selection) the metadata directory that Git actually opened.
    /// A missing stash tip counts only when the selected directories can
    /// establish its absence.
    pub(super) fn worktree_and_stash_tip(
        &self,
    ) -> Option<(AbsolutePath, Option<String>, Option<String>)> {
        let stash_entries = match self.code {
            0 => true,
            1 => false,
            _ => return None,
        };
        let selected = !self.repository.is_default();
        let lines = std::str::from_utf8(&self.output)
            .ok()?
            .lines()
            .collect::<Vec<_>>();
        if lines.len() != 2 + usize::from(stash_entries) + usize::from(selected)
            || lines
                .iter()
                .any(|line| line.is_empty() || line.contains('\r'))
        {
            return None;
        }
        let common = Path::new(&self.directory).join(lines[1]);
        let git_dir = selected.then(|| lines[2].to_owned());
        if git_dir
            .as_ref()
            .is_some_and(|path| !Path::new(path).is_absolute())
        {
            return None;
        }
        // Git may read refs from the admin directory even when GIT_COMMON_DIR
        // names other metadata (for example Apple Git 2.39). Inspect both
        // locations before interpreting a missing stash as an absent ref.
        let is_dataless = |path: &Path| {
            fs::symlink_metadata(path).is_ok_and(|metadata| dataless(path, &metadata))
        };
        for metadata in std::iter::once(common.as_path()).chain(git_dir.as_deref().map(Path::new)) {
            if is_dataless(&metadata.join("config"))
                || !stash_entries
                    && (fs::symlink_metadata(metadata.join("refs/stash")).is_ok()
                        || is_dataless(&metadata.join("packed-refs")))
            {
                return None;
            }
        }
        Some((
            canonical_absolute(Path::new(lines[0])).ok()?,
            stash_entries.then(|| lines[2 + usize::from(selected)].to_owned()),
            git_dir,
        ))
    }
}
