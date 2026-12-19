//! Which files the staging Git content selections of one request take that
//! the `HEAD` commit of their repository already holds
//! (`ObservationQuery::CommittedFiles`), and which of those environment
//! credential files leave their working copy, and their index entry, free
//! of new credentials. Git is asked for the object at `HEAD:<path>` of each
//! file; only an environment file's committed blob, index blob and working
//! copy are read, and only to classify the lines each adds to the committed
//! blob (`EnvironmentSettings::change_adds_credential`). The bytes never
//! leave this module.

use crate::git_read::git_read_output;
use crate::git_state::resolve_git_repository;
use crate::io_paths::{canonical_absolute, host_platform, read_regular_file};
use crate::roots::GitWait;
use nah_proto::ctx::AbsolutePath;
use nah_proto::labels::credential_file::{CredentialFile, EnvironmentSettings};
use nah_proto::labels::lexical_path::PathIdentity;
use nah_proto::observation::{
    GitReadKind, GitReadRepository, ObservationFact, ObservationQuery, ObservationValue, Observed,
};
use std::collections::BTreeSet;
use std::path::Path;

/// The answer to `ObservationQuery::CommittedFiles`.
#[derive(Debug, Default)]
pub(crate) struct CommittedStagedFiles {
    /// Files every selecting repository's `HEAD` commit holds.
    pub(crate) paths: BTreeSet<AbsolutePath>,
    /// Of `paths`, the environment credential files whose working copy adds
    /// no literal credential assignment to the `HEAD` blob.
    pub(crate) worktree_credential_free: BTreeSet<AbsolutePath>,
    /// Of `paths`, the environment credential files whose index entry adds
    /// no literal credential assignment to the `HEAD` blob.
    pub(crate) index_credential_free: BTreeSet<AbsolutePath>,
}

/// Which content of one committed environment file was read and found to
/// add no literal credential assignment to its `HEAD` blob.
#[derive(Clone, Copy, Debug, Default)]
struct CredentialFreeContent {
    worktree: bool,
    index: bool,
}

/// The files each answered staging selection in `facts` takes that are a
/// file in every selecting repository's `HEAD` commit, and which of those
/// environment files stage no new credential. A repository Git cannot
/// name, an unborn `HEAD` or a path Git cannot be asked about leaves its
/// files out; a committed blob, working copy or index entry that cannot be
/// read leaves the file out of the matching credential-free set.
pub(crate) fn committed_staged_files(
    facts: &[ObservationFact],
    git: &Path,
    wait: impl Fn() -> GitWait,
) -> CommittedStagedFiles {
    let mut answer = CommittedStagedFiles::default();
    let mut not_committed = BTreeSet::new();
    let mut worktree_unproven = BTreeSet::new();
    let mut index_unproven = BTreeSet::new();
    for fact in facts {
        let (
            ObservationQuery::GitRead {
                requested,
                selection,
                ..
            },
            ObservationValue::GitRead {
                observed: Observed::Ok { value: paths },
            },
        ) = (fact.query(), fact.value())
        else {
            continue;
        };
        use GitReadKind::*;
        if paths.is_empty()
            || !matches!(
                selection.kind,
                Addable | AddableAll | AddableTracked | AddableHead | Renormalized
            )
        {
            continue;
        }
        let held = committed_in_head(&selection.repository, requested, paths, git, &wait);
        answer
            .paths
            .extend(held.iter().map(|(path, _)| (*path).clone()));
        // A path proven by one selection and not another is unproven.
        for (path, free) in &held {
            if free.worktree {
                answer.worktree_credential_free.insert((*path).clone());
            } else {
                worktree_unproven.insert((*path).clone());
            }
            if free.index {
                answer.index_credential_free.insert((*path).clone());
            } else {
                index_unproven.insert((*path).clone());
            }
        }
        // The fact is keyed only by path. If any selection of that path
        // uses a repository whose HEAD does not hold it, it is not an excuse.
        not_committed.extend(
            paths
                .iter()
                .filter(|path| !held.iter().any(|(held, _)| held == path))
                .cloned(),
        );
    }
    answer.paths.retain(|path| !not_committed.contains(path));
    answer
        .worktree_credential_free
        .retain(|path| answer.paths.contains(path) && !worktree_unproven.contains(path));
    answer
        .index_credential_free
        .retain(|path| answer.paths.contains(path) && !index_unproven.contains(path));
    answer
}

/// Each of `paths` the `HEAD` commit holds as a file, with which of its
/// working copy and index entry are proven to add no credential to it.
fn committed_in_head<'a>(
    repository: &GitReadRepository,
    directory: &str,
    paths: &'a [AbsolutePath],
    git: &Path,
    wait: &impl Fn() -> GitWait,
) -> Vec<(&'a AbsolutePath, CredentialFreeContent)> {
    let Ok(repository) = resolve_git_repository(repository, git, wait()) else {
        return Vec::new();
    };
    let Ok((Some(0), top)) = git_read_output(
        &repository,
        git,
        directory,
        &["rev-parse", "--show-toplevel"],
        wait(),
        &[],
    ) else {
        return Vec::new();
    };
    let Some(root) = String::from_utf8(top)
        .ok()
        .and_then(|text| canonical_absolute(Path::new(text.trim_end_matches(['\r', '\n']))).ok())
    else {
        return Vec::new();
    };
    // Each file as Git names it from the top of its work tree. A name with
    // a line break cannot be asked on one batch line.
    let asked = paths
        .iter()
        .filter_map(|path| {
            let relative = Path::new(path.as_str())
                .strip_prefix(root.as_str())
                .ok()?
                .components()
                .map(|part| part.as_os_str().to_str())
                .collect::<Option<Vec<_>>>()?
                .join("/");
            (!relative.is_empty() && !relative.contains(['\n', '\r'])).then_some((path, relative))
        })
        .collect::<Vec<_>>();
    if asked.is_empty() {
        return Vec::new();
    }
    let input = asked
        .iter()
        .map(|(_, relative)| format!("HEAD:{relative}\n"))
        .collect::<String>();
    let Ok((Some(0), output)) = git_read_output(
        &repository,
        git,
        root.as_str(),
        &["cat-file", "--batch-check=%(objecttype)"],
        wait(),
        input.as_bytes(),
    ) else {
        return Vec::new();
    };
    let Ok(output) = String::from_utf8(output) else {
        return Vec::new();
    };
    let answers = output.lines().collect::<Vec<_>>();
    if answers.len() != asked.len() {
        return Vec::new();
    }
    let held = asked
        .into_iter()
        .zip(answers)
        .filter(|(_, answer)| *answer == "blob")
        .map(|(asked, _)| asked)
        .collect::<Vec<_>>();
    let platform = host_platform();
    let environment = held
        .iter()
        .filter_map(|(path, relative)| {
            let identity = PathIdentity::new(
                platform,
                crate::path_facts::parent_folds_case(Path::new(path.as_str())),
            );
            Some((
                *path,
                relative.as_str(),
                EnvironmentSettings::at(path.as_str(), identity)?,
            ))
        })
        .collect::<Vec<_>>();
    let free = credential_free_changes(&repository, &root, &environment, git, wait);
    held.into_iter()
        .map(|(path, _)| {
            let content = free
                .iter()
                .find(|(free, _)| *free == path)
                .map(|(_, content)| *content)
                .unwrap_or_default();
            (path, content)
        })
        .collect()
}

/// For each of the `environment` files (each with its path from the top of
/// the work tree and its settings format), whether its working copy and its
/// index entry each add no literal credential assignment to its `HEAD`
/// blob. A missing working copy adds nothing. A blob Git does not print
/// whole, an index with no stage-0 entry for the file, or a working copy
/// that is not a readable regular file within the limit proves nothing.
fn credential_free_changes<'a>(
    repository: &GitReadRepository,
    root: &AbsolutePath,
    environment: &[(&'a AbsolutePath, &str, EnvironmentSettings)],
    git: &Path,
    wait: &impl Fn() -> GitWait,
) -> Vec<(&'a AbsolutePath, CredentialFreeContent)> {
    if environment.is_empty() {
        return Vec::new();
    }
    // The committed blob, then the index's stage-0 blob, of each file.
    let input = environment
        .iter()
        .map(|(_, relative, _)| format!("HEAD:{relative}\n:0:{relative}\n"))
        .collect::<String>();
    let Ok((Some(0), output)) = git_read_output(
        repository,
        git,
        root.as_str(),
        &["cat-file", "--batch"],
        wait(),
        input.as_bytes(),
    ) else {
        return Vec::new();
    };
    let Some(blobs) = batch_blobs(&output, 2 * environment.len()) else {
        return Vec::new();
    };
    let limit = CredentialFile::Environment.max_file_bytes();
    environment
        .iter()
        .zip(blobs.chunks_exact(2))
        .filter_map(|((path, _, format), blobs)| {
            let committed = blobs[0]?;
            let adds_nothing =
                |changed: &[u8]| format.change_adds_credential(committed, changed) == Some(false);
            let worktree = match read_regular_file(Path::new(path.as_str()), limit) {
                Ok(bytes) => adds_nothing(&bytes),
                Err(error) => error.kind() == std::io::ErrorKind::NotFound,
            };
            let index = blobs[1].is_some_and(adds_nothing);
            Some((*path, CredentialFreeContent { worktree, index }))
        })
        .collect()
}

/// The contents of each of `count` objects `git cat-file --batch` printed,
/// in order: `None` for one that is not a blob. `None` overall when the
/// output does not hold exactly that many answers.
fn batch_blobs(mut output: &[u8], count: usize) -> Option<Vec<Option<&[u8]>>> {
    let mut blobs = Vec::with_capacity(count);
    while !output.is_empty() {
        let end = output.iter().position(|byte| *byte == b'\n')?;
        let header = std::str::from_utf8(&output[..end]).ok()?;
        output = &output[end + 1..];
        // `<object> missing` or `<object> ambiguous` echoes the name asked,
        // which may hold spaces.
        if header.ends_with(" missing") || header.ends_with(" ambiguous") {
            blobs.push(None);
            continue;
        }
        let mut words = header.split(' ');
        let (Some(_), Some(kind), Some(size), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return None;
        };
        let size = size.parse::<usize>().ok()?;
        let (content, rest) = output.split_at_checked(size)?;
        output = rest.strip_prefix(b"\n")?;
        blobs.push((kind == "blob").then_some(content));
    }
    (blobs.len() == count).then_some(blobs)
}
