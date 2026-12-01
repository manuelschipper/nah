//! Which files the staging Git content selections of one request take that
//! the `HEAD` commit of their repository already holds
//! (`ObservationQuery::CommittedFiles`). Git is asked for the object at
//! `HEAD:<path>` of each file, never for its bytes.

use crate::git_read::git_read_output;
use crate::git_state::resolve_git_repository;
use crate::io_paths::canonical_absolute;
use crate::roots::GitWait;
use nah_proto::ctx::AbsolutePath;
use nah_proto::observation::{
    GitReadKind, GitReadRepository, ObservationFact, ObservationQuery, ObservationValue, Observed,
};
use std::collections::BTreeSet;
use std::path::Path;

/// The files each answered staging selection in `facts` takes that are a
/// file in every selecting repository's `HEAD` commit. A repository Git cannot name, an
/// unborn `HEAD` or a path Git cannot be asked about leaves its files out.
pub(crate) fn committed_staged_files(
    facts: &[ObservationFact],
    git: &Path,
    wait: impl Fn() -> GitWait,
) -> BTreeSet<AbsolutePath> {
    let mut committed = BTreeSet::new();
    let mut not_committed = BTreeSet::new();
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
        committed.extend(held.iter().map(|path| (*path).clone()));
        // The fact is keyed only by path. If any selection of that path
        // uses a repository whose HEAD does not hold it, it is not an excuse.
        not_committed.extend(paths.iter().filter(|path| !held.contains(path)).cloned());
    }
    committed.retain(|path| !not_committed.contains(path));
    committed
}

fn committed_in_head<'a>(
    repository: &GitReadRepository,
    directory: &str,
    paths: &'a [AbsolutePath],
    git: &Path,
    wait: &impl Fn() -> GitWait,
) -> Vec<&'a AbsolutePath> {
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
    asked
        .into_iter()
        .zip(answers)
        .filter(|(_, answer)| *answer == "blob")
        .map(|((path, _), _)| path)
        .collect()
}
