use super::git_subprocess::RepositoryGit;
use super::working_copies::unproven_by_index;
use super::{GIT_STATE_OUTPUT_MAX_BYTES, GitRun};
use crate::io_paths::{absolute_from_path, canonical_absolute, dataless, host_platform};
use crate::roots::GitWait;
use nah_proto::ctx::AbsolutePath;
use nah_proto::observation::{GitCleanIgnored, ObservationFailure, Observed, PathKind};
use std::fs;
use std::path::{Path, PathBuf};

/// An ignored build-output directory counts as rebuildable only if Git
/// ignores the exact canonical path inside this work tree.
pub(super) fn rebuildable_ignored_directory(
    git: &RepositoryGit<'_>,
    top_level: &str,
    path: &str,
    wait: GitWait,
) -> bool {
    rebuildable_directory_candidate(top_level, path)
        && matches!(
            git.run(
                top_level,
                &["check-ignore", "-q", "--", path],
                GIT_STATE_OUTPUT_MAX_BYTES,
                wait,
                &[]
            ),
            Ok((Some(0), _))
        )
}

/// Host prerequisites for the ignored rebuildable directory proof.
pub(super) fn rebuildable_directory_candidate(top_level: &str, path: &str) -> bool {
    let platform = crate::io_paths::host_platform();
    let target = Path::new(path);
    nah_proto::labels::build_output::rebuildable_delete_directory(path, platform)
        && target.starts_with(top_level)
        && path != top_level
        && fs::symlink_metadata(target).is_ok_and(|meta| meta.is_dir() && !dataless(target, &meta))
        && canonical_absolute(target).is_ok_and(|canonical| canonical.as_str() == path)
}

/// Git's collapsed untracked or ignored directory listing. `full_name`
/// reports paths from the worktree root rather than the command's directory.
pub(super) fn untracked_listing_args(ignored: bool, full_name: bool) -> Vec<&'static str> {
    let mut args = vec![
        "ls-files",
        "-z",
        "--others",
        "--directory",
        "--no-empty-directory",
    ];
    if full_name {
        args.push("--full-name");
    }
    if ignored {
        args.push("--ignored");
    }
    args.push("--exclude-standard");
    args
}

/// Whether a Git clean selection can lose an untracked entry. Ignored build
/// output is expendable only if the directory contains no nested repository;
/// the search for one takes a directory `listings` holds rather than read it.
pub(super) fn clean_loses_untracked(
    run: &GitRun<'_>,
    run_in: &str,
    kind: GitCleanIgnored,
    exempt_build_output: bool,
    searches: &mut crate::nested_repository::NestedSearches,
    listings: &crate::ignored_entries::Listings,
) -> Result<bool, ObservationFailure> {
    // A folder none of whose contents are tracked is one entry; an
    // empty one holds nothing to lose.
    let listed = |ignored| {
        let listing = untracked_listing_args(ignored, false);
        match run(&listing, GIT_STATE_OUTPUT_MAX_BYTES)? {
            (Some(0), listed) => Ok(listed
                .split(|byte| *byte == 0)
                .filter(|entry| !entry.is_empty())
                .map(|entry| String::from_utf8_lossy(entry).into_owned())
                .collect::<Vec<_>>()),
            _ => Err(ObservationFailure::Unavailable),
        }
    };
    // Among ignored entries a folder named as build output is
    // expendable, as what its tool makes again, unless it holds a
    // repository, which a twice-forced clean removes. Any other folder
    // ignored as a whole hides what it holds, and an ignored file may
    // be local state.
    let mut expendable = |entry: &String| {
        exempt_build_output
            && entry.strip_suffix('/').is_some_and(|folder| {
                nah_proto::labels::build_output_directory(folder)
                    && crate::nested_repository::repository_below(
                        Path::new(run_in).join(folder),
                        &mut crate::descendants::DescendantBudget::default(),
                        None,
                        searches,
                        listings,
                    ) == Some(false)
            })
    };
    let untracked = || listed(false);
    let ignored = || listed(true);
    match kind {
        GitCleanIgnored::No => untracked().map(|entries| !entries.is_empty()),
        GitCleanIgnored::Only => ignored().map(|entries| !entries.iter().all(&mut expendable)),
        GitCleanIgnored::Also => untracked()
            .and_then(|entries| Ok(!entries.is_empty() || !ignored()?.iter().all(&mut expendable))),
    }
}

/// Resolve the file whose patterns can change an ordinary clean's reach.
pub(super) fn clean_excludes_file(
    git: &RepositoryGit<'_>,
    top: &AbsolutePath,
    wait: GitWait,
) -> Option<AbsolutePath> {
    let (exit, bytes) = git
        .run(
            top.as_str(),
            &["config", "--null", "--path", "--get", "core.excludesFile"],
            GIT_STATE_OUTPUT_MAX_BYTES,
            wait,
            &[],
        )
        .ok()?;
    let path = match exit {
        Some(0) => PathBuf::from(std::str::from_utf8(&bytes).ok()?.strip_suffix('\0')?),
        Some(1) => std::env::var_os("XDG_CONFIG_HOME")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::home_dir().map(|home| home.join(".config")))?
            .join("git/ignore"),
        _ => return None,
    };
    match crate::path_facts::observe_path(top, path.to_str()?) {
        Observed::Ok { value } => value.realpath().cloned(),
        _ => None,
    }
}

/// A stash can restore a tracked ignore file or remove an untracked one.
/// Prove that neither happens and that the other ignore sources are outside
/// the files the stash changes.
fn stash_keeps_ignore_rules(git: &RepositoryGit<'_>, top: &str, wait: GitWait) -> bool {
    let limit = ["--", ":(top,glob,icase)**/.gitignore"];
    let run = |words: &[&str]| git.run(top, words, GIT_STATE_OUTPUT_MAX_BYTES, wait, &[]);
    for words in [
        &["diff-index", "--cached", "--quiet", "HEAD"][..],
        &["diff-files", "--quiet", "--no-ext-diff", "--no-textconv"],
        &["ls-files", "--others", "--exclude-standard", "-z"],
    ] {
        let args = words.iter().copied().chain(limit).collect::<Vec<_>>();
        if !matches!(run(&args), Ok((Some(0), output)) if output.is_empty()) {
            return false;
        }
    }
    if !unproven_by_index(git, top, top, &[], &limit, wait).is_ok_and(|paths| paths.is_empty()) {
        return false;
    }

    let Ok(cwd) = absolute_from_path(Path::new(top)) else {
        return false;
    };
    let observes = |path: &str, external: bool| {
        matches!(crate::path_facts::observe_path(&cwd, path),
            Observed::Ok { value }
                if matches!(value.kind(), PathKind::File | PathKind::Missing)
                    && value.realpath() == Some(value.resolved())
                    && (!external || !nah_proto::labels::lexically_contains(
                        top, value.resolved().as_str(), host_platform(),
                    ))
        )
    };
    let Ok((Some(0), local)) = run(&[
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "info/exclude",
        "--git-path",
        "config",
        "--git-path",
        "config.worktree",
    ]) else {
        return false;
    };
    if !std::str::from_utf8(&local).ok().is_some_and(|local| {
        local.lines().count() == 3 && local.lines().all(|path| observes(path, false))
    }) {
        return false;
    }
    let outside =
        |path: &Path| path.is_absolute() && path.to_str().is_some_and(|path| observes(path, true));
    #[cfg(test)]
    let (home, config_dir) = {
        let home = crate::tests::support::git_config_home();
        (Some(home.clone()), Some(home))
    };
    #[cfg(not(test))]
    let (home, config_dir) = {
        let home = std::env::home_dir();
        let config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|home| home.join(".config")));
        (home, config_dir)
    };
    // The stash can restore configuration kept in a home-directory
    // checkout just as it can restore a tracked .gitignore.
    if [
        home.as_ref().map(|home| home.join(".gitconfig")),
        config_dir.as_ref().map(|dir| dir.join("git/config")),
        std::env::var_os("GIT_CONFIG_GLOBAL").map(PathBuf::from),
        std::env::var_os("GIT_CONFIG_SYSTEM").map(PathBuf::from),
    ]
    .into_iter()
    .flatten()
    .any(|path| !outside(&path))
    {
        return false;
    }
    let global = match run(&["config", "--null", "--path", "--get", "core.excludesFile"]) {
        Ok((Some(0), path)) => std::str::from_utf8(&path)
            .ok()
            .and_then(|path| path.strip_suffix('\0'))
            .map(PathBuf::from),
        Ok((Some(1), _)) => config_dir.map(|directory| directory.join("git/ignore")),
        _ => None,
    };
    global.as_deref().is_some_and(outside)
}

pub(super) fn stash_clean_reaches_ignored(
    run: &GitRun<'_>,
    git: &RepositoryGit<'_>,
    top: &str,
    wait: GitWait,
) -> Result<bool, ObservationFailure> {
    // A directory entry can hide an ignored file below an untracked
    // directory whose own .gitignore will be saved.
    let (Some(0), ignored) = run(
        &[
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "-z",
        ],
        GIT_STATE_OUTPUT_MAX_BYTES,
    )?
    else {
        return Err(ObservationFailure::Unavailable);
    };
    Ok(!ignored.is_empty() && !stash_keeps_ignore_rules(git, top, wait))
}
