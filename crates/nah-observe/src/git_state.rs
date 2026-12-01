//! Observes what a Git repository holds that is in no commit.
//!
//! The reader binds every plumbing command to the query's repository
//! selection. Bare repositories have no worktree top level and are not
//! answered here; cross-command transitions inspect the selected hook directory.

mod checkout_switch;
mod clean_untracked;
mod delete_batch;
mod filter_drivers;
mod git_subprocess;
mod history_rewrite;
mod linked_worktree;
mod ref_reachability;
mod repository_probe;
mod restore;
mod working_copies;

use self::checkout_switch::switch_targets;
use self::clean_untracked::{
    clean_excludes_file, clean_loses_untracked, rebuildable_ignored_directory,
    stash_clean_reaches_ignored,
};
pub(crate) use self::delete_batch::observe_delete_batches;
pub use self::filter_drivers::git_filter_drivers_disabled;
pub(crate) use self::filter_drivers::{filter_driver_options, filter_drivers_disabled};
#[cfg(all(test, unix))]
pub(crate) use self::git_subprocess::simulated;
pub(crate) use self::git_subprocess::{
    RepositoryGit, command_exit_and_output, git_exit_and_output,
    ordinary_repository_environment_redirected, repository_environment_unbound,
    resolve_git_repository,
};
pub use self::history_rewrite::git_moves_logged;
use self::history_rewrite::observe_git_history;
pub use self::ref_reachability::git_reflog_objects;
use self::ref_reachability::{deleted_refs_reached, stash_reached};
pub(crate) use self::repository_probe::RepositoryProbe;
pub use self::restore::spelled_as_listed;
use self::restore::{
    restore_pathspecs_spelled_as_listed, restores_nothing, unmerged_listing_selects_conflicts,
};
pub use self::working_copies::git_unproven_by_index;
use crate::roots::GitWait;
use nah_proto::ctx::AbsolutePath;
use nah_proto::observation::{
    GitCleanIgnored, GitReadRepository, GitRestoreSource, GitStateObservation, ObservationFailure,
    Observed, PathKind, RefDeletion,
};
use std::path::Path;

/// Default Git state output limit in bytes.
const GIT_STATE_OUTPUT_MAX_BYTES: u64 = 1024 * 1024;

/// Most bytes of the index listing read, which names every tracked file.
const INDEX_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// Git's options that set how it reads every pathspec.
const PATHSPEC_OPTIONS: [&str; 5] = [
    "--literal-pathspecs",
    "--no-literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
];

/// Most bytes of a ref listing read.
const REFS_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// Object lookups with and without replacements agree when no replacement
/// ref exists, including in packed refs or reftables.
fn require_no_replace_refs(
    git: &RepositoryGit<'_>,
    directory: &str,
    wait: GitWait,
) -> Result<(), ObservationFailure> {
    let (code, output) = git.run(
        directory,
        &[
            "for-each-ref",
            "--count=1",
            "--format=%(refname)",
            "refs/replace/",
        ],
        4096,
        wait,
        &[],
    )?;
    if code == Some(0) && output.is_empty() {
        Ok(())
    } else {
        Err(ObservationFailure::Unavailable)
    }
}

/// The most bytes of Git's diagnostics searched for a refused fetch.
#[cfg(target_os = "macos")]
const DIAGNOSTICS_MAX_BYTES: u64 = 1 << 16;

/// Runs Git with the observation's options, in its directory, on its
/// pathspecs, reading at most the bytes given: its exit code and output.
type GitRun<'a> = dyn Fn(&[&str], u64) -> Result<(Option<i32>, Vec<u8>), ObservationFailure> + 'a;

fn existing_output_path(directory: &str, pathspecs: &[String]) -> Option<AbsolutePath> {
    let [pathspec] = pathspecs else {
        return None;
    };
    let path = pathspec.strip_prefix(":(literal,icase)")?;
    let cwd = crate::io_paths::absolute_from_path(Path::new(directory)).ok()?;
    let Observed::Ok { value } = crate::path_facts::observe_path(&cwd, path) else {
        return None;
    };
    if value.kind() != PathKind::File {
        return None;
    }
    value.realpath().cloned()
}

/// Git invocation queries must bind inherited selectors. Ordinary filesystem
/// delete queries instead inspect the repository owning the path, without
/// the Git invocation's namespace or discovery policy.
fn git_state_environment_unbound(
    repository: &GitReadRepository,
    filesystem_delete: bool,
    requires_no_replace_refs: bool,
) -> bool {
    if filesystem_delete {
        !repository.is_default()
            || requires_no_replace_refs
            || ordinary_repository_environment_redirected()
    } else {
        repository_environment_unbound(repository)
            || !requires_no_replace_refs && std::env::var_os("GIT_NO_REPLACE_OBJECTS").is_some()
    }
}

/// The state of the repository Git finds from `directory` that decides
/// whether a discard loses anything: whether the stash holds an entry, with
/// `restores`, whether a copy from that source would change nothing it
/// reaches (`restores_nothing`), and with `untracked`, whether Git lists an
/// untracked entry of that kind. It also says which stash entries another
/// ref reaches, whether the refs left after `deleted_refs` keep what those
/// reach, and with `inspect_history`, whether a rewrite of its history
/// leaves the commits it replaces in reach, and which of `head_targets`
/// already reach `HEAD`'s commit. With `pathspecs`, only what they match
/// counts, as Git reads them in `directory` by the pathspec mode options
/// `pathspec_options`; without, the whole tree.
///
/// Every answer comes from Git's plumbing (`ls-files`, `check-attr`,
/// `diff-index`), whose output no presentation setting changes, with the
/// settings that could narrow it turned off, and from the working copies'
/// own bytes, which `hash-object --no-filters` compares with the index:
/// never the metadata Git's own comparison trusts.
///
/// The observer forwards only the bound location selectors, not the caller's
/// arbitrary Git environment. A Git invocation with an inherited selector
/// not bound by its query is unavailable; filesystem deletes inspect ordinary
/// path ownership independently of invocation-specific Git modes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn observe_git_state(
    last_probe: &mut Option<RepositoryProbe>,
    directory: &str,
    repository: &GitReadRepository,
    filesystem_delete: bool,
    requires_no_replace_refs: bool,
    pathspecs: &[String],
    pathspec_options: &[String],
    restores: Option<&GitRestoreSource>,
    untracked: Option<GitCleanIgnored>,
    inspect_history: bool,
    head_targets: &[String],
    deleted_refs: &[RefDeletion],
    revisions: &[String],
    git: &Path,
    wait: GitWait,
) -> Observed<GitStateObservation> {
    let unavailable = |error| Observed::Error { error };
    // Git runs with these before its command, where any other word could
    // change what it runs.
    if git_state_environment_unbound(repository, filesystem_delete, requires_no_replace_refs)
        || !pathspec_options
            .iter()
            .all(|option| PATHSPEC_OPTIONS.contains(&option.as_str()))
    {
        return unavailable(ObservationFailure::Unavailable);
    }
    let repository = match resolve_git_repository(repository, git, wait) {
        Ok(repository) => repository,
        Err(error) => return unavailable(error),
    };
    let linked_head = GitRestoreSource::Tree("HEAD".into());
    let (repository, restores) =
        if let Some(GitRestoreSource::LinkedWorktree { owner_directory }) = restores {
            match linked_worktree::linked_worktree_repository(
                &RepositoryGit::new(git, repository),
                owner_directory,
                directory,
                wait,
            ) {
                Ok(repository) => (repository, Some(&linked_head)),
                Err(error) => return unavailable(error),
            }
        } else {
            (repository, restores)
        };
    let selected = !repository.is_default();
    let mut git = RepositoryGit::new(git, repository);
    if requires_no_replace_refs && let Err(error) = require_no_replace_refs(&git, directory, wait) {
        return unavailable(error);
    }
    let prior_output = if restores == Some(&GitRestoreSource::InvocationOutput) {
        let Some(path) = existing_output_path(directory, pathspecs) else {
            return unavailable(ObservationFailure::Unavailable);
        };
        Some(path)
    } else {
        None
    };
    // A folder that holds a deleted path may be gone, or never was. With
    // only absolute pathspecs, which mean the same paths from any folder
    // whatever magic they carry, Git finds the same repository from the
    // nearest folder above it that exists.
    let directory = match pathspecs {
        [_, ..]
            if !selected
                && pathspecs.iter().all(|pathspec| {
                    let path = match pathspec.strip_prefix(":(") {
                        Some(magic) => magic.split_once(')').map_or("", |(_, path)| path),
                        None => pathspec,
                    };
                    Path::new(path).is_absolute()
                }) =>
        {
            match Path::new(directory)
                .ancestors()
                .find(|folder| folder.is_dir())
                .and_then(Path::to_str)
            {
                Some(folder) => folder,
                None => return unavailable(ObservationFailure::Unavailable),
            }
        }
        _ => directory,
    };
    let probe = match RepositoryProbe::read(last_probe, &git, directory, wait) {
        Ok(probe) => probe,
        Err(error) => return unavailable(error),
    };
    let Some((top_level, stash_tip, selected_git_dir)) = probe.worktree_and_stash_tip() else {
        return unavailable(ObservationFailure::Unavailable);
    };
    // When Git's config supplies an implicit work tree different from cwd,
    // the model's absolute pathspecs need not denote the actual selection.
    if git.repository.git_dir.is_some()
        && git.repository.work_tree.is_none()
        && !pathspecs.is_empty()
        && crate::io_paths::canonical_absolute(Path::new(directory))
            .ok()
            .as_ref()
            != Some(&top_level)
    {
        return unavailable(ObservationFailure::Unavailable);
    }
    // Pin the selected metadata and work tree before any plumbing changes
    // directories. A query from the top must not rediscover another repo.
    if let Some(git_dir) = selected_git_dir {
        git.repository.git_dir = Some(git_dir);
        git.repository.work_tree = Some(top_level.as_str().to_owned());
    }
    let git = &git;
    if prior_output.is_some_and(|path| !restore::overlaps(top_level.as_str(), path.as_str())) {
        return unavailable(ObservationFailure::Unavailable);
    }
    // Comparing a tracked file whose metadata changed reads its contents,
    // which runs the filter drivers the repository's configuration names.
    let filters = match filter_drivers_disabled(git, directory, wait) {
        Ok(filters) => filters,
        Err(error) => return unavailable(error),
    };
    // `--no-optional-locks` keeps Git from writing a refreshed index.
    // `diff.relative` would narrow a diff to the folder it runs in.
    let mut global = vec!["--no-optional-locks", "-c", "diff.relative=false"];
    global.extend(filters.iter().map(String::as_str));
    global.extend(pathspec_options.iter().map(String::as_str));
    let limit = std::iter::once("--")
        .chain(pathspecs.iter().map(String::as_str))
        .collect::<Vec<_>>();
    // Pathspecs are read where the discard runs; the whole tree is listed
    // from its top level.
    let run_in = if pathspecs.is_empty() {
        top_level.as_str()
    } else {
        directory
    };
    let run = |words: &[&str], max_bytes| {
        let mut args = global.clone();
        args.extend(words);
        args.extend(&limit);
        git.run(run_in, &args, max_bytes, wait, &[])
    };
    let after_stash_clean = untracked == Some(GitCleanIgnored::Only)
        && matches!(
            restores,
            Some(GitRestoreSource::StashContents {
                include_untracked: true,
                ..
            })
        );
    let mut state = GitStateObservation::new(top_level.clone(), stash_tip.is_some());
    let mut restore_error = None;
    let no_index_entries = if let Some(restores) = restores {
        // Name index entries from the top level, as hash-object reads them
        // wherever it runs. The ignored-directory and unmerged-path proofs
        // use this same listing.
        let listed = match run(
            &["ls-files", "--full-name", "-v", "-s", "-z"],
            INDEX_MAX_BYTES,
        ) {
            Ok((Some(0), listed)) => listed,
            Ok(_) => return unavailable(ObservationFailure::Unavailable),
            Err(error) => return unavailable(error),
        };
        state = state.with_index_has_entries(!listed.is_empty());
        let nothing = match restores {
            GitRestoreSource::CleanHead { .. }
            | GitRestoreSource::StashContents { .. }
            | GitRestoreSource::IndexAfterPatch { .. }
                if !worktree_transition_observable(
                    git,
                    top_level.as_str(),
                    restores,
                    untracked,
                    wait,
                ) =>
            {
                Ok(false)
            }
            GitRestoreSource::UnmergedListing {
                relative,
                spaces,
                may_name_tree,
            } if pathspecs.is_empty() => unmerged_listing_selects_conflicts(
                &listed,
                directory,
                top_level.as_str(),
                *relative,
                *spaces,
                *may_name_tree,
            ),
            GitRestoreSource::UnmergedListing { .. } => Ok(false),
            _ => restores_nothing(
                &listed,
                &run,
                &global,
                restores,
                git,
                run_in,
                top_level.as_str(),
                wait,
                after_stash_clean,
            ),
        };
        match nothing {
            Ok(false) if matches!(restores, GitRestoreSource::UnmergedListing { .. }) => {
                return unavailable(ObservationFailure::Unavailable);
            }
            Ok(nothing) => state = state.with_restores_nothing(nothing),
            Err(error) => restore_error = Some(error),
        }
        listed.is_empty()
    } else {
        false
    };
    if restores.is_some()
        && !restore_pathspecs_spelled_as_listed(pathspecs, Path::new(top_level.as_str()))
    {
        state = state.with_restores_nothing(false);
    }
    // Git can establish that it ignores a directory with no index entries
    // even before the first commit. Keep a comparison with HEAD unknown if
    // it failed, while preserving any difference an existing HEAD showed.
    if no_index_entries
        && state.restores_nothing() != Some(false)
        && untracked == Some(GitCleanIgnored::Also)
        && let [pathspec] = pathspecs
        && let Some(path) = pathspec.strip_prefix(":(literal,icase)")
        && rebuildable_ignored_directory(git, top_level.as_str(), path, wait)
    {
        state = state.with_ignored_untracked_directory();
    } else if let Some(error) = restore_error {
        return unavailable(error);
    }
    if let Some(kind) = untracked {
        let exempt_build_output = !matches!(
            restores,
            Some(GitRestoreSource::CleanHead { .. } | GitRestoreSource::StashContents { .. })
        );
        let loses = if after_stash_clean && state.restores_nothing() == Some(true) {
            stash_clean_reaches_ignored(&run, git, top_level.as_str(), wait)
        } else {
            clean_loses_untracked(
                &run,
                run_in,
                kind,
                exempt_build_output,
                &mut Default::default(),
                &Default::default(),
            )
        };
        state = match loses {
            Ok(loses) => state.with_untracked(loses),
            Err(error) => return unavailable(error),
        };
        if restores.is_none()
            && state.untracked() == Some(false)
            && kind != GitCleanIgnored::Also
            && let Some(path) = clean_excludes_file(git, &top_level, wait)
        {
            state = state.with_clean_excludes_file(path);
        }
    }
    if let Some(tip) = &stash_tip
        && let Some(reached) = stash_reached(git, directory, tip, wait)
    {
        match state.with_stash_reached(reached) {
            Ok(read) => state = read,
            Err(_) => return unavailable(ObservationFailure::Unavailable),
        }
    }
    if inspect_history {
        match observe_git_history(git, directory, head_targets, wait) {
            Ok(history) => state = state.with_history(history),
            Err(error) => return unavailable(error),
        }
    }
    if !deleted_refs.is_empty()
        && let Some(reached) = deleted_refs_reached(git, directory, deleted_refs, wait)
    {
        state = state.with_deleted_refs_reached(reached);
    }
    if !revisions.is_empty() {
        match switch_targets(git, directory, revisions, wait) {
            Ok(targets) => state = state.with_switch_targets(targets),
            Err(error) => return unavailable(error),
        }
    }
    Observed::Ok { value: state }
}

/// The transition model describes Git's ordinary writes. An executable hook
/// or configuration that changes what Git runs or stores defeats that proof.
fn worktree_transition_observable(
    git: &RepositoryGit<'_>,
    top: &str,
    source: &GitRestoreSource,
    untracked: Option<GitCleanIgnored>,
    wait: GitWait,
) -> bool {
    let plain_less = ["LESS", "LESSOPEN", "LESSCLOSE"]
        .iter()
        .all(|name| std::env::var_os(name).is_none_or(|value| value.is_empty()));
    if std::env::vars_os().any(|(name, value)| {
        let name = name.to_string_lossy();
        name.starts_with("GIT_")
            && !nah_proto::effinterp_proto::GIT_REPOSITORY_ENVIRONMENT.contains(&name.as_ref())
            && !matches!(
                name.as_ref(),
                "GIT_CONFIG_GLOBAL"
                    | "GIT_CONFIG_SYSTEM"
                    | "GIT_CONFIG_NOSYSTEM"
                    | "GIT_TERMINAL_PROMPT"
            )
            && !(name == "GIT_PAGER"
                && (value.is_empty() || value == "cat" || value == "less" && plain_less))
    }) {
        return false;
    }
    let Ok((Some(0), options)) = git.run(
        top,
        &["config", "--null", "--list"],
        GIT_STATE_OUTPUT_MAX_BYTES,
        wait,
        &[],
    ) else {
        return false;
    };
    let Ok(options) = std::str::from_utf8(&options) else {
        return false;
    };
    if options.split_terminator('\0').any(|setting| {
        let (key, value) = setting.split_once('\n').unwrap_or((setting, ""));
        let key = key.to_ascii_lowercase();
        key.starts_with("filter.")
            || matches!(source, GitRestoreSource::IndexAfterPatch { .. })
                && (key.starts_with("diff.") || key.starts_with("color."))
            || matches!(key.as_str(), "core.fsmonitor" | "core.sparsecheckout")
                && !matches!(value, "false" | "0")
            || matches!(
                key.as_str(),
                "core.sshcommand"
                    | "core.gitproxy"
                    | "pull.autostash"
                    | "pull.squash"
                    | "merge.autostash"
                    | "fetch.recursesubmodules"
                    | "submodule.recurse"
            )
            || key.starts_with("url.")
            || key.starts_with("branch.") && key.ends_with(".mergeoptions")
            || untracked == Some(GitCleanIgnored::Only)
                && matches!(
                    source,
                    GitRestoreSource::StashContents {
                        include_untracked: true,
                        ..
                    }
                )
                && (key.starts_with("include.") || key.starts_with("includeif."))
            || matches!(
                source,
                GitRestoreSource::StashContents { fetches: true, .. }
            ) && key.starts_with("remote.")
                && key.ends_with(".fetch")
                && value
                    .split_once(':')
                    .is_some_and(|(_, dest)| !dest.is_empty() && !dest.starts_with("refs/remotes/"))
            || key.starts_with("remote.")
                && (key.ends_with(".vcs")
                    || key.ends_with(".uploadpack")
                    || key.ends_with(".url")
                        && (value.contains("::")
                            || value.split_once("://").is_some_and(|(scheme, _)| {
                                !matches!(scheme, "file" | "git" | "ssh" | "http" | "https")
                            })))
    }) {
        return false;
    }
    let hooks = match crate::git_hooks::selected_hook_directory(top, git, wait) {
        Ok(hooks) => hooks,
        Err(ObservationFailure::NotFound) => return true,
        Err(_) => return false,
    };
    [
        "post-checkout",
        "post-merge",
        "reference-transaction",
        "pre-auto-gc",
        "post-index-change",
    ]
    .iter()
    .all(|hook| {
        std::fs::symlink_metadata(Path::new(hooks.as_str()).join(hook))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    })
}
