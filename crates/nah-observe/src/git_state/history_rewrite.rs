use super::GIT_STATE_OUTPUT_MAX_BYTES;
use super::git_subprocess::RepositoryGit;
use crate::roots::GitWait;
use nah_proto::observation::{GitHistoryObservation, ObservationFailure};
use std::fs;
use std::path::Path;

/// Whether Git records a move of `HEAD` in a reflog that keeps its old
/// commit. Each Git subprocess gets up to `timeout`.
pub fn git_moves_logged(
    git: &Path,
    directory: &str,
    timeout: std::time::Duration,
) -> Result<bool, ObservationFailure> {
    observe_git_history(
        &RepositoryGit::ordinary(git),
        directory,
        &[],
        GitWait::per_spawn(timeout),
    )
    .map(|history| history.moves_logged)
}

/// A history rewrite can rely on reflogs only if they keep replaced commits
/// for at least as long as Git's default expiry.
///
/// Git records a ref's move in its reflog when the reflog exists, and with
/// `core.logAllRefUpdates` on (the default where there is a work tree) it
/// creates the reflogs of `HEAD` and of every branch first. A rebase, an
/// amend and a reset all move `HEAD` from the commit they replace, except
/// where an unfinished rebase goes on: it moves `HEAD` from its last replayed
/// commit and the branch it returns to from the old tip, which is safe only
/// where every such reflog is created. A `gc.reflogExpire` setting, plain or
/// for a pattern of refs, other than one that never expires, may expire the
/// recorded entry sooner than Git's defaults, so it counts as unsafe too.
pub(super) fn observe_git_history(
    git: &RepositoryGit<'_>,
    directory: &str,
    head_targets: &[String],
    wait: GitWait,
) -> Result<GitHistoryObservation, ObservationFailure> {
    let settings = match git.run(
        directory,
        &[
            "config",
            "-z",
            "--get-regexp",
            r"^(core\.logallrefupdates|gc\..*reflogexpire(unreachable)?)$",
        ],
        GIT_STATE_OUTPUT_MAX_BYTES,
        wait,
        &[],
    )? {
        (Some(0), settings) => {
            String::from_utf8(settings).map_err(|_| ObservationFailure::NonUnicode)?
        }
        // No key matches.
        (Some(1), _) => String::new(),
        _ => return Err(ObservationFailure::Unavailable),
    };
    // Each entry is its name, then a newline and its value unless it has
    // none; the last value of a key wins.
    let mut creates = true;
    let mut expires = false;
    let mut dated = Vec::new();
    for entry in settings.split_terminator('\0') {
        let (name, value) = match entry.split_once('\n') {
            Some((name, value)) => (name, Some(value.to_ascii_lowercase())),
            None => (entry, None),
        };
        match (name, value.as_deref()) {
            ("core.logallrefupdates", value) => {
                creates = matches!(value, None | Some("true" | "yes" | "on" | "1" | "always"));
            }
            (_, Some("never" | "false")) => {}
            (_, None | Some("now" | "all")) => expires = true,
            (_, Some(value)) => dated.push(format!("--since={value}")),
        }
    }
    // A dated expiry keeps the entry a rewrite replaces, which no longer
    // reaches the ref's tip, as long as Git's default for such entries, 30
    // days, unless its cutoff is later. Git reads each date as it would the
    // setting, the default's last, in one run, so all share one clock; one
    // it cannot read is now.
    if !expires && !dated.is_empty() {
        dated.push("--since=30.days.ago".to_owned());
        let mut args = vec!["rev-parse"];
        args.extend(dated.iter().map(String::as_str));
        let (true, cutoffs) = git.output(directory, &args, GIT_STATE_OUTPUT_MAX_BYTES, wait)?
        else {
            return Err(ObservationFailure::Unavailable);
        };
        let cutoffs = String::from_utf8(cutoffs)
            .map_err(|_| ObservationFailure::NonUnicode)?
            .lines()
            .map(|line| {
                line.strip_prefix("--max-age=")
                    .and_then(|seconds| seconds.parse::<i64>().ok())
            })
            .collect::<Option<Vec<_>>>()
            .filter(|cutoffs| cutoffs.len() == dated.len())
            .ok_or(ObservationFailure::Unavailable)?;
        let (default, settings) = cutoffs.split_last().expect("the default is listed");
        expires = settings.iter().any(|cutoff| cutoff > default);
    }
    let moves_logged = if expires {
        false
    } else if creates {
        true
    } else {
        let (true, paths) = git.output(
            directory,
            &[
                "rev-parse",
                "--git-path",
                "rebase-merge",
                "--git-path",
                "rebase-apply",
            ],
            GIT_STATE_OUTPUT_MAX_BYTES,
            wait,
        )?
        else {
            return Err(ObservationFailure::Unavailable);
        };
        let paths = String::from_utf8(paths).map_err(|_| ObservationFailure::NonUnicode)?;
        let rebasing = paths
            .lines()
            .any(|path| fs::symlink_metadata(Path::new(directory).join(path)).is_ok());
        !rebasing
            && match git.run(
                directory,
                &["reflog", "exists", "HEAD"],
                GIT_STATE_OUTPUT_MAX_BYTES,
                wait,
                &[],
            )? {
                (Some(0), _) => true,
                (Some(1), _) => false,
                _ => return Err(ObservationFailure::Unavailable),
            }
    };
    let (true, backup) = git.output(
        directory,
        &[
            "for-each-ref",
            "--count=1",
            "--format=%(refname)",
            "refs/original/",
        ],
        GIT_STATE_OUTPUT_MAX_BYTES,
        wait,
    )?
    else {
        return Err(ObservationFailure::Unavailable);
    };
    let mut targets_holding_head = Vec::new();
    for target in head_targets {
        // A revision Git would read as an option, or cannot resolve to a
        // commit, holds nothing.
        if target.starts_with('-') {
            continue;
        }
        let (Some(0), commit) = git.run(
            directory,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{target}^{{commit}}"),
            ],
            GIT_STATE_OUTPUT_MAX_BYTES,
            wait,
            &[],
        )?
        else {
            continue;
        };
        let commit = String::from_utf8(commit).map_err(|_| ObservationFailure::NonUnicode)?;
        if let (Some(0), _) = git.run(
            directory,
            &["merge-base", "--is-ancestor", "HEAD", commit.trim()],
            GIT_STATE_OUTPUT_MAX_BYTES,
            wait,
            &[],
        )? {
            targets_holding_head.push(target.clone());
        }
    }
    Ok(GitHistoryObservation {
        moves_logged,
        creates_reflogs: moves_logged && creates,
        backups: !backup.is_empty(),
        targets_holding_head,
    })
}
