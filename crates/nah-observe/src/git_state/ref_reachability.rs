use super::git_subprocess::RepositoryGit;
use super::{GIT_STATE_OUTPUT_MAX_BYTES, REFS_MAX_BYTES};
use crate::io_paths::dataless;
use crate::ref_deletion::{ListedRef, deleted_reflogs, deleted_refs};
use crate::roots::GitWait;
use nah_proto::observation::{MAX_GIT_STATE_ENTRIES, ObservationFailure, RefDeletion};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;

/// For each stash entry of the repository Git finds from `directory`,
/// newest first, whether a ref other than the stash, or `HEAD`, reaches its
/// commit; `None` when Git cannot tell, or when `tip`, the commit the stash
/// names, is not its newest entry: a drop would lose that tip too. Another
/// stash entry does not count: dropping it in the same call is possible.
pub(super) fn stash_reached(
    git: &RepositoryGit<'_>,
    directory: &str,
    tip: &str,
    wait: GitWait,
) -> Option<Vec<bool>> {
    let listed = match git.output(
        directory,
        &[
            "log",
            "--walk-reflogs",
            "--no-show-signature",
            "--format=%H",
            "refs/stash",
            "--",
        ],
        GIT_STATE_OUTPUT_MAX_BYTES,
        wait,
    ) {
        Ok((true, listed)) => String::from_utf8(listed).ok()?,
        _ => return None,
    };
    let entries = listed.lines().collect::<Vec<_>>();
    if entries.first() != Some(&tip) || entries.len() > MAX_GIT_STATE_ENTRIES {
        return None;
    }
    // The commits no other ref reaches: an entry among them would be lost.
    let mut args = vec!["rev-list"];
    args.extend(&entries);
    args.extend(["--not", "--exclude=refs/stash", "--all", "--"]);
    let unreached = match git.output(directory, &args, GIT_STATE_OUTPUT_MAX_BYTES, wait) {
        Ok((true, unreached)) => String::from_utf8(unreached).ok()?,
        _ => return None,
    };
    let unreached = unreached.lines().collect::<std::collections::BTreeSet<_>>();
    Some(
        entries
            .iter()
            .map(|entry| !unreached.contains(entry))
            .collect(),
    )
}

/// Whether, in the repository Git finds from `directory`, the refs that
/// `deletions` leave, with a detached `HEAD`, reach every commit and tag
/// object the deleted refs name or their reflogs record; `None` when Git or
/// Nah cannot tell. A deleted ref's own reflog goes with it, so what only
/// that reflog records is lost too, and no other reflog counts: Git expires
/// their entries, so they keep nothing for good. The stash counts by its
/// newest entry, as any other ref.
pub(super) fn deleted_refs_reached(
    git: &RepositoryGit<'_>,
    directory: &str,
    deletions: &[RefDeletion],
    wait: GitWait,
) -> Option<bool> {
    let succeeded =
        |args: &[&str], input: &[u8]| match git.run(directory, args, REFS_MAX_BYTES, wait, input) {
            Ok((code, output)) => Some((code, String::from_utf8(output).ok()?)),
            Err(_) => None,
        };
    let (Some(0), listing) = succeeded(
        &[
            "for-each-ref",
            "--format=%(objectname)%00%(objecttype)%00%(refname)%00%(symref)",
        ],
        &[],
    )?
    else {
        return None;
    };
    let mut listed = Vec::new();
    let mut tags = BTreeSet::new();
    for line in listing.lines() {
        let [oid, kind, name, symref] = line.split('\0').collect::<Vec<_>>()[..] else {
            return None;
        };
        if kind == "tag" {
            tags.insert(oid.to_owned());
        }
        listed.push(ListedRef {
            name: name.to_owned(),
            oid: oid.to_owned(),
            symref: (!symref.is_empty()).then(|| symref.to_owned()),
        });
    }
    // A symbolic HEAD keeps nothing its ref does not; a detached one keeps
    // its commit.
    let (head, detached) = match succeeded(&["symbolic-ref", "-q", "HEAD"], &[])? {
        (Some(0), head) => (Some(head.trim_end().to_owned()), None),
        (Some(1), _) => match succeeded(&["rev-parse", "--verify", "-q", "HEAD"], &[])? {
            (Some(0), oid) => (None, Some(oid.trim_end().to_owned())),
            _ => return None,
        },
        _ => return None,
    };
    let mut fetch_refspecs = BTreeMap::new();
    for deletion in deletions {
        let RefDeletion::Remote(remote) = deletion else {
            continue;
        };
        if remote.is_empty() || remote.contains(['\n', '\0']) {
            return None;
        }
        let key = format!("remote.{remote}.fetch");
        let refspecs = match succeeded(&["config", "--get-all", &key], &[])? {
            (Some(0), refspecs) => refspecs.lines().map(str::to_owned).collect(),
            (Some(1), _) => Vec::new(),
            _ => return None,
        };
        fetch_refspecs.insert(remote.clone(), refspecs);
    }
    let deleted = deleted_refs(&listed, head.as_deref(), deletions, &fetch_refspecs).ok()?;
    let kept = listed
        .iter()
        .filter(|listed| listed.symref.is_none() && !deleted.contains(&listed.name))
        .map(|listed| listed.oid.as_str())
        .chain(detached.as_deref())
        .collect::<BTreeSet<_>>();
    let mut logged = Vec::new();
    for name in deleted_reflogs(&listed, head.as_deref(), deletions, &fetch_refspecs).ok()? {
        logged.extend(reflog_objects(git, directory, &name, wait).ok()?);
    }
    let tips = listed
        .iter()
        .filter(|listed| deleted.contains(&listed.name))
        .map(|listed| listed.oid.as_str())
        .chain(logged.iter().map(String::as_str))
        .filter(|tip| !kept.contains(tip))
        .collect::<BTreeSet<_>>();
    // A tag object only the deleted ref names is lost with it.
    if tips.iter().any(|tip| tags.contains(*tip)) {
        return Some(false);
    }
    if tips.is_empty() {
        return Some(true);
    }
    let mut revisions = String::new();
    for tip in &tips {
        revisions.push_str(&format!("{tip}\n"));
    }
    for tip in &kept {
        revisions.push_str(&format!("^{tip}\n"));
    }
    match succeeded(
        &["rev-list", "--max-count=1", "--stdin"],
        revisions.as_bytes(),
    )? {
        (Some(0), unreached) => Some(unreached.is_empty()),
        _ => None,
    }
}

/// Every object the reflog of the ref `name` records, as an entry's old
/// value or its new one: Git keeps both reachable, and deleting the ref
/// deletes its reflog. Git's own listing shows only the new values, and an
/// expired entry leaves its old value only in the next one, so the reflog's
/// file is read. `Unavailable` where Git lists entries no file holds, as in
/// a repository that keeps its refs another way.
fn reflog_objects(
    git: &RepositoryGit<'_>,
    directory: &str,
    name: &str,
    wait: GitWait,
) -> Result<Vec<String>, ObservationFailure> {
    let (Some(0), path) = git.run(
        directory,
        &["rev-parse", "--git-path", &format!("logs/{name}")],
        GIT_STATE_OUTPUT_MAX_BYTES,
        wait,
        &[],
    )?
    else {
        return Err(ObservationFailure::Unavailable);
    };
    let path = String::from_utf8(path).map_err(|_| ObservationFailure::NonUnicode)?;
    let path = Path::new(directory).join(path.trim_end_matches('\n'));
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let (Some(0), listed) = git.run(
                directory,
                &["log", "--walk-reflogs", "--format=%H", name, "--"],
                GIT_STATE_OUTPUT_MAX_BYTES,
                wait,
                &[],
            )?
            else {
                return Err(ObservationFailure::Unavailable);
            };
            return if listed.is_empty() {
                Ok(Vec::new())
            } else {
                Err(ObservationFailure::Unavailable)
            };
        }
        Err(_) => return Err(ObservationFailure::Unavailable),
    };
    if dataless(&path, &metadata) || !metadata.is_file() {
        return Err(ObservationFailure::Unavailable);
    }
    let mut text = Vec::new();
    fs::File::open(&path)
        .and_then(|file| file.take(REFS_MAX_BYTES + 1).read_to_end(&mut text))
        .map_err(|_| ObservationFailure::Unavailable)?;
    if text.len() as u64 > REFS_MAX_BYTES {
        return Err(ObservationFailure::Unavailable);
    }
    let text = String::from_utf8_lossy(&text);
    let mut objects = Vec::new();
    // `<old> <new> <who> <when>\t<message>`.
    for entry in text.lines() {
        let mut fields = entry.split(' ');
        for _ in 0..2 {
            let oid = fields.next().unwrap_or_default();
            if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(ObservationFailure::Unavailable);
            }
            if oid.bytes().any(|byte| byte != b'0') {
                objects.push(oid.to_owned());
            }
        }
    }
    Ok(objects)
}

/// `reflog_objects` for a caller outside observation, which waits at most
/// `timeout` for Git.
pub fn git_reflog_objects(
    git: &Path,
    directory: &str,
    name: &str,
    timeout: std::time::Duration,
) -> Result<Vec<String>, ObservationFailure> {
    reflog_objects(
        &RepositoryGit::ordinary(git),
        directory,
        name,
        GitWait::per_spawn(timeout),
    )
}
