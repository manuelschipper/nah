use super::INDEX_MAX_BYTES;
use super::git_subprocess::RepositoryGit;
use crate::io_paths::dataless;
use crate::roots::GitWait;
use nah_proto::observation::ObservationFailure;
use std::fs;
use std::path::Path;

/// A file's symlink and executable modes, index object, and path below the work tree.
pub(super) type WorkingCopyEntry = (bool, bool, String, String);

/// Whether each of `entries` (a symlink, an executable, its index object,
/// its path below `directory`) has a working copy of its own kind and mode
/// whose bytes Git hashes, unfiltered, to that object. The bytes decide, not
/// the metadata Git's own comparison trusts, which a racy timestamp leaves
/// matching over an edit.
pub(super) fn working_copies_match(
    entries: &[WorkingCopyEntry],
    global: &[&str],
    git: &RepositoryGit<'_>,
    directory: &str,
    wait: GitWait,
) -> Result<bool, ObservationFailure> {
    Ok(working_copy_groups_match(&[entries], global, git, directory, wait)?[0])
}

/// Compare independent restore selections, hashing ordinary files in one Git run.
pub(super) fn working_copy_groups_match(
    groups: &[&[WorkingCopyEntry]],
    global: &[&str],
    git: &RepositoryGit<'_>,
    directory: &str,
    wait: GitWait,
) -> Result<Vec<bool>, ObservationFailure> {
    let hash = |args: &[&str], input: &[u8]| {
        let mut words = global.to_vec();
        words.extend(args);
        match git.run(directory, &words, INDEX_MAX_BYTES, wait, input)? {
            (Some(0), output) => {
                String::from_utf8(output).map_err(|_| ObservationFailure::NonUnicode)
            }
            _ => Err(ObservationFailure::Unavailable),
        }
    };
    let mut results = vec![true; groups.len()];
    let mut input = Vec::new();
    let mut objects = Vec::new();
    for (group, entries) in groups.iter().enumerate() {
        let Some(files) = files_to_hash(entries, directory, &hash)? else {
            results[group] = false;
            continue;
        };
        for (path, object) in files {
            input.extend(path.bytes().chain([b'\n']));
            objects.push((group, object));
        }
    }
    if !objects.is_empty() {
        let hashed = hash(&["hash-object", "--no-filters", "--stdin-paths"], &input)?;
        let blobs = hashed.lines().collect::<Vec<_>>();
        if blobs.len() != objects.len() {
            return Ok(vec![false; groups.len()]);
        }
        for ((group, object), blob) in objects.into_iter().zip(blobs) {
            results[group] &= blob == object;
        }
    }
    Ok(results)
}

type GitHash<'a> = dyn Fn(&[&str], &[u8]) -> Result<String, ObservationFailure> + 'a;

/// Validate working-copy kinds and modes before hashing; links are hashed as link bytes.
fn files_to_hash<'a>(
    entries: &'a [WorkingCopyEntry],
    directory: &str,
    _hash: &GitHash<'_>,
) -> Result<Option<Vec<(&'a str, &'a str)>>, ObservationFailure> {
    let mut files = Vec::new();
    for (symlink, executable, object, path) in entries {
        // `--stdin-paths` unquotes a path that starts with a quote and drops
        // a trailing carriage return, so it could hash another file.
        if path.starts_with('"') || path.contains(['\n', '\r']) {
            return Ok(None);
        }
        let file = Path::new(directory).join(path);
        let Ok(metadata) = fs::symlink_metadata(&file) else {
            return Ok(None);
        };
        if dataless(&file, &metadata) {
            return Err(ObservationFailure::Unavailable);
        }
        if *symlink {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                let target = match fs::read_link(&file) {
                    Ok(target) if metadata.is_symlink() => target,
                    _ => return Ok(None),
                };
                let hashed = _hash(&["hash-object", "--stdin"], target.as_os_str().as_bytes())?;
                if hashed.trim_end() != object {
                    return Ok(None);
                }
                continue;
            }
            #[cfg(not(unix))]
            return Ok(None);
        }
        #[cfg(unix)]
        let mode_matches = {
            use std::os::unix::fs::PermissionsExt;
            (metadata.permissions().mode() & 0o111 != 0) == *executable
        };
        #[cfg(not(unix))]
        let mode_matches = !executable;
        if !metadata.is_file() || !mode_matches {
            return Ok(None);
        }
        files.push((path.as_str(), object.as_str()));
    }
    Ok(Some(files))
}

/// The tracked files `limit` names, as Git reads it in `directory` and by
/// path relative to it, whose working-tree entry their index entry does not
/// prove: one with conflict stages or the mode of no file or link, one whose
/// kind or executable bit on disk differs from its mode, and one whose bytes
/// `git hash-object --no-filters` does not hash to its blob. Status compares
/// metadata, so a timestamp-keeping edit, an assume-unchanged or
/// skip-worktree entry, or a filter can leave such a file clean to it. A
/// missing file holds nothing to prove.
pub(super) fn unproven_by_index(
    git: &RepositoryGit<'_>,
    directory: &str,
    top_level: &str,
    pathspec_options: &[String],
    limit: &[&str],
    wait: GitWait,
) -> Result<Vec<String>, ObservationFailure> {
    // Paths are listed, read and hashed from the work tree's top level, as
    // `hash-object` reads them wherever it runs.
    let mut listing = pathspec_options
        .iter()
        .map(String::as_str)
        .chain(["ls-files", "-s", "-z", "--full-name"])
        .collect::<Vec<_>>();
    listing.extend(limit);
    let (true, listed) = git.output(directory, &listing, INDEX_MAX_BYTES, wait)? else {
        return Err(ObservationFailure::Unavailable);
    };
    let mut stages = std::collections::BTreeMap::<&str, Vec<(&str, &str, &str)>>::new();
    for entry in listed
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let entry = std::str::from_utf8(entry).map_err(|_| ObservationFailure::NonUnicode)?;
        let Some((fields, path)) = entry.split_once('\t') else {
            return Err(ObservationFailure::Unavailable);
        };
        let [mode, oid, stage] = fields.split(' ').collect::<Vec<_>>()[..] else {
            return Err(ObservationFailure::Unavailable);
        };
        stages.entry(path).or_default().push((mode, oid, stage));
    }
    let mut unproven = Vec::new();
    let mut hashed = Vec::new();
    for (path, entries) in stages {
        let [(mode, oid, "0")] = entries[..] else {
            unproven.push(path.to_owned());
            continue;
        };
        let file = Path::new(top_level).join(path);
        let metadata = match fs::symlink_metadata(&file) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                unproven.push(path.to_owned());
                continue;
            }
            Ok(metadata) if dataless(&file, &metadata) => {
                unproven.push(path.to_owned());
                continue;
            }
            Ok(metadata) => metadata,
        };
        match mode {
            "120000" if metadata.file_type().is_symlink() => {
                let target = fs::read_link(&file).map_err(|_| ObservationFailure::Unavailable)?;
                let target = target.to_str().ok_or(ObservationFailure::NonUnicode)?;
                let (Some(0), blob) = git.run(
                    top_level,
                    &["hash-object", "--no-filters", "--stdin"],
                    1024,
                    wait,
                    target.as_bytes(),
                )?
                else {
                    return Err(ObservationFailure::Unavailable);
                };
                if blob.trim_ascii() != oid.as_bytes() {
                    unproven.push(path.to_owned());
                }
            }
            // `--stdin-paths` reads a line starting with a quote as a quoted
            // name and drops a carriage return, so such a path would hash
            // another file.
            "100644" | "100755"
                if metadata.is_file()
                    && executable(&metadata) == (mode == "100755")
                    && !path.starts_with('"')
                    && !path.contains(['\n', '\r']) =>
            {
                hashed.push((path, oid));
            }
            _ => unproven.push(path.to_owned()),
        }
    }
    if !hashed.is_empty() {
        let mut input = Vec::new();
        for (path, _) in &hashed {
            input.extend_from_slice(path.as_bytes());
            input.push(b'\n');
        }
        let (Some(0), blobs) = git.run(
            top_level,
            &["hash-object", "--no-filters", "--stdin-paths"],
            INDEX_MAX_BYTES,
            wait,
            &input,
        )?
        else {
            return Err(ObservationFailure::Unavailable);
        };
        let blobs = blobs.split(|byte| *byte == b'\n').collect::<Vec<_>>();
        if blobs.len() != hashed.len() + 1 {
            return Err(ObservationFailure::Unavailable);
        }
        for ((path, oid), blob) in hashed.into_iter().zip(blobs) {
            if blob != oid.as_bytes() {
                unproven.push(path.to_owned());
            }
        }
    }
    unproven.sort();
    Ok(unproven)
}

/// Whether the owner may run the file `metadata` describes, as Git's
/// `100755` mode records it.
#[cfg(unix)]
fn executable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn executable(_: &fs::Metadata) -> bool {
    false
}

/// `unproven_by_index` run at the work tree's top level `directory`, for a
/// caller outside observation, which waits at most `timeout` for Git.
pub fn git_unproven_by_index(
    git: &Path,
    directory: &str,
    limit: &[&str],
    timeout: std::time::Duration,
) -> Result<Vec<String>, ObservationFailure> {
    unproven_by_index(
        &RepositoryGit::ordinary(git),
        directory,
        directory,
        &[],
        limit,
        GitWait::per_spawn(timeout),
    )
}
