//! The host reads session memory makes (`nah-cli`'s `session_memory`): file
//! digests and text, link resolution, modification times, a few Git
//! questions, and the running processes and crontab. Session memory reaches
//! them through its world interface, whose replay implementation answers
//! from supplied state instead. The caller runs these on an observation
//! worker under one deadline, which also bounds the subprocesses here.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use nah_proto::effinterp_proto::content_digest;

use crate::GIT_TIMEOUT;
use crate::git_state::{command_exit_and_output, git_exit_and_output};
use crate::read_regular_file;
use crate::roots::GitWait;

/// Session memory does not read or hash files larger than this many bytes.
pub const MAX_SESSION_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The content digest of the regular file at `path`; `None` for a missing
/// or special file, or one past `max_bytes`.
pub fn file_digest(path: &str) -> Option<String> {
    read_regular_file(Path::new(path), MAX_SESSION_FILE_BYTES)
        .ok()
        .map(|bytes| content_digest(&bytes))
}

/// The regular file at `path` as UTF-8 text, never a truncated prefix.
pub fn read_text(path: &str) -> io::Result<String> {
    let bytes = read_regular_file(Path::new(path), MAX_SESSION_FILE_BYTES)?;
    String::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData.into())
}

/// `path` with links resolved. For a path that does not exist yet, its
/// nearest existing ancestor's links are resolved and the rest appended.
pub fn canonical(path: &str) -> String {
    let path = Path::new(path);
    path.ancestors()
        .find_map(|ancestor| {
            let resolved = std::fs::canonicalize(ancestor).ok()?;
            let rest = path.strip_prefix(ancestor).ok()?;
            // Joining an empty rest would append a separator.
            Some(if rest.as_os_str().is_empty() {
                resolved
            } else {
                resolved.join(rest)
            })
        })
        .and_then(|path| path.to_str().map(str::to_owned))
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

/// Whether `path` is a folder, its links followed.
pub fn is_dir(path: &str) -> bool {
    Path::new(path).is_dir()
}

/// When `path` was last modified, in nanoseconds since the Unix epoch.
pub fn modified_ns(path: &str) -> Option<u128> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(
        modified
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_nanos(),
    )
}

/// Whether `git check-ignore` run in `folder` says Git ignores `path`;
/// `None` when Git could not be run.
pub fn git_check_ignore(folder: &str, path: &str, wait: SessionReadWait) -> Option<bool> {
    git_status(folder, &["check-ignore", "-q", "--", path], wait)
}

/// Whether the index of the work tree at `worktree` tracks `path`; `None`
/// when Git could not be run.
pub fn git_tracked(worktree: &str, path: &str, wait: SessionReadWait) -> Option<bool> {
    git_status(worktree, &["ls-files", "--error-unmatch", "--", path], wait)
}

/// How long a session read waits for each subprocess it starts (Git, `ps`,
/// `crontab`): a per-subprocess timeout, cut short at the session check's
/// deadline.
#[derive(Clone, Copy, Debug)]
pub struct SessionReadWait(GitWait);

impl SessionReadWait {
    /// The shipped per-subprocess timeout, ending at `deadline`.
    pub fn until(deadline: Instant) -> Self {
        Self(GitWait {
            per_spawn: GIT_TIMEOUT,
            deadline: Some(deadline),
        })
    }

    /// This wait with each subprocess given `per_spawn`, still ending at the
    /// deadline. A debug hook a test harness runs on a loaded host passes
    /// [`crate::TEST_GIT_TIMEOUT`].
    pub fn with_per_spawn(self, per_spawn: Duration) -> Self {
        Self(GitWait {
            per_spawn,
            ..self.0
        })
    }
}

fn git_status(folder: &str, args: &[&str], wait: SessionReadWait) -> Option<bool> {
    let (status, _) = git_exit_and_output(
        Path::new("git"),
        folder,
        args,
        MAX_SESSION_FILE_BYTES,
        wait.0,
        &[],
    )
    .ok()?;
    status.map(|status| status == 0)
}

/// Whether the index holds labelled bytes at `path` that `HEAD` does not, so
/// a commit would add them to history: the staged blob differs from HEAD's
/// and is the file's current content or content whose digest is in
/// `label_digests`.
pub fn index_holds_label(
    worktree: &str,
    path: &str,
    label_digests: &BTreeSet<String>,
    wait: SessionReadWait,
) -> bool {
    let Some(relative) = path
        .strip_prefix(worktree)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    let git = |args: &[&str], input: &[u8]| -> Option<Vec<u8>> {
        let (status, bytes) = git_exit_and_output(
            Path::new("git"),
            worktree,
            args,
            MAX_SESSION_FILE_BYTES,
            wait.0,
            input,
        )
        .ok()?;
        (status == Some(0)).then_some(bytes)
    };
    let Some(staged) = git(
        &["rev-parse", "-q", "--verify", &format!(":./{relative}")],
        &[],
    ) else {
        return false;
    };
    if git(
        &["rev-parse", "-q", "--verify", &format!("HEAD:./{relative}")],
        &[],
    ) == Some(staged.clone())
    {
        return false;
    }
    // Give Git bounded file bytes rather than asking it to open an arbitrary
    // path. --path retains its original choice of filters and attributes.
    if read_regular_file(Path::new(path), MAX_SESSION_FILE_BYTES)
        .ok()
        .is_some_and(|bytes| {
            git(
                &["hash-object", &format!("--path={path}"), "--stdin"],
                &bytes,
            ) == Some(staged.clone())
        })
    {
        return true;
    }
    let blob = String::from_utf8_lossy(&staged).trim().to_owned();
    git(&["cat-file", "blob", &blob], &[])
        .is_some_and(|bytes| label_digests.contains(&content_digest(&bytes)))
}

/// The command lines of the running processes; `None` when `ps` could not
/// list them.
pub fn running_commands(wait: SessionReadWait) -> Option<String> {
    let mut command = Command::new("ps");
    command.args(["-axww", "-o", "command="]);
    let (status, bytes) = command_exit_and_output(
        Path::new("ps"),
        command,
        MAX_SESSION_FILE_BYTES,
        wait.0,
        &[],
    )
    .ok()?;
    (status == Some(0)).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

/// The user's crontab as `crontab -l` prints it, empty for none; `None`
/// when `crontab` could not be run.
pub fn crontab(wait: SessionReadWait) -> Option<String> {
    let mut command = Command::new("crontab");
    command.arg("-l");
    let (_, bytes) = command_exit_and_output(
        Path::new("crontab"),
        command,
        MAX_SESSION_FILE_BYTES,
        wait.0,
        &[],
    )
    .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    // An unavailable source must not be mistaken for empty or truncated
    // text, and a content digest must never describe just a prefix.
    #[test]
    fn session_file_reads_require_complete_regular_files_within_the_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("source");
        let source = path.to_str().unwrap();
        fs::write(&path, b"ordinary content").unwrap();
        assert_eq!(read_text(source).unwrap(), "ordinary content");
        assert_eq!(
            file_digest(source),
            Some(content_digest(b"ordinary content"))
        );

        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_SESSION_FILE_BYTES + 1)
            .unwrap();
        assert_eq!(
            read_text(source).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(file_digest(source), None);

        let folder = directory.path().to_str().unwrap();
        assert!(read_text(folder).is_err());
        assert_eq!(file_digest(folder), None);

        let dataless = directory.path().join("dataless");
        fs::write(&dataless, b"supplied only by its provider").unwrap();
        crate::io_paths::simulated::make_dataless(&dataless);
        assert!(read_text(dataless.to_str().unwrap()).is_err());
        assert_eq!(file_digest(dataless.to_str().unwrap()), None);

        #[cfg(unix)]
        {
            let socket = directory.path().join("socket");
            let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            let socket = socket.to_str().unwrap();
            assert!(read_text(socket).is_err());
            assert_eq!(file_digest(socket), None);
        }
    }
}
