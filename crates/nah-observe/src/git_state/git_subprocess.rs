#[cfg(target_os = "macos")]
use super::DIAGNOSTICS_MAX_BYTES;
use crate::roots::{ChildExt, GitWait, git_command};
use nah_proto::observation::{GitReadRepository, ObservationFailure};
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Instant;

/// What macOS's `strerror` gives for EDEADLK, the failure of a read that
/// would fetch a dataless File Provider item where materialization is off,
/// as it is for Git (`git_command`). Git names it in what it reports of a
/// file or directory it then passes over.
#[cfg(target_os = "macos")]
const REFUSED_FETCH: &[u8] = b"Resource deadlock avoided";

/// Runs `git -C directory args` with `input` as its standard input,
/// returning its exit code and what it printed. Output past `max_bytes`, a
/// run past the time `wait` leaves, and, on macOS, a run in which Git could
/// not read a dataless item are failures, never a partial answer.
pub(crate) fn git_exit_and_output(
    git: &Path,
    directory: &str,
    args: &[&str],
    max_bytes: u64,
    wait: GitWait,
    input: &[u8],
) -> Result<(Option<i32>, Vec<u8>), ObservationFailure> {
    RepositoryGit::ordinary(git).run(directory, args, max_bytes, wait, input)
}

/// A bounded reader for one explicit repository selection. Every subprocess
/// uses the same location overrides; caller-supplied Git programs and config
/// are never executed or forwarded.
#[derive(Clone)]
pub(crate) struct RepositoryGit<'a> {
    git: &'a Path,
    pub(super) repository: GitReadRepository,
}

impl<'a> RepositoryGit<'a> {
    pub(crate) fn new(git: &'a Path, repository: GitReadRepository) -> Self {
        Self { git, repository }
    }

    pub(super) fn program(&self) -> &Path {
        self.git
    }

    pub(super) fn ordinary(git: &'a Path) -> Self {
        Self::new(git, GitReadRepository::default())
    }

    pub(crate) fn run(
        &self,
        directory: &str,
        args: &[&str],
        max_bytes: u64,
        wait: GitWait,
        input: &[u8],
    ) -> Result<(Option<i32>, Vec<u8>), ObservationFailure> {
        let mut command = git_command(self.git);
        for (name, value, path) in repository_variables(&self.repository) {
            if let Some(value) = value {
                let relative_metadata = matches!(name, "GIT_INDEX_FILE" | "GIT_COMMON_DIR")
                    && self.repository.discovery_directory.as_deref() == Some(directory);
                if (path && !Path::new(value).is_absolute() && !relative_metadata)
                    || value.contains('\0')
                    || path && value.is_empty()
                {
                    return Err(ObservationFailure::Unavailable);
                }
                command.env(name, value);
            }
        }
        if self.repository.no_replace_objects {
            command.env("GIT_NO_REPLACE_OBJECTS", "1");
        }
        command
            .args([OsStr::new("-C"), OsStr::new(directory)])
            .args(args);
        command_exit_and_output(self.git, command, max_bytes, wait, input)
    }

    pub(super) fn output(
        &self,
        directory: &str,
        args: &[&str],
        max_bytes: u64,
        wait: GitWait,
    ) -> Result<(bool, Vec<u8>), ObservationFailure> {
        self.run(directory, args, max_bytes, wait, &[])
            .map(|(code, output)| (code == Some(0), output))
    }
}

/// Location inputs and whether they select individual paths.
fn repository_variables(
    repository: &GitReadRepository,
) -> [(&'static str, &Option<String>, bool); 7] {
    [
        ("GIT_DIR", &repository.git_dir, true),
        ("GIT_WORK_TREE", &repository.work_tree, true),
        ("GIT_INDEX_FILE", &repository.index_file, true),
        ("GIT_COMMON_DIR", &repository.common_dir, true),
        ("GIT_NAMESPACE", &repository.namespace, false),
        (
            "GIT_CEILING_DIRECTORIES",
            &repository.ceiling_directories,
            false,
        ),
        (
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
            &repository.discovery_across_filesystem,
            false,
        ),
    ]
}

/// An ordinary path observation is uncertain when the process redirects Git's
/// worktree or metadata paths. Discovery policy, namespace and object lookup
/// modes do not select a different filesystem path for a non-Git operation.
pub(crate) fn ordinary_repository_environment_redirected() -> bool {
    repository_variables(&GitReadRepository::default())
        .iter()
        .any(|(name, _, path)| *path && std::env::var_os(name).is_some())
}

/// Do not silently use ordinary discovery in place of inherited selectors
/// that the plan did not bind. The initial preflight may not know them yet.
pub(crate) fn repository_environment_unbound(repository: &GitReadRepository) -> bool {
    repository_variables(repository)
        .iter()
        .any(|(name, value, _)| value.is_none() && std::env::var_os(name).is_some())
        || nah_proto::effinterp_proto::GIT_UNOBSERVED_REPOSITORY_ENVIRONMENT
            .iter()
            .any(|name| std::env::var_os(name).is_some())
}

/// Fix the metadata discovered from the command's original directory before
/// moving queries to another directory. Git, not the invocation cwd, resolves
/// a relative index or common directory during its repository setup.
pub(crate) fn resolve_git_repository(
    repository: &GitReadRepository,
    git: &Path,
    wait: GitWait,
) -> Result<GitReadRepository, ObservationFailure> {
    let mut resolved = repository.clone();
    let relative = |path: &Option<String>| {
        path.as_ref()
            .is_some_and(|path| !Path::new(path).is_absolute())
    };
    let relative_index = relative(&resolved.index_file);
    let relative_common = relative(&resolved.common_dir);
    if let Some(directory) = &repository.discovery_directory {
        if !Path::new(directory).is_absolute() || directory.contains('\0') {
            return Err(ObservationFailure::Unavailable);
        }
        if relative_index || relative_common {
            let (code, bytes) = RepositoryGit::new(git, resolved.clone()).run(
                directory,
                &[
                    "rev-parse",
                    "--path-format=absolute",
                    "--show-toplevel",
                    "--absolute-git-dir",
                    "--git-common-dir",
                    "--git-path",
                    "index",
                ],
                super::GIT_STATE_OUTPUT_MAX_BYTES,
                wait,
                &[],
            )?;
            let text = std::str::from_utf8(&bytes).map_err(|_| ObservationFailure::NonUnicode)?;
            let [top, git_dir, common, index] = text.lines().collect::<Vec<_>>()[..] else {
                return Err(ObservationFailure::Unavailable);
            };
            if code != Some(0)
                || text.contains(['\r', '\0'])
                || ![top, git_dir, common, index]
                    .iter()
                    .all(|path| Path::new(path).is_absolute())
            {
                return Err(ObservationFailure::Unavailable);
            }
            resolved.work_tree = Some(top.to_owned());
            resolved.git_dir = Some(git_dir.to_owned());
            if relative_index {
                resolved.index_file = Some(index.to_owned());
            }
            if relative_common {
                resolved.common_dir = Some(common.to_owned());
            }
            resolved.discovery_directory = None;
            return Ok(resolved);
        }
        let (code, bytes) = RepositoryGit::new(git, resolved.clone()).run(
            directory,
            &["rev-parse", "--absolute-git-dir"],
            super::GIT_STATE_OUTPUT_MAX_BYTES,
            wait,
            &[],
        )?;
        if code != Some(0) {
            return Err(ObservationFailure::Unavailable);
        }
        let path = String::from_utf8(bytes).map_err(|_| ObservationFailure::NonUnicode)?;
        let path = path.trim_end_matches(['\r', '\n']);
        if !Path::new(path).is_absolute() || path.contains(['\r', '\n']) {
            return Err(ObservationFailure::Unavailable);
        }
        resolved.git_dir = Some(path.to_owned());
        resolved.discovery_directory = None;
    } else if relative_index || relative_common {
        return Err(ObservationFailure::Unavailable);
    }
    Ok(resolved)
}

/// Runs an observation command with a deadline and a bounded output pipe.
/// The program identity also selects the simulated clock in Git tests.
pub(crate) fn command_exit_and_output(
    program: &Path,
    mut command: Command,
    max_bytes: u64,
    wait: GitWait,
    input: &[u8],
) -> Result<(Option<i32>, Vec<u8>), ObservationFailure> {
    let _ = program;
    if wait.timeout().is_zero() {
        return Err(ObservationFailure::Timeout);
    }
    let mut child = command
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(if cfg!(target_os = "macos") {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .spawn()
        .map_err(|_| ObservationFailure::Unavailable)?;
    #[cfg(target_os = "macos")]
    let refused = {
        let mut stderr = child.stderr.take().expect("stderr is piped");
        let (sender, refused) = mpsc::channel();
        std::thread::spawn(move || {
            let mut diagnostics = Vec::new();
            let _ = (&mut stderr)
                .take(DIAGNOSTICS_MAX_BYTES)
                .read_to_end(&mut diagnostics);
            // Drained, so Git never waits on a full pipe.
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            let _ = sender.send(
                diagnostics
                    .windows(REFUSED_FETCH.len())
                    .any(|window| window == REFUSED_FETCH),
            );
        });
        refused
    };
    // Written beside the read below, so neither pipe fills while Git waits
    // on the other. A child that exits early leaves the write to fail.
    if let Some(mut stdin) = child.stdin.take() {
        let input = input.to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }
    // One deadline bounds the run and the collection of its output: a
    // process the child leaves behind can hold the pipe open after the child
    // exits, and is then left to finish alone.
    let stop = Instant::now() + wait.timeout();
    // Read while waiting, so a listing larger than the pipe does not stall
    // the child until the timeout.
    let stdout = child.stdout.take().expect("stdout is piped");
    let (sender, output) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = sender.send(
            stdout
                .take(max_bytes + 1)
                .read_to_end(&mut bytes)
                .map(|_| bytes),
        );
    });
    #[cfg(all(test, unix))]
    let child_wait = simulated::now_at(program, wait.deadline, stop, Some(&mut child));
    #[cfg(not(all(test, unix)))]
    let child_wait = Instant::now();
    let remaining = stop.saturating_duration_since(child_wait);
    // Even a zero-duration wait polls the child and can return a status
    // after the cutoff. Once the budget is exhausted, report the timeout.
    let status = if remaining.is_zero() {
        None
    } else {
        child
            .wait_timeout(remaining)
            .map_err(|_| ObservationFailure::Unavailable)?
    };
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ObservationFailure::Timeout);
    };
    #[cfg(all(test, unix))]
    let output_wait = simulated::now_at(program, wait.deadline, stop, None);
    #[cfg(not(all(test, unix)))]
    let output_wait = Instant::now();
    let bytes = match output.recv_timeout(stop.saturating_duration_since(output_wait)) {
        Ok(Ok(bytes)) => bytes,
        Err(mpsc::RecvTimeoutError::Timeout) => return Err(ObservationFailure::Timeout),
        Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err(ObservationFailure::Unavailable);
        }
    };
    if bytes.len() as u64 > max_bytes {
        return Err(ObservationFailure::Unavailable);
    }
    #[cfg(target_os = "macos")]
    match refused.recv_timeout(stop.saturating_duration_since(Instant::now())) {
        Ok(false) => {}
        Ok(true) | Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err(ObservationFailure::Unavailable);
        }
        Err(mpsc::RecvTimeoutError::Timeout) => return Err(ObservationFailure::Timeout),
    }
    Ok((status.code(), bytes))
}

#[cfg(all(test, unix))]
pub(crate) mod simulated {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};
    use std::sync::Mutex;
    use std::time::Instant;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum Wait {
        Child,
        ChildAfterExit,
        Output,
    }

    struct Expiry {
        wait: Wait,
        cutoff: Instant,
        received: Option<(Option<Instant>, Instant)>,
    }

    // A test gives its fake Git a unique path. Its decision's worker uses
    // that path to find the clock armed by the caller.
    static SCRIPTS: Mutex<BTreeMap<PathBuf, Option<Expiry>>> = Mutex::new(BTreeMap::new());

    pub(crate) fn command(git: &Path) -> Command {
        if SCRIPTS.lock().unwrap().contains_key(git) {
            // A parallel test's child can inherit the script's write handle.
            // Reading it as shell input avoids Linux's ETXTBSY on exec.
            let mut shell = Command::new("/bin/sh");
            shell.arg(git);
            shell
        } else {
            Command::new(git)
        }
    }

    /// Run a fake Git through the shell without changing the clock.
    pub(crate) fn with_shell_script<T>(git: &Path, run: impl FnOnce() -> T) -> T {
        SCRIPTS.lock().unwrap().insert(git.to_path_buf(), None);
        let result = run();
        SCRIPTS.lock().unwrap().remove(git);
        result
    }

    /// Let the decision's cutoff pass when Git reaches the selected wait.
    pub(crate) fn expire_at<T>(
        git: &Path,
        wait: Wait,
        cutoff: Instant,
        run: impl FnOnce() -> T,
    ) -> T {
        SCRIPTS.lock().unwrap().insert(
            git.to_path_buf(),
            Some(Expiry {
                wait,
                cutoff,
                received: None,
            }),
        );
        let result = run();
        let expiry = SCRIPTS.lock().unwrap().remove(git).flatten();
        let (deadline, stop) = expiry
            .and_then(|expiry| expiry.received)
            .unwrap_or_else(|| panic!("Git did not reach the {wait:?} wait"));
        assert_eq!(
            deadline,
            Some(cutoff),
            "Git must receive the decision's cutoff"
        );
        assert!(stop <= cutoff, "Git waited past the decision's cutoff");
        result
    }

    pub(super) fn now_at(
        git: &Path,
        deadline: Option<Instant>,
        stop: Instant,
        child: Option<&mut Child>,
    ) -> Instant {
        if let Some(Some(pending)) = SCRIPTS.lock().unwrap().get_mut(git)
            && child.is_some() == (pending.wait != Wait::Output)
            && pending.received.is_none()
        {
            pending.received = Some((deadline, stop));
            if pending.wait == Wait::ChildAfterExit {
                child.unwrap().wait().expect("fake Git exits");
            }
            return stop.max(pending.cutoff);
        }
        Instant::now()
    }
}
