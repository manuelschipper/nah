//! The session ledger store, under `~/.nah/sessions/`, which self-protection
//! already covers as Nah state. Each session has two files:
//!
//! - `<key>.jsonl`, an append-only log of what each call proposed, how the
//!   post-call hook settled it, and every block. `nah session` prints it; no
//!   hook reads it, so its length costs nothing.
//! - `<key>.json`, the session's state: the facts the rules read, folded from
//!   the log as it is written. It holds one entry per flagged content, path
//!   or launch, never one per call, so a long session's lookups stay bounded.
//!
//! Rows and state hold structure only (paths, content digests, guard names,
//! hosts), never the content they describe.
//!
//! With tamper evidence on a managed install, each record also goes to the
//! account's append-only session memory (`append_only_memory.rs`), and the
//! state is read from there.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nah_proto::ctx::{AbsolutePath, Platform};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::append_only_memory::AppendOnlySessionMemory;
use super::world::World;
use crate::state_protection::nah_state_file_path;

/// How long one hook waits for the hooks of the same session ahead of it to
/// release the ledger. Each holds it only to read the state, apply the rules
/// and record one call (content is judged before), so a longer wait means a
/// stuck or hostile holder.
const LOCK_BUDGET: Duration = Duration::from_millis(500);
/// A state past this size is refused rather than parsed on every call.
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;
/// A log past this size is no longer printed whole.
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
/// Calls proposed and not yet settled. Past this many, the oldest is taken
/// as having run as proposed: a session without the post-call hook would
/// otherwise grow its state with every call.
const MAX_IN_FLIGHT: usize = 256;

/// The facts the rules read, as the calls settled so far left them.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct SessionState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) session: Option<Session>,
    /// Content judged unsafe to run, by digest. A judgment depends only on
    /// the content and where it is written, so a digest stays flagged even
    /// when the write that carried it never ran.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) flagged: BTreeMap<String, ContentVerdict>,
    /// The digest of flagged content each path last held, for a later run
    /// whose program cannot be hashed. Clean content leaves no entry, so the
    /// state grows with flagged writes, not with every script written.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) written: BTreeMap<String, String>,
    /// Paths a launch will run later, by path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) pending: BTreeMap<String, Pending>,
    /// Files secret bytes flowed into, with the digest found after the call
    /// that labelled them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) labels: BTreeMap<String, Option<String>>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) label_digests: BTreeSet<String>,
    /// Files a download wrote and folders a clone or extraction filled.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) fetched: BTreeMap<String, Fetched>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) fetched_digests: BTreeSet<String>,
    /// Remotes a call pointed at another repository, by the work tree of
    /// the repository that owns them and then by name, with the repository
    /// each now names (`<host>/<path>`) where the URL was read.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) repointed_remotes: BTreeMap<String, BTreeMap<String, Option<String>>>,
    /// Calls whose changes wait for the post-call hook, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) in_flight: Vec<Intent>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Session {
    pub(crate) runtime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) session_id: Option<String>,
    pub(crate) workspace: String,
}

/// How written content judges when run: the guards a run of it blocks on.
/// Not a decision verdict (`nah_proto::decision::Verdict`), which is one
/// call's block or delegate.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ContentVerdict {
    /// The guards a run of the whole file blocks on.
    pub(crate) guards: Vec<String>,
    /// For a Makefile or `package.json`, each target or script in file
    /// order with the guards a run of it blocks on: a run selects some of
    /// them, and only those decide. Empty for any other program.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) entries: Vec<(String, Vec<String>)>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Pending {
    /// The program, scheduler or job that will run the path.
    pub(crate) via: String,
    /// A crontab or launch agent entry, which runs outside any session.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) scheduled: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Fetched {
    /// `download`, `clone`, `extract`, or `copy` of a fetched file.
    pub(crate) source: String,
    /// A folder: everything under it came from outside.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) tree: bool,
    /// The key is a folder and a name glob ([`fetched_pattern_names`]): a
    /// download stored one file there under a name the glob fixes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) pattern: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) digest: Option<String>,
}

/// Whether the fetched pattern `pattern`, a folder and a name glob, names
/// `path`: a file directly in that folder whose name the glob matches.
pub(crate) fn fetched_pattern_names(pattern: &str, path: &str) -> bool {
    let (Some((folder, glob)), Some((parent, name))) =
        (pattern.rsplit_once('/'), path.rsplit_once('/'))
    else {
        return false;
    };
    folder == parent && nah_proto::effinterp_proto::glob_match(glob, name) == Ok(true)
}

/// One call's proposed changes, keyed by the runtime's tool use id.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Intent {
    pub(crate) call: String,
    /// The subagent that made the call; `None` for the main agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) agent: Option<String>,
    /// The call may leave a launch running after it returns.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) background: bool,
    /// A file tool that writes one file, so nothing when it fails.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) file_tool: bool,
    pub(crate) changes: Vec<Change>,
}

/// What a call proposes to leave behind. The post-call hook keeps each one
/// the disk confirms.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "change", rename_all = "kebab-case")]
pub(crate) enum Change {
    /// Judged content the call leaves at `path`.
    Wrote { path: String, digest: String },
    /// A launch of `path` that may run it after the call.
    Launch {
        path: String,
        via: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        scheduled: bool,
    },
    /// Secret bytes flow into `path`.
    Label {
        path: String,
        /// What the file held before the call and when it last changed. A
        /// call that failed counts only if it changed them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        found: Option<String>,
    },
    /// A stated overwrite no secret flowed into replaces a labelled file.
    Unlabel { path: String, digest: String },
    Fetched {
        path: String,
        source: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        tree: bool,
        /// `path` is a folder and a name glob, as [`Fetched::pattern`].
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pattern: bool,
        /// What the path held before the call: a file's digest, or a
        /// folder's modification time (a pattern's folder's). A call that
        /// failed counts only if it changed it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        found: Option<String>,
    },
    /// The call points `remote` of the repository whose work tree is
    /// `worktree` at another repository.
    RepointedRemote {
        worktree: String,
        remote: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repository: Option<String>,
        /// The repository's configuration file and its digest before the
        /// call. A call that failed counts only if it changed the file.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        found: Option<String>,
    },
}

/// One log row: when it was written and what it records.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Row {
    pub(crate) at: String,
    #[serde(flatten)]
    pub(crate) record: Record,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub(crate) enum Record {
    Session(Session),
    /// Content judged unsafe to run, written to `path`.
    Flagged {
        path: String,
        digest: String,
        verdict: ContentVerdict,
    },
    /// A call's proposed changes.
    Proposed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call: Option<String>,
        changes: Vec<Change>,
    },
    /// The post-call hook's account of a call: what the disk confirmed.
    Settled {
        call: String,
        outcome: Outcome,
        kept: Vec<Change>,
    },
    /// A call Nah blocked, by a stateless guard or a session rule, with the
    /// guards it reports and the resources the call touches.
    Blocked {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule: Option<String>,
        guards: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        resources: Vec<String>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Outcome {
    Succeeded,
    Failed,
    /// The batch ended without the call reporting: it was denied or never
    /// started.
    NotRun,
    /// The call ended, but its event does not say whether it succeeded:
    /// every runtime but Claude Code reports a shell command's end without
    /// its exit status.
    Ended,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LedgerError {
    /// Another hook held the ledger past the lock budget.
    Contended,
    Io,
    /// The state does not parse, or is past its size bound.
    Damaged,
}

impl LedgerError {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Contended => "contended",
            Self::Io => "io",
            Self::Damaged => "damaged",
        }
    }
}

/// The ledger key of a session: a digest of the runtime's session id, or,
/// without one, of the workspace and the agent process that ran the hook.
pub(crate) fn session_key(runtime: &str, session_id: Option<&str>, workspace: &str) -> String {
    let identity = match session_id {
        Some(id) => format!("{runtime}\0session\0{id}"),
        None => format!("{runtime}\0workspace\0{workspace}\0{}", parent_process()),
    };
    format!("{:x}", Sha256::digest(identity.as_bytes()))[..32].to_owned()
}

#[cfg(unix)]
fn parent_process() -> u32 {
    std::os::unix::process::parent_id()
}

#[cfg(windows)]
fn parent_process() -> u32 {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let pid = std::process::id();
    // SAFETY: TH32CS_SNAPPROCESS takes no process ID and returns an owned
    // snapshot handle on success.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot != INVALID_HANDLE_VALUE {
        // SAFETY: the valid snapshot handle is transferred to OwnedHandle.
        let _owned = unsafe { OwnedHandle::from_raw_handle(snapshot) };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: the handle is open and entry is writable with dwSize set.
        let mut found = unsafe { Process32FirstW(snapshot, &mut entry) };
        while found != 0 {
            if entry.th32ProcessID == pid && entry.th32ParentProcessID != 0 {
                return entry.th32ParentProcessID;
            }
            // SAFETY: the handle and entry are still valid for enumeration.
            found = unsafe { Process32NextW(snapshot, &mut entry) };
        }
    }
    // Without a parent identity, keep this hook's state local to its process.
    pid
}

#[cfg(not(any(unix, windows)))]
fn parent_process() -> u32 {
    0
}

#[cfg(all(test, windows))]
#[test]
fn idless_session_key_uses_the_windows_parent_process() {
    const PARENT: &str = "NAH_TEST_LEDGER_PARENT_PID";
    if let Ok(parent) = std::env::var(PARENT) {
        let identity = format!("cursor\0workspace\0scratch\0{parent}");
        let expected = format!("{:x}", Sha256::digest(identity.as_bytes()));
        assert_eq!(session_key("cursor", None, "scratch"), &expected[..32]);
        return;
    }

    let current = std::thread::current();
    let test = current.name().expect("libtest names each test's thread");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact"])
        .env(PARENT, std::process::id().to_string())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}"
    );
}

pub(crate) fn sessions_directory(home: &AbsolutePath, platform: Platform) -> PathBuf {
    nah_state_file_path(home, platform, "sessions")
}

/// The log of the session `key`; its state sits beside it.
pub(crate) fn log_path(home: &AbsolutePath, platform: Platform, key: &str) -> PathBuf {
    sessions_directory(home, platform).join(format!("{key}.jsonl"))
}

fn state_path(log: &Path) -> PathBuf {
    log.with_extension("json")
}

/// The session's state under a shared lock, for a reader that records
/// nothing; a session not yet started is empty.
pub(crate) fn read_state(
    log: &Path,
    append_only: Option<&AppendOnlySessionMemory>,
    world: &dyn World,
) -> Result<SessionState, LedgerError> {
    if world.expired() {
        return Err(LedgerError::Contended);
    }
    if let Some(memory) = append_only {
        return remembered_state(memory, log, world);
    }
    let file = match open_log(log, false) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SessionState::default());
        }
        Err(_) => return Err(LedgerError::Io),
    };
    lock(&file, true, world.deadline())?;
    if world.expired() {
        return Err(LedgerError::Contended);
    }
    let state = load_state(&state_path(log));
    let unlocked = file.unlock().map_err(|_| LedgerError::Io);
    let state = state?;
    unlocked.map(|()| state)
}

/// Every row of the log at `log`, under a shared lock.
pub(crate) fn read_log(log: &Path) -> Result<Vec<Row>, LedgerError> {
    let mut file = match open_log(log, false) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(LedgerError::Io),
    };
    lock(&file, true, None)?;
    let rows = (|| {
        if file.metadata().map_err(|_| LedgerError::Io)?.len() > MAX_LOG_BYTES {
            return Err(LedgerError::Damaged);
        }
        let mut text = String::new();
        (&mut file)
            .take(MAX_LOG_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|_| LedgerError::Io)?;
        if text.len() as u64 > MAX_LOG_BYTES {
            return Err(LedgerError::Damaged);
        }
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).map_err(|_| LedgerError::Damaged))
            .collect()
    })();
    let unlocked = file.unlock().map_err(|_| LedgerError::Io);
    let rows = rows?;
    unlocked.map(|()| rows)
}

/// A session's ledger held under its exclusive lock from the state its rules
/// read through the write that records the call, so a parallel call of the
/// same session decides on a state that includes this one, or this one on a
/// state that includes it. Dropping it releases the lock.
pub(crate) struct Locked {
    log: File,
    state_path: PathBuf,
    pub(crate) state: SessionState,
    append_only: Option<AppendOnlySessionMemory>,
    /// Why the append-only session memory was not written, or is not
    /// append-only; the caller reports it, and the decision stands.
    pub(crate) append_only_failure: Option<String>,
}

impl Locked {
    /// Opens the ledger of `log`. With `append_only`, the state is that
    /// session memory's newest state for the session, and one that cannot
    /// be read fails the open as an unreadable state file would.
    pub(crate) fn open(
        log: &Path,
        append_only: Option<&AppendOnlySessionMemory>,
        world: &dyn World,
    ) -> Result<Self, LedgerError> {
        if world.expired() {
            return Err(LedgerError::Contended);
        }
        let directory = log.parent().ok_or(LedgerError::Io)?;
        create_private_directory(directory)?;
        let file = open_log(log, true).map_err(|_| LedgerError::Io)?;
        lock(&file, false, world.deadline())?;
        if world.expired() {
            return Err(LedgerError::Contended);
        }
        let state_path = state_path(log);
        let state = match append_only {
            Some(memory) => remembered_state(memory, log, world)?,
            None => load_state(&state_path)?,
        };
        Ok(Self {
            log: file,
            state_path,
            state,
            append_only: append_only.cloned(),
            append_only_failure: None,
        })
    }

    /// Appends `rows` to the log as one write, then replaces the state file
    /// with the state as it stands.
    pub(crate) fn record(&mut self, rows: &[Row], world: &dyn World) -> Result<(), LedgerError> {
        while self.state.in_flight.len() > MAX_IN_FLIGHT {
            let oldest = self.state.in_flight.remove(0);
            for change in &oldest.changes {
                self.state.apply(change, world);
            }
        }
        if world.expired() {
            return Err(LedgerError::Io);
        }
        if !rows.is_empty() {
            let mut bytes = Vec::new();
            for row in rows {
                serde_json::to_writer(&mut bytes, row).map_err(|_| LedgerError::Io)?;
                bytes.push(b'\n');
            }
            self.log.write_all(&bytes).map_err(|_| LedgerError::Io)?;
        }
        let bytes = serde_json::to_vec(&self.state).map_err(|_| LedgerError::Io)?;
        replace_file(&self.state_path, &bytes)?;
        if let Some(memory) = &self.append_only {
            let at = rows
                .first()
                .map_or_else(crate::dispatch::current_timestamp_rfc3339, |row| {
                    row.at.clone()
                });
            let key = session_key_of(&self.state_path);
            match memory.append(&key, &at, rows, &self.state, give_up(world)) {
                Ok(None) => {}
                Ok(Some(note)) | Err(note) => self.append_only_failure = Some(note),
            }
        }
        Ok(())
    }
}

/// The newest state `memory` holds for the session of `log`; a session it
/// has no line for is empty.
fn remembered_state(
    memory: &AppendOnlySessionMemory,
    log: &Path,
    world: &dyn World,
) -> Result<SessionState, LedgerError> {
    match memory.latest_state(&session_key_of(log), give_up(world)) {
        Ok(state) => Ok(state.unwrap_or_default()),
        Err(error) if error.ends_with("tamper-evidence-record-deadline") => {
            Err(LedgerError::Contended)
        }
        Err(_) => Err(LedgerError::Io),
    }
}

/// The session key a ledger file is named for.
fn session_key_of(path: &Path) -> String {
    path.file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// When a ledger reader or writer gives up waiting: the lock budget, or the
/// world's deadline when that comes first.
fn give_up(world: &dyn World) -> Instant {
    let budget = Instant::now() + LOCK_BUDGET;
    world
        .deadline()
        .map_or(budget, |deadline| deadline.min(budget))
}

/// Writes `bytes` to `path` through a rename, so a reader never sees half.
pub(super) fn replace_file(path: &Path, bytes: &[u8]) -> Result<(), LedgerError> {
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    let mut file = private_options()
        .write(true)
        .truncate(true)
        .open(&partial)
        .map_err(|_| LedgerError::Io)?;
    file.write_all(bytes).map_err(|_| LedgerError::Io)?;
    std::fs::rename(&partial, path).map_err(|_| LedgerError::Io)
}

impl Drop for Locked {
    fn drop(&mut self) {
        let _ = self.log.unlock();
    }
}

impl SessionState {
    /// The state without the background launches of `paths` that have
    /// ended: such a launch waits to run its file only while a running
    /// process names it. A crontab or launch agent entry waits until it is
    /// removed. Applied before the calls in flight are counted, whose
    /// launches may not have started yet.
    pub(crate) fn without_ended_launches(mut self, paths: &[&str], world: &dyn World) -> Self {
        self.pending.retain(|path, pending| {
            pending.scheduled
                || !paths.contains(&path.as_str())
                || super::post_call::still_running(path, world)
        });
        self
    }

    /// The state with every call still in flight counted as having run: what
    /// the rules read, since a call that has not reported may be running.
    pub(crate) fn counting_in_flight(mut self, world: &dyn World) -> Self {
        for intent in std::mem::take(&mut self.in_flight) {
            for change in &intent.changes {
                self.apply(change, world);
            }
        }
        self
    }

    /// Applies one change as having happened, as the disk confirmed it or,
    /// for a call that never reports, as it was proposed.
    pub(crate) fn apply(&mut self, change: &Change, world: &dyn World) {
        match change {
            Change::Wrote { path, digest } => {
                if self.flagged.contains_key(digest) {
                    self.written.insert(path.clone(), digest.clone());
                } else {
                    self.written.remove(path);
                }
            }
            Change::Launch {
                path,
                via,
                scheduled,
            } => {
                self.pending.insert(
                    path.clone(),
                    Pending {
                        via: via.clone(),
                        scheduled: *scheduled,
                    },
                );
            }
            Change::Label { path, .. } => {
                let digest = world.digest(path);
                if let Some(digest) = &digest {
                    self.label_digests.insert(digest.clone());
                }
                self.labels.insert(path.clone(), digest);
            }
            Change::Unlabel { path, .. } => {
                self.labels.remove(path);
            }
            Change::Fetched {
                path,
                source,
                tree,
                pattern,
                ..
            } => {
                let digest = (!tree && !pattern).then(|| world.digest(path)).flatten();
                if let Some(digest) = &digest {
                    self.fetched_digests.insert(digest.clone());
                }
                self.fetched.insert(
                    path.clone(),
                    Fetched {
                        source: source.clone(),
                        tree: *tree,
                        pattern: *pattern,
                        digest,
                    },
                );
            }
            Change::RepointedRemote {
                worktree,
                remote,
                repository,
                ..
            } => {
                self.repointed_remotes
                    .entry(worktree.clone())
                    .or_default()
                    .insert(remote.clone(), repository.clone());
            }
        }
    }
}

fn load_state(path: &Path) -> Result<SessionState, LedgerError> {
    let bytes = match nah_observe::read_regular_file(path, MAX_STATE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SessionState::default());
        }
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            return Err(LedgerError::Damaged);
        }
        Err(_) => return Err(LedgerError::Io),
    };
    serde_json::from_slice(&bytes).map_err(|_| LedgerError::Damaged)
}

/// Opens the regular log for locking, optionally creating it for append.
fn open_log(path: &Path, append: bool) -> std::io::Result<File> {
    use std::io::ErrorKind;
    match std::fs::metadata(path) {
        Ok(metadata) if !metadata.is_file() => return Err(ErrorKind::InvalidData.into()),
        Ok(_) => {}
        Err(error) if append && error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut options = private_options();
    options.create(append).read(true).append(append);
    #[cfg(all(unix, not(target_os = "redox")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(file)
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

pub(super) fn create_private_directory(directory: &Path) -> Result<(), LedgerError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(directory).map_err(|_| LedgerError::Io)
}

fn lock(file: &File, shared: bool, deadline: Option<Instant>) -> Result<(), LedgerError> {
    let give_up = Instant::now() + LOCK_BUDGET;
    let give_up = deadline.map_or(give_up, |deadline| deadline.min(give_up));
    loop {
        if Instant::now() >= give_up {
            return Err(LedgerError::Contended);
        }
        let attempt = if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        match attempt {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) => {
                std::thread::sleep(
                    Duration::from_millis(2).min(give_up.saturating_duration_since(Instant::now())),
                );
            }
            Err(std::fs::TryLockError::Error(_)) => return Err(LedgerError::Io),
        }
    }
}
