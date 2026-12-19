//! What session memory asks of the world outside its ledger, as one
//! interface with two answers: the live host (`Live`, whose reads belong to
//! `nah_observe::session_reads`), and the state a replayed session supplies
//! (`crate::session_replay`). How written content judges when run is a
//! decision, which `super::Host::decide_shell` makes against the same world. Each method answers the way the live read
//! answers when it fails, so a question the supplied state cannot answer
//! behaves as an unreadable file does live; the replay reports it as
//! unobserved.

use nah_observe::session_reads::{self, SessionReadWait};
use std::collections::BTreeSet;
use std::time::Instant;

/// The questions `World::text` and `World::digest` ask, as a replay notes
/// them when its state cannot answer and as a rule's block names them
/// (`rules::Basis`).
pub(crate) const TEXT: &str = "text";
pub(crate) const DIGEST: &str = "digest";

pub(crate) trait World {
    /// The deadline of a live session-memory operation; replay has none.
    fn deadline(&self) -> Option<Instant>;

    /// Whether the live session-memory deadline has passed.
    fn expired(&self) -> bool {
        self.deadline()
            .is_some_and(|deadline| Instant::now() >= deadline)
    }
    /// The content digest of the regular file at `path`; `None` for a
    /// missing or special file, or one past the session file byte limit.
    fn digest(&self, path: &str) -> Option<String>;
    /// The file at `path` as UTF-8 text, or why it cannot be read
    /// (`NotFound` for a missing file).
    fn text(&self, path: &str) -> Result<String, std::io::ErrorKind>;
    /// `path` with links resolved, as far as its nearest existing ancestor.
    fn canonical(&self, path: &str) -> String;
    /// Whether `path` is a folder, its links followed.
    fn is_dir(&self, path: &str) -> bool;
    /// When `path` was last modified, in nanoseconds since the Unix epoch.
    fn modified_ns(&self, path: &str) -> Option<u128>;
    /// The hook's environment variable `name`.
    fn env(&self, name: &str) -> Option<String>;
    /// Whether Git, run in `folder`, ignores `path`; `None` when unknown.
    fn git_check_ignore(&self, folder: &str, path: &str) -> Option<bool>;
    /// Whether the index of `worktree` tracks `path`; `None` when unknown.
    fn git_tracked(&self, worktree: &str, path: &str) -> Option<bool>;
    /// Whether the index of `worktree` holds bytes at `path` that `HEAD`
    /// does not and that are the file's current content or labelled
    /// content (`label_digests`).
    fn index_holds_label(
        &self,
        worktree: &str,
        path: &str,
        label_digests: &BTreeSet<String>,
    ) -> bool;
    /// The running processes' command lines; `None` when unknown.
    fn running_commands(&self) -> Option<String>;
    /// The user's crontab, empty for none; `None` when unknown.
    fn crontab(&self) -> Option<String>;
}

/// The live host, used only on the bounded session-memory worker.
pub(crate) struct Live {
    deadline: Instant,
    /// How long each subprocess a read starts may run.
    subprocess_wait: SessionReadWait,
}

impl Live {
    /// The live host until `deadline`. A debug hook a test harness runs on
    /// a loaded host (`crate::pipeline::loaded_test_host`) gives each
    /// subprocess `nah_observe::TEST_GIT_TIMEOUT`, as the decision's own Git
    /// calls get, so load cannot turn an answer such as the running
    /// processes into "unknown".
    pub(crate) fn until(deadline: Instant) -> Self {
        let subprocess_wait = SessionReadWait::until(deadline);
        Self {
            deadline,
            subprocess_wait: if crate::pipeline::loaded_test_host() {
                subprocess_wait.with_per_spawn(nah_observe::TEST_GIT_TIMEOUT)
            } else {
                subprocess_wait
            },
        }
    }
}

impl World for Live {
    fn deadline(&self) -> Option<Instant> {
        Some(self.deadline)
    }

    fn digest(&self, path: &str) -> Option<String> {
        (!self.expired())
            .then(|| session_reads::file_digest(path))
            .flatten()
    }

    fn text(&self, path: &str) -> Result<String, std::io::ErrorKind> {
        if self.expired() {
            return Err(std::io::ErrorKind::TimedOut);
        }
        session_reads::read_text(path).map_err(|error| error.kind())
    }

    fn canonical(&self, path: &str) -> String {
        if self.expired() {
            return path.to_owned();
        }
        session_reads::canonical(path)
    }

    fn is_dir(&self, path: &str) -> bool {
        !self.expired() && session_reads::is_dir(path)
    }

    fn modified_ns(&self, path: &str) -> Option<u128> {
        (!self.expired())
            .then(|| session_reads::modified_ns(path))
            .flatten()
    }

    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn git_check_ignore(&self, folder: &str, path: &str) -> Option<bool> {
        session_reads::git_check_ignore(folder, path, self.subprocess_wait)
    }

    fn git_tracked(&self, worktree: &str, path: &str) -> Option<bool> {
        session_reads::git_tracked(worktree, path, self.subprocess_wait)
    }

    fn index_holds_label(
        &self,
        worktree: &str,
        path: &str,
        label_digests: &BTreeSet<String>,
    ) -> bool {
        !self.expired()
            && session_reads::index_holds_label(worktree, path, label_digests, self.subprocess_wait)
    }

    fn running_commands(&self) -> Option<String> {
        session_reads::running_commands(self.subprocess_wait)
    }

    fn crontab(&self) -> Option<String> {
        session_reads::crontab(self.subprocess_wait)
    }
}
