//! A managed install's append-only session memory: with tamper evidence on,
//! every session of one agent account also records into one append-only
//! file, `sessions.jsonl` in the account's root-owned records directory
//! (`crate::tamper_evidence::AccountRecords`), and the rules read each
//! session's state from there, not from `~/.nah/sessions/`. Deleting or
//! editing `~/.nah` then no longer resets what a session remembers.
//!
//! Each line is one record of a session: its key, when, the ledger rows it
//! added, and the session's whole state after them. A session's state is its
//! newest line, found by reading the file backwards. No lock is taken
//! (`crate::tamper_evidence::append_only_files`): one session's hooks are
//! already ordered by its ledger's lock, and each append is one whole-line
//! write. A state that cannot be read fails like an unreadable ledger.
//! The root rotation job starts each new file with the newest state of each
//! session recorded in the last `CARRIED_SESSION_DAYS` days
//! (`carried_session_memory`).
//!
//! The account can still add a line, as its hook must, and a line it adds
//! for a session becomes that session's state. It cannot change or remove
//! one: every earlier state stays in the file.

use std::path::PathBuf;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::time::Instant;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use serde::{Deserialize, Serialize};

use super::ledger::{Row, SessionState};

/// How long the rotation job keeps carrying an idle session's state.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) const CARRIED_SESSION_DAYS: u64 = 30;

/// One line of the append-only session memory. `session` comes first, so a
/// reader finds a session's lines by their first bytes.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Deserialize, Serialize)]
struct MemoryLine<Rows, State> {
    session: String,
    at: String,
    #[serde(default)]
    rows: Rows,
    state: State,
}

/// One account's append-only session memory file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AppendOnlySessionMemory {
    path: PathBuf,
}

impl AppendOnlySessionMemory {
    pub(crate) const fn at(path: PathBuf) -> Self {
        Self { path }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl AppendOnlySessionMemory {
    /// The newest state the file holds for the session `key`, or `None`.
    /// Lines that do not parse are passed over. Err ends with its code.
    pub(crate) fn latest_state(
        &self,
        key: &str,
        give_up: Instant,
    ) -> Result<Option<SessionState>, String> {
        use std::io::{Read, Seek, SeekFrom};

        use crate::tamper_evidence::append_only_files::{
            open_append_only_record, record_file_error,
        };

        const CHUNK: u64 = 64 * 1024;
        let mut file = open_append_only_record(&self.path, false, give_up)?;
        let io = |error: std::io::Error| {
            record_file_error(&self.path, &error.to_string(), "tamper-evidence-record-io")
        };
        let prefix = format!("{{\"session\":\"{key}\",");
        let mut end = file.metadata().map_err(io)?.len();
        // The start of the line the previous chunk began inside.
        let mut partial = Vec::new();
        while end > 0 {
            if Instant::now() >= give_up {
                return Err(record_file_error(
                    &self.path,
                    "not read within the hook's deadline",
                    "tamper-evidence-record-deadline",
                ));
            }
            let start = end.saturating_sub(CHUNK);
            let mut chunk = vec![0_u8; (end - start) as usize];
            file.seek(SeekFrom::Start(start)).map_err(io)?;
            file.read_exact(&mut chunk).map_err(io)?;
            chunk.extend_from_slice(&partial);
            let first_whole = if start == 0 {
                0
            } else {
                match chunk.iter().position(|byte| *byte == b'\n') {
                    Some(newline) => newline + 1,
                    None => {
                        partial = chunk;
                        end = start;
                        continue;
                    }
                }
            };
            for line in chunk[first_whole..].split(|byte| *byte == b'\n').rev() {
                if !line.starts_with(prefix.as_bytes()) {
                    continue;
                }
                if let Ok(parsed) =
                    serde_json::from_slice::<MemoryLine<serde::de::IgnoredAny, SessionState>>(line)
                {
                    return Ok(Some(parsed.state));
                }
            }
            partial = chunk[..first_whole].to_vec();
            end = start;
        }
        Ok(None)
    }

    /// Appends one line for the session `key`: the `rows` it added at `at`
    /// and its `state` after them. Returns a note when the file is not
    /// append-only. Err ends with its code.
    pub(crate) fn append(
        &self,
        key: &str,
        at: &str,
        rows: &[Row],
        state: &SessionState,
        give_up: Instant,
    ) -> Result<Option<String>, String> {
        use crate::tamper_evidence::append_only_files::{
            append_record_line, open_append_only_record,
        };

        let line = serde_json::to_vec(&MemoryLine {
            session: key.to_owned(),
            at: at.to_owned(),
            rows,
            state,
        })
        .map_err(|error| format!("{error}: tamper-evidence-record-io"))?;
        let mut file = open_append_only_record(&self.path, true, give_up)?;
        append_record_line(&self.path, &mut file, &line)
    }
}

/// Only macOS and Linux have managed installs, so nothing constructs one
/// elsewhere.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl AppendOnlySessionMemory {
    pub(crate) fn latest_state(
        &self,
        _key: &str,
        _give_up: std::time::Instant,
    ) -> Result<Option<SessionState>, String> {
        Err("append-only session memory is for macOS and Linux: tamper-evidence-record-io".into())
    }

    pub(crate) fn append(
        &self,
        _key: &str,
        _at: &str,
        _rows: &[Row],
        _state: &SessionState,
        _give_up: std::time::Instant,
    ) -> Result<Option<String>, String> {
        Err("append-only session memory is for macOS and Linux: tamper-evidence-record-io".into())
    }
}

/// The first lines of a rotated session memory: from the old file's
/// `bytes`, the newest line of each session written within
/// [`CARRIED_SESSION_DAYS`] of `now` (Unix seconds), without its rows, in
/// the order they were written. Lines that do not parse are left behind
/// in the archive.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn carried_session_memory(bytes: &[u8], now: u64) -> Vec<u8> {
    let oldest = now.saturating_sub(CARRIED_SESSION_DAYS * 86_400);
    let mut newest = std::collections::BTreeMap::new();
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        let Ok(parsed) =
            serde_json::from_slice::<MemoryLine<serde::de::IgnoredAny, serde_json::Value>>(line)
        else {
            continue;
        };
        if crate::records::timestamp_seconds(&parsed.at).is_none_or(|at| at < oldest) {
            continue;
        }
        newest.insert(parsed.session.clone(), (index, parsed));
    }
    let mut carried: Vec<_> = newest.into_values().collect();
    carried.sort_by_key(|(index, _)| *index);
    let mut out = Vec::new();
    for (_, line) in carried {
        let line = MemoryLine {
            session: line.session,
            at: line.at,
            rows: [(); 0],
            state: line.state,
        };
        serde_json::to_writer(&mut out, &line).expect("a carried line serializes");
        out.push(b'\n');
    }
    out
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    fn state_with(flagged: &str) -> SessionState {
        let mut state = SessionState::default();
        state.flagged.insert(flagged.to_owned(), Default::default());
        state
    }

    /// A session reads back its newest state among other sessions' lines
    /// and lines that do not parse, across chunk boundaries; rotation
    /// carries each recent session's newest state and drops the rest.
    #[test]
    fn append_only_session_memory_reads_the_newest_state_of_each_session() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("sessions.jsonl");
        std::fs::write(&path, b"").unwrap();
        let memory = AppendOnlySessionMemory::at(path.clone());
        let give_up = || Instant::now() + Duration::from_millis(500);
        assert_eq!(
            memory.latest_state("aaaa", give_up()).unwrap().map(|_| ()),
            None
        );

        let padding = "x".repeat(70 * 1024);
        memory
            .append(
                "aaaa",
                "2026-11-01T00:00:00Z",
                &[],
                &state_with("first"),
                give_up(),
            )
            .unwrap();
        memory
            .append(
                "bbbb",
                "2026-11-29T00:00:00Z",
                &[],
                &state_with(&padding),
                give_up(),
            )
            .unwrap();
        memory
            .append(
                "aaaa",
                "2026-11-29T00:00:01Z",
                &[],
                &state_with("second"),
                give_up(),
            )
            .unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .and_then(|mut file| {
                std::io::Write::write_all(&mut file, b"{\"session\":\"aaaa\",garbage")
            })
            .unwrap();
        memory
            .append(
                "bbbb",
                "2026-11-29T00:00:02Z",
                &[],
                &state_with("newest b"),
                give_up(),
            )
            .unwrap();

        let newest = |key| {
            memory
                .latest_state(key, give_up())
                .unwrap()
                .map(|state| state.flagged.keys().cloned().collect::<Vec<_>>())
        };
        assert_eq!(newest("aaaa"), Some(vec!["second".to_owned()]));
        assert_eq!(newest("bbbb"), Some(vec!["newest b".to_owned()]));
        assert_eq!(newest("cccc"), None);

        // 2026-12-15: session `aaaa`'s first line is over 30 days old, but
        // its newest is not; both sessions carry their newest state.
        let now = crate::records::timestamp_seconds("2026-12-15T00:00:00Z").unwrap();
        let carried = carried_session_memory(&std::fs::read(&path).unwrap(), now);
        std::fs::write(&path, &carried).unwrap();
        assert_eq!(String::from_utf8_lossy(&carried).lines().count(), 2);
        assert_eq!(newest("aaaa"), Some(vec!["second".to_owned()]));
        assert_eq!(newest("bbbb"), Some(vec!["newest b".to_owned()]));
        let later = crate::records::timestamp_seconds("2027-01-01T00:00:00Z").unwrap();
        assert!(carried_session_memory(&carried, later).is_empty());
    }
}
