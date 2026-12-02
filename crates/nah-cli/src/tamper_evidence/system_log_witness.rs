//! The system-log witness: with tamper evidence on, each audit record is
//! also announced to the system log, which only root can erase.
//!
//! The witness entry names the record, never what it records: its decision
//! ID, outcome, runtime, wiring and the SHA-256 of the record's line as the
//! decision log stores it. An auditor matches each line of `audit.jsonl` to
//! its entry: a line that was edited no longer matches, and a line that was
//! deleted leaves an entry with no line. The command and its effects stay in
//! the account's own log, since the system log is readable by
//! administrators and goes into diagnostic bundles.
//!
//! - Linux: journald's native protocol on its socket, so journald stamps the
//!   entry with the sending program's path (`_EXE`) and user id (`_UID`)
//!   from the kernel, not from anything Nah says. A send that fails, such as
//!   on a machine with no journald, is reported.
//! - macOS: `syslog(3)` at notice level, which the unified log stores at its
//!   default level with the sending process's path. The unified log gives a
//!   sender no result, so a lost entry cannot be reported there.
//! - Other platforms: unsupported; `nah tamper-evidence on` refuses there.

/// What the witness says about one audit record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DecisionWitness {
    pub(crate) id: String,
    /// `block`, `delegate`, or `unavailable` when no decision was produced.
    pub(crate) outcome: &'static str,
    pub(crate) runtime: String,
    pub(crate) wiring: &'static str,
    /// The lowercase hex SHA-256 of the record's line, without its newline.
    pub(crate) record_sha256: String,
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
impl DecisionWitness {
    /// The entry's one-line message: `nah decision` and `key=value` pairs.
    pub(crate) fn message(&self) -> String {
        format!(
            "nah decision id={} outcome={} runtime={} wiring={} record_sha256={}",
            self.id, self.outcome, self.runtime, self.wiring, self.record_sha256
        )
    }
}

/// Writes `witness` to this machine's system log.
pub(crate) fn write_decision_witness(witness: &DecisionWitness) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        send_journal_entry(std::path::Path::new(JOURNAL_SOCKET), witness)
    }
    #[cfg(target_os = "macos")]
    {
        write_unified_log_entry(witness);
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = witness;
        Err("this platform has no system-log witness: tamper-evidence-witness-unsupported".into())
    }
}

/// journald's native protocol socket.
#[cfg(target_os = "linux")]
pub(crate) const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

/// The journal fields of `witness`, each `KEY=value` on its own line; every
/// value is Nah's own single-line text. Search them with
/// `journalctl SYSLOG_IDENTIFIER=nah`.
#[cfg(any(target_os = "linux", test))]
fn journal_entry(witness: &DecisionWitness) -> Vec<u8> {
    let fields = [
        ("MESSAGE", witness.message()),
        // Notice: kept by journald's default `MaxLevelStore`.
        ("PRIORITY", "5".to_owned()),
        ("SYSLOG_IDENTIFIER", "nah".to_owned()),
        ("NAH_DECISION_ID", witness.id.clone()),
        ("NAH_OUTCOME", witness.outcome.to_owned()),
        ("NAH_RUNTIME", witness.runtime.clone()),
        ("NAH_WIRING", witness.wiring.to_owned()),
        ("NAH_RECORD_SHA256", witness.record_sha256.clone()),
    ];
    let mut entry = Vec::new();
    for (key, value) in fields {
        debug_assert!(!value.contains('\n'));
        entry.extend_from_slice(key.as_bytes());
        entry.push(b'=');
        entry.extend_from_slice(value.as_bytes());
        entry.push(b'\n');
    }
    entry
}

/// Sends `witness` as one datagram to the journal socket at `socket`.
#[cfg(target_os = "linux")]
fn send_journal_entry(socket: &std::path::Path, witness: &DecisionWitness) -> Result<(), String> {
    let entry = journal_entry(witness);
    std::os::unix::net::UnixDatagram::unbound()
        .and_then(|sender| sender.send_to(&entry, socket))
        .map(|_| ())
        .map_err(|error| {
            format!(
                "journald did not take the entry at {} ({error}): tamper-evidence-witness-failed",
                socket.display()
            )
        })
}

/// Logs `witness` through `syslog(3)` at notice level, the unified log's
/// default level, which it keeps on disk.
#[cfg(target_os = "macos")]
fn write_unified_log_entry(witness: &DecisionWitness) {
    let Ok(message) = std::ffi::CString::new(witness.message()) else {
        return;
    };
    // SAFETY: both strings are NUL-terminated and outlive the call, and the
    // format consumes exactly the one string argument.
    unsafe {
        libc::syslog(
            libc::LOG_NOTICE | libc::LOG_USER,
            c"%s".as_ptr(),
            message.as_ptr(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn witness() -> DecisionWitness {
        DecisionWitness {
            id: "dec_0123".into(),
            outcome: "block",
            runtime: "claude".into(),
            wiring: "managed",
            record_sha256: "ab".repeat(32),
        }
    }

    /// The entry carries the record's identity and digest as fields an
    /// auditor can search, and nothing of the command.
    #[test]
    fn journal_entry_names_the_record_by_its_digest() {
        let entry = String::from_utf8(journal_entry(&witness())).unwrap();
        let fields: Vec<(&str, &str)> = entry
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .collect();
        for (key, value) in [
            ("SYSLOG_IDENTIFIER", "nah"),
            ("NAH_DECISION_ID", "dec_0123"),
            ("NAH_OUTCOME", "block"),
            ("NAH_WIRING", "managed"),
            ("NAH_RECORD_SHA256", &"ab".repeat(32)),
        ] {
            assert!(fields.contains(&(key, value)), "{key}: {entry}");
        }
        let message = fields.iter().find(|(key, _)| *key == "MESSAGE").unwrap().1;
        assert_eq!(message, witness().message());
    }

    /// journald's socket receives one datagram per record, and a socket
    /// nobody listens on is reported with its code.
    #[cfg(target_os = "linux")]
    #[test]
    fn journal_witness_sends_one_datagram_and_reports_a_missing_journal() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("journal.socket");
        let journal = std::os::unix::net::UnixDatagram::bind(&socket).unwrap();
        send_journal_entry(&socket, &witness()).unwrap();
        let mut received = vec![0_u8; 4096];
        let length = journal.recv(&mut received).unwrap();
        assert_eq!(&received[..length], journal_entry(&witness()).as_slice());
        drop(journal);
        assert!(
            send_journal_entry(&socket, &witness())
                .unwrap_err()
                .ends_with("tamper-evidence-witness-failed")
        );
    }
}
