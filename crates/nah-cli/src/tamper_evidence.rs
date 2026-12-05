//! Tamper evidence: one opt-in setting, off by default, that makes Nah's
//! records evidence an agent running as the same account cannot quietly
//! undo. Turned on and off with `nah tamper-evidence on|off`
//! (`commands/tamper_evidence_setting.rs`).
//!
//! - User install: the system-log witness (`system_log_witness.rs`). Each
//!   audit record is also announced to journald (Linux) or the unified log
//!   (macOS), which only root can erase. The setting is
//!   `~/.nah/tamper-evidence.json`. Unsupported: protecting a user
//!   install's session memory, which needs root.
//! - Managed install: the witness, and per agent account an append-only
//!   copy of the decision log and an append-only session memory
//!   (`session_memory/append_only_memory.rs`), in a root-owned directory,
//!   which root sets up, rotates daily and releases
//!   (`commands/tamper_evidence_setting/`). The setting is
//!   `tamper-evidence.json` in the managed directory, which only root
//!   changes.
//!
//! Nah's ordinary decision log under `~/.nah` stays as it is in every
//! install. Writing tamper evidence never decides a call: a failure becomes
//! a diagnostic of the call's audit record that starts with
//! [`TAMPER_EVIDENCE_DIAGNOSTIC_PREFIX`], which `nah hook <runtime> status`
//! and `nah tamper-evidence` report.
//!
//! The records stay writable by the account in one way: it can add lines,
//! as its hook must. Every earlier line stays.

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) mod append_only_files;
pub(crate) mod system_log_witness;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::path::Path;
use std::path::PathBuf;

use nah_proto::ctx::{AbsolutePath, Platform};
use serde::{Deserialize, Serialize};

use crate::managed_mode::{MachineMode, machine_mode};
use crate::state_protection::nah_state_file_path;

/// The setting's file: in `~/.nah/` on a user install, in the managed
/// directory on a managed one.
pub(crate) const TAMPER_EVIDENCE_FILE: &str = "tamper-evidence.json";

/// How every tamper evidence diagnostic of an audit record starts.
pub(crate) const TAMPER_EVIDENCE_DIAGNOSTIC_PREFIX: &str = "tamper evidence: ";

/// The root-owned directory of a managed install's append-only records,
/// one directory per agent account, named as `managed.json` names it.
#[cfg(target_os = "macos")]
pub(crate) const MANAGED_RECORDS_DIRECTORY: &str = "/Library/Logs/Nah";
#[cfg(target_os = "linux")]
pub(crate) const MANAGED_RECORDS_DIRECTORY: &str = "/var/log/nah";

/// The largest setting file Nah reads.
const MAX_SETTING_BYTES: u64 = 4 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredTamperEvidenceV1 {
    v: u32,
    on: bool,
}

/// The setting file's bytes for `on`, which [`read_tamper_evidence_setting`]
/// reads back.
pub(crate) fn tamper_evidence_setting_bytes(on: bool) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&StoredTamperEvidenceV1 { v: 1, on }).expect("serializes");
    bytes.push(b'\n');
    bytes
}

/// Whether the setting at `path` is on; an absent file is off. Err names
/// why it cannot be read, ending with `tamper-evidence-setting-invalid`.
pub(crate) fn read_tamper_evidence_setting(path: &std::path::Path) -> Result<bool, String> {
    let bytes = match nah_observe::read_regular_file(path, MAX_SETTING_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(format!(
                "{} cannot be read ({error}): tamper-evidence-setting-invalid",
                path.display()
            ));
        }
    };
    match serde_json::from_slice::<StoredTamperEvidenceV1>(&bytes) {
        Ok(stored) if stored.v == 1 => Ok(stored.on),
        _ => Err(format!(
            "{} is not a setting this nah reads: tamper-evidence-setting-invalid",
            path.display()
        )),
    }
}

/// A user install's setting file.
pub(crate) fn user_tamper_evidence_path(home: &AbsolutePath, platform: Platform) -> PathBuf {
    nah_state_file_path(home, platform, TAMPER_EVIDENCE_FILE)
}

/// One agent account's append-only records on a managed install.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AccountRecords {
    pub(crate) directory: PathBuf,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl AccountRecords {
    pub(crate) fn of_account(records_directory: &Path, account: &str) -> Self {
        Self {
            directory: records_directory.join(account),
        }
    }

    /// The append-only copy of the account's decision log.
    pub(crate) fn decision_log(&self) -> PathBuf {
        self.directory.join("audit.jsonl")
    }

    /// The account's append-only session memory.
    pub(crate) fn session_memory(&self) -> PathBuf {
        self.directory.join("sessions.jsonl")
    }
}

/// What tamper evidence this process writes for its account.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct LiveTamperEvidence {
    /// The setting is on, or cannot be read, which counts as on.
    pub(crate) on: bool,
    /// Why part of it cannot be written, each starting with
    /// [`TAMPER_EVIDENCE_DIAGNOSTIC_PREFIX`]: an unreadable setting, or an
    /// account the managed install does not name.
    pub(crate) problems: Vec<String>,
    /// A managed install's records for this account.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) account_records: Option<AccountRecords>,
}

/// The tamper evidence of the account whose home is `home`, as this
/// machine's mode and setting give it.
pub(crate) fn live_tamper_evidence(home: &AbsolutePath, platform: Platform) -> LiveTamperEvidence {
    match machine_mode().as_ref() {
        MachineMode::User => from_setting(read_tamper_evidence_setting(
            &user_tamper_evidence_path(home, platform),
        )),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        MachineMode::Managed(install) => managed_tamper_evidence(
            install
                .tamper_evidence_path()
                .map_err(|error| error.to_string())
                .and_then(|path| read_tamper_evidence_setting(&path)),
            install.marker(),
            crate::managed_authority::real_uid(),
            &crate::managed_mode::managed_install_directory(MANAGED_RECORDS_DIRECTORY),
        ),
        // Every call blocks on a broken machine, and its setting is not
        // read.
        MachineMode::Broken(_) => LiveTamperEvidence::default(),
    }
}

fn from_setting(setting: Result<bool, String>) -> LiveTamperEvidence {
    match setting {
        Ok(on) => LiveTamperEvidence {
            on,
            ..LiveTamperEvidence::default()
        },
        Err(error) => LiveTamperEvidence {
            on: true,
            problems: vec![format!(
                "{TAMPER_EVIDENCE_DIAGNOSTIC_PREFIX}the setting cannot be read, so it counts as on: {error}"
            )],
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            account_records: None,
        },
    }
}

/// A managed install's tamper evidence for the account `uid`: the
/// witness, and the account's records under `records_directory` when
/// `marker` names it.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn managed_tamper_evidence(
    setting: Result<bool, String>,
    marker: &crate::managed_mode::ManagedMarker,
    uid: u32,
    records_directory: &Path,
) -> LiveTamperEvidence {
    let mut evidence = from_setting(setting);
    if !evidence.on {
        return evidence;
    }
    match marker.accounts.iter().find(|account| account.uid == uid) {
        Some(account) => {
            evidence.account_records = Some(AccountRecords::of_account(
                records_directory,
                &account.name,
            ));
        }
        None => evidence.problems.push(format!(
            "{TAMPER_EVIDENCE_DIAGNOSTIC_PREFIX}uid {uid} is not an account managed.json names, so it has no append-only records: tamper-evidence-account-not-managed"
        )),
    }
    evidence
}

/// The append-only session memory of this process's account, when tamper
/// evidence is on for it on a managed install.
pub(crate) fn live_append_only_session_memory(
    home: &AbsolutePath,
    platform: Platform,
) -> Option<PathBuf> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        live_tamper_evidence(home, platform)
            .account_records
            .map(|records| records.session_memory())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (home, platform);
        None
    }
}

/// What `nah hook <runtime> status` adds while tamper evidence is on: what
/// it writes, and every tamper evidence failure of the newest audit record.
/// Nothing while it is off.
pub(crate) fn tamper_evidence_status_lines(home: &AbsolutePath, platform: Platform) -> Vec<String> {
    let evidence = live_tamper_evidence(home, platform);
    if !evidence.on {
        return Vec::new();
    }
    let mut lines = vec![tamper_evidence_summary(&evidence)];
    lines.extend(
        evidence
            .problems
            .iter()
            .map(|problem| format!("warning: {problem}")),
    );
    match crate::records::newest_tamper_evidence_failures(home, platform) {
        Ok(failures) => lines.extend(
            failures
                .into_iter()
                .map(|failure| format!("warning: the newest audit record says {failure}")),
        ),
        Err(error) => lines.push(format!(
            "warning: the decision log cannot be read for tamper evidence failures: {error}"
        )),
    }
    lines
}

/// One line naming what tamper evidence writes for this account.
pub(crate) fn tamper_evidence_summary(evidence: &LiveTamperEvidence) -> String {
    if !evidence.on {
        return "tamper evidence: off".to_owned();
    }
    let witness = if cfg!(target_os = "macos") {
        "a witness of each decision in the unified log"
    } else {
        "a witness of each decision in journald"
    };
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Some(records) = &evidence.account_records {
        return format!(
            "tamper evidence: on ({witness}; append-only decision log and session memory in {})",
            records.directory.display()
        );
    }
    format!("tamper evidence: on ({witness})")
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::managed_mode::{ManagedAccount, ManagedMarker};

    /// Off writes nothing; on finds the named account's records; an
    /// unnamed account and an unreadable setting are reported, and an
    /// unreadable setting counts as on.
    #[test]
    fn managed_tamper_evidence_finds_the_named_account_records() {
        let marker = ManagedMarker {
            runtimes: Vec::new(),
            accounts: vec![ManagedAccount {
                name: "agent".into(),
                uid: 1001,
            }],
        };
        let records = Path::new("/var/log/nah");
        assert_eq!(
            managed_tamper_evidence(Ok(false), &marker, 1001, records),
            LiveTamperEvidence::default()
        );
        let on = managed_tamper_evidence(Ok(true), &marker, 1001, records);
        assert!(on.on && on.problems.is_empty());
        let account = on.account_records.unwrap();
        assert_eq!(account.decision_log(), records.join("agent/audit.jsonl"));
        assert_eq!(
            account.session_memory(),
            records.join("agent/sessions.jsonl")
        );

        let unnamed = managed_tamper_evidence(Ok(true), &marker, 1002, records);
        assert!(unnamed.account_records.is_none());
        assert!(unnamed.problems[0].ends_with("tamper-evidence-account-not-managed"));

        let unreadable = managed_tamper_evidence(Err("broken".into()), &marker, 1001, records);
        assert!(unreadable.on && unreadable.account_records.is_some());
        assert!(unreadable.problems[0].starts_with(TAMPER_EVIDENCE_DIAGNOSTIC_PREFIX));
    }

    #[test]
    fn tamper_evidence_setting_reads_back_and_rejects_other_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(TAMPER_EVIDENCE_FILE);
        assert_eq!(read_tamper_evidence_setting(&path), Ok(false));
        for on in [true, false] {
            std::fs::write(&path, tamper_evidence_setting_bytes(on)).unwrap();
            assert_eq!(read_tamper_evidence_setting(&path), Ok(on));
        }
        for invalid in [r#"{"v":2,"on":true}"#, r#"{"v":1,"on":true,"x":1}"#, "on"] {
            std::fs::write(&path, invalid).unwrap();
            assert!(
                read_tamper_evidence_setting(&path)
                    .unwrap_err()
                    .ends_with("tamper-evidence-setting-invalid")
            );
        }
    }
}
