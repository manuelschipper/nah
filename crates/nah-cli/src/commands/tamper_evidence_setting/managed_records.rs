//! A managed install's append-only records, as root sets them up, rotates
//! and releases them: per agent account `managed.json` names, a root-owned
//! directory (0755) under the records directory
//! (`crate::tamper_evidence::MANAGED_RECORDS_DIRECTORY`) holding
//! `audit.jsonl` and `sessions.jsonl`, each owned by the account, mode 0600,
//! with the system append-only flag
//! (`crate::tamper_evidence::append_only_files`).
//!
//! Root never clears the flag of a file the account can reach while tamper
//! evidence is on, and the account can never open a record file before it
//! carries the flag (on Linux a descriptor opened earlier would keep writing
//! anywhere in the file). So setup and rotation build each account's
//! directory sealed: in `.<account>.building`, root's and mode 0700, its
//! files created, given to the account, filled and flagged there, and only
//! then opened (0755) and renamed to `<account>`. Rotation renames the live
//! directory aside as `<account>.<stamp>`, files and flags untouched, and
//! renames the sealed one into its place; the hook retries the moment no
//! directory is there (`open_append_only_record`). Only `off`, the last
//! uninstall and pruning old archives clear flags.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::rotation_job::{RotationJobHost, install_rotation_job, remove_rotation_job};
use crate::managed_mode::ManagedAccount;
use crate::tamper_evidence::AccountRecords;
use crate::tamper_evidence::append_only_files::{
    AppendOnlyFlag, carries_append_only_flag, set_append_only_flag,
};

/// How many rotated directories of each account's records root keeps.
const RETAINED_ARCHIVES: usize = 30;
/// How much of the newest session memory rotation reads to carry the
/// sessions' states: the account can grow the file without bound.
const MAX_CARRIED_BYTES: u64 = 64 * 1024 * 1024;

/// Where a managed install keeps its append-only records, whom the
/// directories belong to, the flag it sets, and its rotation job.
pub(crate) struct ManagedRecordsHost {
    pub(crate) records_directory: PathBuf,
    /// Root in production; the test's own uid in a fixture.
    pub(crate) owner: u32,
    pub(crate) flag: AppendOnlyFlag,
    pub(crate) rotation_job: RotationJobHost,
}

impl ManagedRecordsHost {
    /// This machine's records directory and service manager, with the
    /// rotation job running `program`.
    pub(crate) fn this_machine(program: &Path) -> Self {
        Self {
            records_directory: crate::managed_mode::managed_install_directory(
                crate::tamper_evidence::MANAGED_RECORDS_DIRECTORY,
            ),
            owner: crate::managed_mode::ROOT_UID,
            flag: AppendOnlyFlag::System,
            rotation_job: RotationJobHost::this_machine(program),
        }
    }

    /// Records under `directory/records` and the job's files under
    /// `directory/jobs`, owned by the test's own uid.
    #[cfg(test)]
    pub(crate) fn fixture(directory: &Path, program: &Path) -> Self {
        let jobs = directory.join("jobs");
        std::fs::create_dir_all(&jobs).unwrap();
        Self {
            records_directory: directory.join("records"),
            // SAFETY: `getuid` has no preconditions and cannot fail.
            owner: unsafe { libc::getuid() },
            flag: AppendOnlyFlag::Owner,
            rotation_job: RotationJobHost::fixture(&jobs, program),
        }
    }
}

/// The stamp that names a rotation's archives, `20261129T031500Z`.
pub(crate) fn rotation_stamp() -> String {
    crate::dispatch::current_timestamp_rfc3339()
        .chars()
        .filter(|character| !matches!(character, '-' | ':'))
        .collect()
}

/// Sets up each account's records, then the rotation job. An account whose
/// directory is already sealed keeps it; any other directory under its
/// name, such as one `off` released, moves aside as an archive and a new
/// sealed one takes its place. Returns the report lines; Err ends with its
/// code.
pub(crate) fn start_managed_records(
    host: &ManagedRecordsHost,
    accounts: &[ManagedAccount],
) -> Result<Vec<String>, String> {
    crate::commands::managed_installation::create_root_directory(
        &host.records_directory,
        host.owner,
    )
    .map_err(|detail| format!("{detail}: tamper-evidence-records-directory-unsafe"))?;
    let mut lines = Vec::new();
    for account in accounts {
        let records = AccountRecords::of_account(&host.records_directory, &account.name);
        if !is_sealed(host, &records, account.uid) {
            let building = build_sealed_directory(host, account, &[])?;
            if std::fs::symlink_metadata(&records.directory).is_ok() {
                let archive = archive_directory(host, account, &rotation_stamp());
                rename_directory(&records.directory, &archive)?;
                lines.push(format!(
                    "moved unsealed records aside: {}",
                    archive.display()
                ));
            }
            rename_directory(&building, &records.directory)?;
        }
        lines.push(format!(
            "append-only records of `{}`: {}",
            account.name,
            records.directory.display()
        ));
    }
    lines.extend(install_rotation_job(&host.rotation_job)?);
    Ok(lines)
}

/// Removes the rotation job, then clears the append-only flag of every file
/// in each account's records directory and its archives. The files stay,
/// for root to keep or delete. Returns the report lines; Err ends with its
/// code.
pub(crate) fn stop_managed_records(
    host: &ManagedRecordsHost,
    accounts: &[ManagedAccount],
) -> Result<Vec<String>, String> {
    let mut lines = remove_rotation_job(&host.rotation_job)?;
    for account in accounts {
        let records = AccountRecords::of_account(&host.records_directory, &account.name);
        if std::fs::symlink_metadata(&records.directory).is_err() {
            continue;
        }
        for directory in
            std::iter::once(records.directory.clone()).chain(archive_directories(host, account))
        {
            for file in record_files(&directory)? {
                release_record_file(host, &file)?;
            }
        }
        lines.push(format!(
            "append-only flags cleared; records kept: {}",
            records.directory.display()
        ));
    }
    Ok(lines)
}

/// Rotates each account's records whose files hold anything: the live
/// directory moves aside as `<account>.<stamp>`, still append-only, and a
/// sealed one takes its place, whose session memory starts with each
/// recent session's newest state
/// (`crate::session_memory::carried_session_memory`), read from at most the
/// last [`MAX_CARRIED_BYTES`]. Keeps the newest [`RETAINED_ARCHIVES`]
/// archives of each account. `stamp` names this rotation
/// ([`rotation_stamp`]) and `now` is in Unix seconds. A line appended
/// between the read and the move lands in the archive and is not carried:
/// at most the newest state of a session active at that moment. Returns the
/// report lines; Err ends with its code.
pub(crate) fn rotate_managed_records(
    host: &ManagedRecordsHost,
    accounts: &[ManagedAccount],
    stamp: &str,
    now: u64,
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    for account in accounts {
        let records = AccountRecords::of_account(&host.records_directory, &account.name);
        let length = |path: &Path| std::fs::symlink_metadata(path).map_or(0, |file| file.len());
        if length(&records.decision_log()) == 0 && length(&records.session_memory()) == 0 {
            continue;
        }
        let archive = archive_directory(host, account, stamp);
        if std::fs::symlink_metadata(&archive).is_ok() {
            return Err(format!(
                "{} already exists: tamper-evidence-rotation-failed",
                archive.display()
            ));
        }
        let carried = crate::session_memory::carried_session_memory(
            &read_tail(&records.session_memory())?,
            now,
        );
        let building = build_sealed_directory(host, account, &carried)?;
        rename_directory(&records.directory, &archive)?;
        rename_directory(&building, &records.directory)?;
        lines.push(format!(
            "rotated {} to {}",
            records.directory.display(),
            archive.display()
        ));
        let archives = archive_directories(host, account);
        let excess = archives.len().saturating_sub(RETAINED_ARCHIVES);
        for old in &archives[..excess] {
            remove_records_directory(host, old)?;
        }
    }
    Ok(lines)
}

/// Whether the account's live directory is sealed: root's and 0755, its two
/// record files the account's, mode 0600, with one link and the flag.
fn is_sealed(host: &ManagedRecordsHost, records: &AccountRecords, uid: u32) -> bool {
    let directory_sealed = std::fs::symlink_metadata(&records.directory).is_ok_and(|directory| {
        directory.is_dir() && directory.uid() == host.owner && directory.mode() & 0o7777 == 0o755
    });
    directory_sealed
        && [records.decision_log(), records.session_memory()]
            .iter()
            .all(|path| {
                open_unlinked(path).is_ok_and(|file| {
                    file.metadata().is_ok_and(|metadata| {
                        metadata.is_file()
                            && metadata.nlink() == 1
                            && metadata.uid() == uid
                            && metadata.mode() & 0o7777 == 0o600
                    }) && carries_append_only_flag(&file, host.flag).unwrap_or(false)
                })
            })
}

/// Builds the account's sealed directory at `.<account>.building` (an
/// unfinished one from an interrupted run is removed first): root's and
/// 0700 while its record files are created, given to the account, filled
/// (`session_memory` starts with `sessions`) and flagged, then 0755.
/// Returns its path, for the caller to rename into place.
fn build_sealed_directory(
    host: &ManagedRecordsHost,
    account: &ManagedAccount,
    sessions: &[u8],
) -> Result<PathBuf, String> {
    let building = host
        .records_directory
        .join(format!(".{}.building", account.name));
    if std::fs::symlink_metadata(&building).is_ok() {
        remove_records_directory(host, &building)?;
    }
    let failed = |what: &str, error: std::io::Error| {
        format!(
            "{}: {what} ({error}): tamper-evidence-rotation-failed",
            building.display()
        )
    };
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&building)
        .and_then(|()| std::fs::set_permissions(&building, std::fs::Permissions::from_mode(0o700)))
        .map_err(|error| failed("cannot be created", error))?;
    let records = AccountRecords {
        directory: building.clone(),
    };
    for (path, contents) in [
        (records.decision_log(), &[][..]),
        (records.session_memory(), sessions),
    ] {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|error| failed("a record file cannot be created", error))?;
        std::os::unix::fs::fchown(&file, Some(account.uid), None)
            .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(0o600)))
            .and_then(|()| file.write_all(contents))
            .and_then(|()| file.sync_all())
            .map_err(|error| failed("a record file cannot be written", error))?;
        set_append_only_flag(&file, host.flag, true).map_err(|error| {
            format!(
                "{} cannot be made append-only ({error}): tamper-evidence-flag-failed",
                path.display()
            )
        })?;
    }
    std::fs::set_permissions(&building, std::fs::Permissions::from_mode(0o755))
        .map_err(|error| failed("cannot be opened to its account", error))?;
    Ok(building)
}

/// Where the account's records rotated at `stamp` go.
fn archive_directory(host: &ManagedRecordsHost, account: &ManagedAccount, stamp: &str) -> PathBuf {
    host.records_directory
        .join(format!("{}.{stamp}", account.name))
}

/// The account's archived records directories, oldest first: the
/// `<account>.<stamp>` directories beside its live one.
fn archive_directories(host: &ManagedRecordsHost, account: &ManagedAccount) -> Vec<PathBuf> {
    let prefix = format!("{}.", account.name);
    let mut archives: Vec<PathBuf> = std::fs::read_dir(&host.records_directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.strip_prefix(&prefix).is_some_and(|stamp| {
                stamp.len() == 16
                    && stamp
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte == b'T' || byte == b'Z')
            }) && entry.file_type().is_ok_and(|kind| kind.is_dir())
        })
        .map(|entry| entry.path())
        .collect();
    archives.sort();
    archives
}

fn rename_directory(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::rename(from, to).map_err(|error| {
        format!(
            "{} cannot be renamed to {} ({error}): tamper-evidence-rotation-failed",
            from.display(),
            to.display()
        )
    })
}

/// The regular files directly in `directory`.
fn record_files(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = std::fs::read_dir(directory).map_err(|error| {
        format!(
            "{} cannot be listed ({error}): tamper-evidence-flag-failed",
            directory.display()
        )
    })?;
    Ok(entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .collect())
}

fn release_record_file(host: &ManagedRecordsHost, path: &Path) -> Result<(), String> {
    open_unlinked(path)
        .and_then(|file| set_append_only_flag(&file, host.flag, false))
        .map_err(|error| {
            format!(
                "{} cannot be released ({error}): tamper-evidence-flag-failed",
                path.display()
            )
        })
}

/// Deletes a records directory root no longer keeps: closed to the account
/// (0700) first, so it cannot reach a file once its flag is cleared.
fn remove_records_directory(host: &ManagedRecordsHost, directory: &Path) -> Result<(), String> {
    let failed = |error: std::io::Error| {
        format!(
            "{} cannot be deleted ({error}): tamper-evidence-rotation-failed",
            directory.display()
        )
    };
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).map_err(failed)?;
    for file in record_files(directory)? {
        release_record_file(host, &file)?;
        std::fs::remove_file(&file).map_err(failed)?;
    }
    std::fs::remove_dir(directory).map_err(failed)
}

/// At most the last [`MAX_CARRIED_BYTES`] of the file at `path`, from the
/// first whole line; nothing when it is absent.
fn read_tail(path: &Path) -> Result<Vec<u8>, String> {
    let failed = |error: std::io::Error| {
        format!(
            "{} cannot be read ({error}): tamper-evidence-rotation-failed",
            path.display()
        )
    };
    let mut file = match open_unlinked(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(failed(error)),
    };
    let length = file.metadata().map_err(failed)?.len();
    let start = length.saturating_sub(MAX_CARRIED_BYTES);
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(start))
        .and_then(|_| file.take(MAX_CARRIED_BYTES).read_to_end(&mut bytes))
        .map_err(failed)?;
    if start > 0 {
        let first_whole = bytes
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(bytes.len(), |newline| newline + 1);
        bytes.drain(..first_whole);
    }
    Ok(bytes)
}

fn open_unlinked(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::tamper_evidence::append_only_files::{
        append_record_line, has_append_only_flag, open_append_only_record,
    };

    fn flagged(path: &Path) -> bool {
        has_append_only_flag(&File::open(path).unwrap()).unwrap()
    }

    /// Setup seals each account's directory and installs the job, and a
    /// second run keeps it. Rotation moves the whole directory aside with
    /// its files and flags untouched, puts a sealed one in its place that
    /// carries session memory, and keeps 30 archives. Stop removes the job
    /// and releases every file, live and archived, which stay; a later
    /// setup moves the released directory aside rather than sealing files
    /// the account could already hold open.
    #[test]
    fn managed_records_seal_rotate_and_release_whole_directories() {
        let fixture = crate::managed_mode::test_fixture_directory();
        let program = fixture.path().join("nah");
        let host = ManagedRecordsHost::fixture(fixture.path(), &program);
        let uid = host.owner;
        let accounts = [ManagedAccount {
            name: "agent".into(),
            uid,
        }];
        let lines = start_managed_records(&host, &accounts).unwrap();
        assert!(lines.iter().any(|line| line.starts_with("rotation job: ")));
        assert_eq!(start_managed_records(&host, &accounts).unwrap(), lines);
        let records = AccountRecords::of_account(&host.records_directory, "agent");
        assert!(is_sealed(&host, &records, uid));
        let directory = std::fs::metadata(&records.directory).unwrap();
        assert_eq!(directory.mode() & 0o7777, 0o755);
        for path in [records.decision_log(), records.session_memory()] {
            let metadata = std::fs::metadata(&path).unwrap();
            assert_eq!((metadata.uid(), metadata.mode() & 0o777), (uid, 0o600));
            #[cfg(target_os = "macos")]
            assert!(flagged(&path));
        }
        let jobs: Vec<_> = std::fs::read_dir(fixture.path().join("jobs"))
            .unwrap()
            .flatten()
            .map(|entry| std::fs::read_to_string(entry.path()).unwrap())
            .collect();
        assert!(
            jobs.iter()
                .any(|job| job.contains(&*program.to_string_lossy())
                    && job.contains("tamper-evidence")
                    && job.contains("rotate"))
        );

        let memory = crate::session_memory::AppendOnlySessionMemory::at(records.session_memory());
        let give_up = || Instant::now() + Duration::from_millis(500);
        memory
            .append(
                "aaaa",
                "2026-11-29T00:00:00Z",
                &[],
                &Default::default(),
                give_up(),
            )
            .unwrap();
        let mut log = open_append_only_record(&records.decision_log(), true, give_up()).unwrap();
        append_record_line(&records.decision_log(), &mut log, b"{\"record\":1}").unwrap();
        drop(log);

        let now = crate::records::timestamp_seconds("2026-11-29T03:15:00Z").unwrap();
        let rotated = rotate_managed_records(&host, &accounts, "20261129T031500Z", now).unwrap();
        assert_eq!(rotated.len(), 1, "{rotated:?}");
        let archive = AccountRecords {
            directory: host.records_directory.join("agent.20261129T031500Z"),
        };
        assert_eq!(
            std::fs::read(archive.decision_log()).unwrap(),
            b"{\"record\":1}\n"
        );
        assert!(is_sealed(&host, &records, uid));
        assert!(std::fs::read(records.decision_log()).unwrap().is_empty());
        assert!(memory.latest_state("aaaa", give_up()).unwrap().is_some());
        #[cfg(target_os = "macos")]
        assert!(flagged(&archive.decision_log()) && flagged(&archive.session_memory()));
        // A rotation in the same second refuses rather than reusing an
        // archive's name.
        assert!(
            rotate_managed_records(&host, &accounts, "20261129T031500Z", now)
                .unwrap_err()
                .ends_with("tamper-evidence-rotation-failed")
        );
        // The carried session keeps the records non-empty, so each day
        // rotates; only the newest 30 archives stay.
        for day in 1..=31 {
            let stamp = format!("202701{day:02}T031500Z");
            rotate_managed_records(&host, &accounts, &stamp, now).unwrap();
        }
        let archives = archive_directories(&host, &accounts[0]);
        assert_eq!(archives.len(), RETAINED_ARCHIVES);
        assert!(archives[0].ends_with("agent.20270102T031500Z"));

        let stopped = stop_managed_records(&host, &accounts).unwrap();
        assert!(
            stopped
                .iter()
                .any(|line| line.starts_with("removed rotation job: "))
        );
        assert_eq!(
            std::fs::read_dir(fixture.path().join("jobs"))
                .unwrap()
                .count(),
            0
        );
        for directory in std::iter::once(records.directory.clone()).chain(archives) {
            for file in record_files(&directory).unwrap() {
                assert!(!flagged(&file), "{}", file.display());
            }
        }
        assert!(records.decision_log().exists());

        // Released files may be held open by the account: a new setup does
        // not flag them again but seals a fresh directory. (On Linux the
        // test's flag is never set, so the old directory still reads as
        // sealed there.)
        #[cfg(target_os = "macos")]
        {
            let restarted = start_managed_records(&host, &accounts).unwrap();
            assert!(
                restarted
                    .iter()
                    .any(|line| line.starts_with("moved unsealed records aside: "))
            );
            assert!(is_sealed(&host, &records, uid));
            assert!(std::fs::read(records.session_memory()).unwrap().is_empty());
            stop_managed_records(&host, &accounts).unwrap();
        }
    }
}
