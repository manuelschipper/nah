//! `nah tamper-evidence [on|off]`, which shows and switches the tamper
//! evidence setting (`crate::tamper_evidence`), and the hidden
//! `nah tamper-evidence rotate` the managed rotation job runs.
//!
//! On a user install `off` needs the operator terminal, since an agent
//! turning it off would stop the evidence of what it does next; `on` does
//! not. On a managed install every change needs root running the managed
//! program (`dispatch::authorize_command`), which sets up or releases the
//! append-only records and the rotation job (`managed_records.rs`) under
//! the managed directory's `install.lock`.

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) mod managed_records;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod rotation_job;

use crate::live_state::{account_home, host_platform};
use crate::managed_mode::{MachineMode, machine_mode};
use crate::tamper_evidence::{
    live_tamper_evidence, tamper_evidence_setting_bytes, tamper_evidence_status_lines,
    tamper_evidence_summary, user_tamper_evidence_path,
};

/// `nah tamper-evidence`: the setting, what it writes for this account,
/// and every tamper evidence failure of the newest audit record.
pub(crate) fn show_tamper_evidence() -> Result<Vec<String>, String> {
    let platform = host_platform();
    let home = account_home(platform)?;
    let evidence = live_tamper_evidence(&home, platform);
    if evidence.on {
        return Ok(tamper_evidence_status_lines(&home, platform));
    }
    Ok(vec![
        tamper_evidence_summary(&evidence),
        format!(
            "turn it on: {} (nah docs configuration)",
            crate::operator_hint::operator_hint().command(&["tamper-evidence", "on"])
        ),
    ])
}

/// `nah tamper-evidence on|off`, which `arguments` (the words after `nah`)
/// spell for a managed refusal. Returns the report lines.
pub(crate) fn set_tamper_evidence(on: bool, arguments: &[String]) -> Result<Vec<String>, String> {
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = arguments;
    match machine_mode().as_ref() {
        MachineMode::User => set_user_tamper_evidence(on),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        MachineMode::Managed(install) => {
            let root = crate::managed_authority::require_managed_root(install, arguments)?;
            let host = managed_records::ManagedRecordsHost::this_machine(&running_program()?);
            set_managed_tamper_evidence(root.install(), &host, on)
        }
        MachineMode::Broken(error) => Err(error.to_string()),
    }
}

/// A user install's setting, `~/.nah/tamper-evidence.json`.
fn set_user_tamper_evidence(on: bool) -> Result<Vec<String>, String> {
    if on && !cfg!(any(target_os = "macos", target_os = "linux")) {
        return Err(
            "tamper evidence writes to journald or the unified log, so it is for Linux and macOS: tamper-evidence-unsupported-platform"
                .to_owned(),
        );
    }
    let platform = host_platform();
    let home = account_home(platform)?;
    let path = user_tamper_evidence_path(&home, platform);
    crate::state_protection::ensure_nah_state_directory(&home, platform)
        .map_err(|_| format!("{}: tamper-evidence-setting-write-failed", path.display()))?;
    write_user_setting(&path, &tamper_evidence_setting_bytes(on)).map_err(|error| {
        format!(
            "{} ({error}): tamper-evidence-setting-write-failed",
            path.display()
        )
    })?;
    if !on {
        return Ok(vec!["turned tamper evidence off".to_owned()]);
    }
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut lines = vec![
        "turned tamper evidence on".to_owned(),
        tamper_evidence_summary(&live_tamper_evidence(&home, platform)),
        "session memory stays in ~/.nah, which this account can change; only a managed install keeps it append-only (nah docs security)".to_owned(),
    ];
    #[cfg(target_os = "linux")]
    if !std::path::Path::new(crate::tamper_evidence::system_log_witness::JOURNAL_SOCKET).exists() {
        lines.push(
            "warning: journald is not running here, so each audit record will say its witness was not written: tamper-evidence-witness-failed"
                .to_owned(),
        );
    }
    Ok(lines)
}

/// Writes a user-install setting file whole, through a rename, owner-only.
fn write_user_setting(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    crate::private_files::restrict_file_to_owner(temporary.as_file())?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    crate::private_files::sync_parent_directory(parent)
}

/// A managed install's setting, in the managed directory. Turning it on
/// sets up each named account's records and the rotation job before the
/// setting says on; turning it off says so first, then releases them.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn set_managed_tamper_evidence(
    install: &crate::managed_mode::ManagedInstall,
    host: &managed_records::ManagedRecordsHost,
    on: bool,
) -> Result<Vec<String>, String> {
    let _lock = super::hook_paths::acquire_hook_lock_in_unlinked_directory(
        &install
            .directory()
            .join(crate::managed_mode::MANAGED_INSTALL_LOCK),
        &super::managed_installation::INSTALL_LOCK_ERRORS,
    )?;
    let accounts = &install.marker().accounts;
    let mut lines = Vec::new();
    if on {
        lines.extend(managed_records::start_managed_records(host, accounts)?);
        write_managed_setting(install, on)?;
        lines.insert(
            0,
            "turned tamper evidence on for every managed account".to_owned(),
        );
    } else {
        write_managed_setting(install, on)?;
        lines.push("turned tamper evidence off for every managed account".to_owned());
        lines.extend(managed_records::stop_managed_records(host, accounts)?);
    }
    Ok(lines)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn write_managed_setting(
    install: &crate::managed_mode::ManagedInstall,
    on: bool,
) -> Result<(), String> {
    let path = install
        .tamper_evidence_path()
        .map_err(|error| format!("{error}: tamper-evidence-setting-write-failed"))?;
    let bytes = tamper_evidence_setting_bytes(on);
    super::hook_paths::write_managed_file_atomically(
        &path,
        &bytes,
        |written| written == bytes.as_slice(),
        &super::hook_paths::HookFileWriteErrorCodes {
            invalid_path: "tamper-evidence-setting-write-failed",
            write_failed: "tamper-evidence-setting-write-failed",
            permissions: "tamper-evidence-setting-write-failed",
            sync_failed: "tamper-evidence-setting-write-failed",
        },
    )
    .map_err(|code| format!("{}: {code}", path.display()))
}

/// `nah tamper-evidence rotate`, which the rotation job runs as root:
/// rotates each managed account's append-only records while the setting is
/// on. It holds the managed directory's `install.lock`, as `on`, `off` and
/// the managed installers do, so it never re-seals records they release.
pub(crate) fn rotate_tamper_evidence_records(arguments: &[String]) -> Result<Vec<String>, String> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let MachineMode::Managed(install) = machine_mode().as_ref() {
        let root = crate::managed_authority::require_managed_root(install, arguments)?;
        let host = managed_records::ManagedRecordsHost::this_machine(&running_program()?);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        return rotate_managed_tamper_evidence(
            root.install(),
            &host,
            &managed_records::rotation_stamp(),
            now,
        );
    }
    let _ = arguments;
    Err(
        "only a managed install keeps append-only records to rotate: tamper-evidence-not-managed"
            .to_owned(),
    )
}

/// Rotates `install`'s records under its `install.lock` when the setting
/// is on; `stamp` and `now` as `managed_records::rotate_managed_records`
/// takes them.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn rotate_managed_tamper_evidence(
    install: &crate::managed_mode::ManagedInstall,
    host: &managed_records::ManagedRecordsHost,
    stamp: &str,
    now: u64,
) -> Result<Vec<String>, String> {
    let _lock = super::hook_paths::acquire_hook_lock_in_unlinked_directory(
        &install
            .directory()
            .join(crate::managed_mode::MANAGED_INSTALL_LOCK),
        &super::managed_installation::INSTALL_LOCK_ERRORS,
    )?;
    let on = install
        .tamper_evidence_path()
        .map_err(|error| error.to_string())
        .and_then(|path| crate::tamper_evidence::read_tamper_evidence_setting(&path))?;
    if !on {
        return Ok(vec!["tamper evidence is off; nothing rotated".to_owned()]);
    }
    managed_records::rotate_managed_records(host, &install.marker().accounts, stamp, now)
}

/// The running program's real path, which the rotation job runs.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn running_program() -> Result<std::path::PathBuf, String> {
    std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|error| {
            format!("the running program's path is unavailable ({error}): nah-executable-path-unavailable")
        })
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;

    /// On writes the managed setting only after the records exist, and off
    /// writes it before releasing them; both leave the setting readable.
    #[test]
    fn managed_tamper_evidence_switches_the_setting_and_the_records() {
        let fixture = crate::managed_mode::test_fixture_directory();
        let directory = fixture.path().join("Nah");
        std::fs::create_dir(&directory).unwrap();
        // SAFETY: `getuid` has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        let install = crate::managed_mode::test_install(&directory, &[("agent", uid)]);
        let host = managed_records::ManagedRecordsHost::fixture(
            fixture.path(),
            &fixture.path().join("nah"),
        );
        let setting = || {
            crate::tamper_evidence::read_tamper_evidence_setting(
                &install.tamper_evidence_path().unwrap(),
            )
        };
        assert_eq!(setting(), Ok(false));
        let on = set_managed_tamper_evidence(&install, &host, true).unwrap();
        assert!(
            on.iter()
                .any(|line| line.starts_with("append-only records of `agent`"))
        );
        assert_eq!(setting(), Ok(true));
        let records =
            crate::tamper_evidence::AccountRecords::of_account(&host.records_directory, "agent");
        assert!(records.decision_log().exists() && records.session_memory().exists());
        let off = set_managed_tamper_evidence(&install, &host, false).unwrap();
        assert!(
            off.iter()
                .any(|line| line.starts_with("removed rotation job: "))
        );
        assert_eq!(setting(), Ok(false));
        assert_eq!(
            rotate_managed_tamper_evidence(&install, &host, "20261129T031500Z", 0).unwrap(),
            ["tamper evidence is off; nothing rotated"]
        );
    }
}
