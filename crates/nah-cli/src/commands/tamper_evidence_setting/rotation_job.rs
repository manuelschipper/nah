//! The root rotation job of a managed install's tamper evidence: once a day
//! it runs `<managed program> tamper-evidence rotate` as root, which
//! rotates each agent account's append-only records
//! (`managed_records::rotate_managed_records`).
//!
//! - Linux: the systemd units `nah-tamper-evidence-rotate.service` and
//!   `.timer` in `/etc/systemd/system`, the timer enabled and started.
//! - macOS: the launchd daemon `ai.nahguard.nah.tamper-evidence-rotate` in
//!   `/Library/LaunchDaemons`, bootstrapped into the system domain.
//!
//! `nah tamper-evidence on` and a managed install with the setting on set it
//! up; `nah tamper-evidence off` and the uninstall of the last managed
//! runtime remove it.

use std::path::{Path, PathBuf};

use super::super::hook_paths::{HookFileWriteErrorCodes, write_managed_file_atomically};

#[cfg(target_os = "linux")]
const ROTATION_JOB_DIRECTORY: &str = "/etc/systemd/system";
#[cfg(target_os = "macos")]
const ROTATION_JOB_DIRECTORY: &str = "/Library/LaunchDaemons";

#[cfg(target_os = "linux")]
const ROTATION_SERVICE: &str = "nah-tamper-evidence-rotate.service";
#[cfg(target_os = "linux")]
const ROTATION_TIMER: &str = "nah-tamper-evidence-rotate.timer";
#[cfg(target_os = "macos")]
const ROTATION_DAEMON_LABEL: &str = "ai.nahguard.nah.tamper-evidence-rotate";

const ROTATION_JOB_WRITE_ERRORS: HookFileWriteErrorCodes = HookFileWriteErrorCodes {
    invalid_path: "tamper-evidence-rotation-job-failed",
    write_failed: "tamper-evidence-rotation-job-failed",
    permissions: "tamper-evidence-rotation-job-failed",
    sync_failed: "tamper-evidence-rotation-job-failed",
};

/// Where the rotation job's definitions go, which program it runs, and
/// whether the service manager is told about them.
pub(crate) struct RotationJobHost {
    directory: PathBuf,
    program: PathBuf,
    /// Run `systemctl` or `launchctl`; a test only writes the files.
    activate: bool,
}

impl RotationJobHost {
    /// This machine's service manager, running `program` (the managed
    /// program, which passed the root gate).
    pub(crate) fn this_machine(program: &Path) -> Self {
        Self {
            directory: PathBuf::from(ROTATION_JOB_DIRECTORY),
            program: program.to_owned(),
            activate: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture(directory: &Path, program: &Path) -> Self {
        Self {
            directory: directory.to_owned(),
            program: program.to_owned(),
            activate: false,
        }
    }

    /// The job's definition files.
    fn files(&self) -> Vec<(PathBuf, String)> {
        #[cfg(target_os = "linux")]
        {
            let program = self.program.to_string_lossy().replace('"', "\\\"");
            vec![
                (
                    self.directory.join(ROTATION_SERVICE),
                    format!(
                        "# Written by `nah tamper-evidence on`; removed by `nah tamper-evidence off`.\n[Unit]\nDescription=Rotate Nah's append-only decision logs and session memory\n\n[Service]\nType=oneshot\nExecStart=\"{program}\" tamper-evidence rotate\n"
                    ),
                ),
                (
                    self.directory.join(ROTATION_TIMER),
                    "# Written by `nah tamper-evidence on`; removed by `nah tamper-evidence off`.\n[Unit]\nDescription=Rotate Nah's append-only records daily\n\n[Timer]\nOnCalendar=daily\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n".to_owned(),
                ),
            ]
        }
        #[cfg(target_os = "macos")]
        {
            let program = self
                .program
                .to_string_lossy()
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            vec![(
                self.directory
                    .join(format!("{ROTATION_DAEMON_LABEL}.plist")),
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<!-- Written by `nah tamper-evidence on`; removed by `nah tamper-evidence off`. -->\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>{ROTATION_DAEMON_LABEL}</string>\n\t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>{program}</string>\n\t\t<string>tamper-evidence</string>\n\t\t<string>rotate</string>\n\t</array>\n\t<key>StartCalendarInterval</key>\n\t<dict>\n\t\t<key>Hour</key>\n\t\t<integer>3</integer>\n\t\t<key>Minute</key>\n\t\t<integer>15</integer>\n\t</dict>\n</dict>\n</plist>\n"
                ),
            )]
        }
    }
}

/// Writes the rotation job's definitions (root, 0644) and starts it.
/// Returns the report lines; Err ends with its code.
pub(crate) fn install_rotation_job(host: &RotationJobHost) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    for (path, contents) in host.files() {
        write_managed_file_atomically(
            &path,
            contents.as_bytes(),
            |written| written == contents.as_bytes(),
            &ROTATION_JOB_WRITE_ERRORS,
        )
        .map_err(|code| format!("{}: {code}", path.display()))?;
        lines.push(format!("rotation job: {}", path.display()));
    }
    if host.activate {
        #[cfg(target_os = "linux")]
        {
            service_manager(&["daemon-reload"])?;
            service_manager(&["enable", "--now", ROTATION_TIMER])?;
        }
        #[cfg(target_os = "macos")]
        {
            // A daemon loaded by an earlier `on` is replaced.
            let _ = service_manager(&["bootout", &format!("system/{ROTATION_DAEMON_LABEL}")]);
            let plist = host.files().remove(0).0;
            service_manager(&["bootstrap", "system", &plist.to_string_lossy()])?;
        }
    }
    Ok(lines)
}

/// Stops the rotation job and removes its definitions; an absent job is
/// already removed. Returns the report lines; Err ends with its code.
pub(crate) fn remove_rotation_job(host: &RotationJobHost) -> Result<Vec<String>, String> {
    let present: Vec<PathBuf> = host
        .files()
        .into_iter()
        .map(|(path, _)| path)
        .filter(|path| std::fs::symlink_metadata(path).is_ok())
        .collect();
    if present.is_empty() {
        return Ok(Vec::new());
    }
    if host.activate {
        #[cfg(target_os = "linux")]
        service_manager(&["disable", "--now", ROTATION_TIMER])?;
        // An unloaded daemon is already stopped.
        #[cfg(target_os = "macos")]
        let _ = service_manager(&["bootout", &format!("system/{ROTATION_DAEMON_LABEL}")]);
    }
    let mut lines = Vec::new();
    for path in present {
        std::fs::remove_file(&path).map_err(|error| {
            format!(
                "{} cannot be removed ({error}): tamper-evidence-rotation-job-failed",
                path.display()
            )
        })?;
        lines.push(format!("removed rotation job: {}", path.display()));
    }
    #[cfg(target_os = "linux")]
    if host.activate {
        service_manager(&["daemon-reload"])?;
    }
    Ok(lines)
}

/// Runs the service manager (`systemctl`, `launchctl`) from its fixed
/// path with `arguments`; Err names the command and what it printed.
fn service_manager(arguments: &[&str]) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    let program = ["/usr/bin/systemctl", "/bin/systemctl"]
        .into_iter()
        .find(|path| Path::new(path).exists())
        .unwrap_or("/usr/bin/systemctl");
    #[cfg(target_os = "macos")]
    let program = "/bin/launchctl";
    let output = std::process::Command::new(program)
        .args(arguments)
        .output()
        .map_err(|error| {
            format!("`{program}` could not run ({error}): tamper-evidence-rotation-job-failed")
        })?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "`{program} {}` failed: {}: tamper-evidence-rotation-job-failed",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}
