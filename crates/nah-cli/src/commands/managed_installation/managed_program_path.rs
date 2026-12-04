//! The managed program on every account's `PATH`: a root-owned file in the
//! platform's system `PATH` directory naming the program's directory, so
//! `nah log`, `nah status`, `nah test` and the TUI work by name. On macOS it
//! is `/etc/paths.d/nah`, which `path_helper` reads for login shells; on
//! Linux `/etc/profile.d/nah.sh`, which `/etc/profile` sources for them.
//! Root commands keep naming the program by its absolute path
//! (`crate::operator_hint`), since `sudo nah` may resolve another `nah`.
//!
//! The managed install writes the file; the uninstall that leaves no runtime
//! managed removes it. Like the other managed files, its protection is root
//! ownership: it is root-owned and not group- or world-writable, and
//! self-protection does not list it.

use std::path::Path;

use super::super::hook_paths::{HookFileWriteErrorCodes, write_managed_file_atomically};
use super::{ManagedFailure, create_root_directory};

/// The managed program's `PATH` file on this platform.
#[cfg(target_os = "macos")]
pub(super) const MANAGED_PROGRAM_PATH_FILE: &str = "/etc/paths.d/nah";
#[cfg(target_os = "linux")]
pub(super) const MANAGED_PROGRAM_PATH_FILE: &str = "/etc/profile.d/nah.sh";

const PROGRAM_PATH_FILE_WRITE_ERRORS: HookFileWriteErrorCodes = HookFileWriteErrorCodes {
    invalid_path: "invalid-managed-program-path-file-path",
    write_failed: "managed-program-path-file-write-failed",
    permissions: "managed-program-path-file-permissions-failed",
    sync_failed: "managed-program-path-file-sync-failed",
};

/// Writes `path_file`, owned by `owner` (root in production), so that login
/// shells of every account find `program` by name. Returns its report line.
pub(super) fn write_managed_program_path(
    path_file: &Path,
    program: &Path,
    owner: u32,
) -> Result<String, ManagedFailure> {
    let directory = program.parent().ok_or_else(|| {
        ManagedFailure::Failed(format!(
            "{} has no directory: invalid-managed-program-path-file-path",
            program.display()
        ))
    })?;
    if let Some(parent) = path_file.parent() {
        create_root_directory(parent, owner)
            .map_err(|detail| ManagedFailure::refused("managed-state-directory-unsafe", detail))?;
    }
    let bytes = program_path_file_bytes(directory);
    write_managed_file_atomically(
        path_file,
        &bytes,
        |written| written == bytes,
        &PROGRAM_PATH_FILE_WRITE_ERRORS,
    )
    .map_err(|code| ManagedFailure::Failed(format!("{}: {code}", path_file.display())))?;
    Ok(format!(
        "program on PATH for login shells: {} names {}",
        path_file.display(),
        directory.display()
    ))
}

/// Removes `path_file` when present. Returns its report line, if any.
pub(super) fn remove_managed_program_path(
    path_file: &Path,
) -> Result<Option<String>, ManagedFailure> {
    match std::fs::remove_file(path_file) {
        Ok(()) => Ok(Some(format!(
            "program taken off PATH: removed {}",
            path_file.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(ManagedFailure::Failed(format!(
            "{} cannot be removed: {error}: managed-program-path-file-remove-failed",
            path_file.display()
        ))),
    }
}

/// `path_helper` reads one directory per line.
#[cfg(target_os = "macos")]
fn program_path_file_bytes(directory: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;

    let mut bytes = directory.as_os_str().as_bytes().to_vec();
    bytes.push(b'\n');
    bytes
}

/// A POSIX shell fragment that appends the directory once.
#[cfg(target_os = "linux")]
fn program_path_file_bytes(directory: &Path) -> Vec<u8> {
    let directory = crate::commands::quote_posix_shell_word(&directory.to_string_lossy());
    format!(
        "# Written by nah's managed install: the managed program on PATH.\ncase \":$PATH:\" in\n  *:{directory}:*) ;;\n  *) PATH=\"$PATH:\"{directory}; export PATH ;;\nesac\n"
    )
    .into_bytes()
}

/// Where a test install keeps its `PATH` file: beside its managed
/// directory, in a directory of its own.
#[cfg(test)]
pub(super) fn fixture_program_path_file(directory: &Path) -> std::path::PathBuf {
    directory
        .with_extension("paths.d")
        .join(Path::new(MANAGED_PROGRAM_PATH_FILE).file_name().unwrap())
}
