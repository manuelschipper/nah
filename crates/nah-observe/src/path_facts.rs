//! Observes requested path identity, kind, aliases, and canonical target.

use crate::io_paths::{absolute_from_path, has_reparse_ancestor, is_reparse_point, map_io_error};
use nah_proto::ctx::AbsolutePath;
use nah_proto::observation::{ObservationFailure, Observed, PathKind, PathObservation};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Read the stored spelling of an observed link, without following it.
pub fn observe_link_text(entry: &AbsolutePath) -> Option<String> {
    let path = Path::new(entry.as_str());
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_symlink() || crate::io_paths::dataless(path, &metadata) {
        return None;
    }
    fs::read_link(path)
        .ok()?
        .into_os_string()
        .into_string()
        .ok()
}

/// Observe one entry and its followed identity without reading bytes or listing directories.
pub fn observe_path(cwd: &AbsolutePath, requested: &str) -> Observed<PathObservation> {
    if requested.chars().any(char::is_control) {
        return Observed::Error {
            error: ObservationFailure::Unavailable,
        };
    }
    let requested = Path::new(requested);
    let resolved = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        Path::new(cwd.as_str()).join(requested)
    };
    match has_reparse_ancestor(&resolved) {
        Ok(true) => {
            return Observed::Error {
                error: ObservationFailure::Unavailable,
            };
        }
        Ok(false) => {}
        Err(error) => return Observed::Error { error },
    }
    let resolved_absolute = match entry_path(&resolved) {
        Ok(value) => value,
        Err(error) => return Observed::Error { error },
    };

    match fs::symlink_metadata(&resolved) {
        Ok(metadata) => {
            let kind = path_kind(&metadata);
            let (realpath, target_kind) = match fs::canonicalize(&resolved) {
                Ok(path) => {
                    let target_metadata = match fs::metadata(&path) {
                        Ok(metadata) => metadata,
                        Err(error) => {
                            return Observed::Error {
                                error: map_io_error(&error),
                            };
                        }
                    };
                    let target_kind =
                        (kind == PathKind::Symlink).then(|| path_kind(&target_metadata));
                    let multiply_linked = if target_metadata.file_type().is_file() {
                        match has_multiple_links(&path, &target_metadata) {
                            Ok(value) => value,
                            Err(error) => return Observed::Error { error },
                        }
                    } else {
                        false
                    };
                    if multiply_linked {
                        (running_executable(&target_metadata), target_kind)
                    } else {
                        match absolute_from_path(&path) {
                            Ok(path) => (Some(path), target_kind),
                            Err(error) => return Observed::Error { error },
                        }
                    }
                }
                Err(error)
                    if kind == PathKind::Symlink && error.kind() == io::ErrorKind::NotFound =>
                {
                    let target = match fs::read_link(&resolved) {
                        Ok(target) if target.is_absolute() => Ok(target),
                        Ok(target) => resolved
                            .parent()
                            .ok_or(ObservationFailure::InvalidPath)
                            .map(|parent| parent.join(target)),
                        Err(error) => Err(map_io_error(&error)),
                    };
                    // The link's target is absent, which a traversal through
                    // the link meets as ENOENT.
                    match target.and_then(|target| missing_realpath(&target)) {
                        Ok(path) => (Some(path), Some(PathKind::Missing)),
                        Err(error) => return Observed::Error { error },
                    }
                }
                Err(error) => {
                    return Observed::Error {
                        error: map_io_error(&error),
                    };
                }
            };
            let mut value = PathObservation::new(resolved_absolute, realpath, kind)
                .with_folds_case(parent_folds_case(&resolved));
            if let Some(target_kind) = target_kind {
                value = value.with_target_kind(target_kind);
            }
            Observed::Ok { value }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let realpath = match missing_realpath(&resolved) {
                Ok(value) => value,
                Err(error) => return Observed::Error { error },
            };
            Observed::Ok {
                value: PathObservation::new(resolved_absolute, Some(realpath), PathKind::Missing)
                    .with_folds_case(parent_folds_case(&resolved)),
            }
        }
        Err(error) => Observed::Error {
            error: map_io_error(&error),
        },
    }
}

/// Whether the directory that holds `path`, or its nearest existing ancestor
/// when that directory is missing, looks names up without regard to case.
/// `None` when the host cannot say. This is the case rule every observed path
/// entry carries, and the one a recording of supplied state declares.
pub fn parent_folds_case(path: &Path) -> Option<bool> {
    let (directory, metadata) = path.ancestors().skip(1).find_map(|ancestor| {
        let metadata = fs::metadata(ancestor).ok()?;
        metadata.is_dir().then_some((ancestor, metadata))
    })?;
    if crate::io_paths::dataless(directory, &metadata) {
        return None;
    }
    directory_folds_case(directory)
}

/// A macOS volume reports whether it compares names by case: a volume
/// formatted case-insensitive, the default, folds them in every directory.
#[cfg(target_os = "macos")]
fn directory_folds_case(directory: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(directory.as_os_str().as_bytes()).ok()?;
    // SAFETY: `path` is a NUL-terminated string that outlives the call.
    match unsafe { libc::pathconf(path.as_ptr(), libc::_PC_CASE_SENSITIVE) } {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

/// A Linux directory folds case when it carries the casefold attribute
/// (`chattr +F` on ext4 or f2fs). A filesystem without the attribute
/// answers nothing here.
#[cfg(target_os = "linux")]
fn directory_folds_case(directory: &Path) -> Option<bool> {
    use std::os::fd::AsRawFd;
    /// `FS_CASEFOLD_FL` in `linux/fs.h`.
    const FS_CASEFOLD_FL: libc::c_int = 0x4000_0000;
    let directory = fs::File::open(directory).ok()?;
    let mut flags: libc::c_int = 0;
    // SAFETY: the descriptor is open for the call, and FS_IOC_GETFLAGS
    // writes one int to `flags`.
    let status = unsafe { libc::ioctl(directory.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) };
    (status == 0).then_some(flags & FS_CASEFOLD_FL != 0)
}

/// NTFS can opt a directory into case-sensitive lookup. A filesystem that
/// does not answer this information class leaves the observation unknown.
#[cfg(windows)]
fn directory_folds_case(directory: &Path) -> Option<bool> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_CASE_SENSITIVE_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
        FileCaseSensitiveInfo, GetFileInformationByHandleEx,
    };
    let directory = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(directory)
        .ok()?;
    let mut information = FILE_CASE_SENSITIVE_INFO::default();
    // SAFETY: the live directory handle and initialized output structure
    // remain valid for the duration of the call.
    let status = unsafe {
        GetFileInformationByHandleEx(
            directory.as_raw_handle().cast(),
            FileCaseSensitiveInfo,
            (&mut information as *mut FILE_CASE_SENSITIVE_INFO).cast(),
            std::mem::size_of::<FILE_CASE_SENSITIVE_INFO>() as u32,
        )
    };
    // FILE_CS_FLAG_CASE_SENSITIVE_DIR is bit zero.
    (status != 0).then_some(information.Flags & 1 == 0)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn directory_folds_case(_directory: &Path) -> Option<bool> {
    None
}

/// Whether a command search may execute what `path` names, following links:
/// a regular file this process may execute. `None` means the host could not
/// say; Windows selects executables by extension, not by permission.
pub fn observe_executable(path: &str) -> Option<bool> {
    let metadata = fs::metadata(path).ok()?;
    executable_file(path, &metadata)
}

/// An execute bit for another class of user is not permission for this one:
/// a file of mode 0654 owned by this user does not run, and a shell's search
/// passes over it. The kernel's own check answers for this process's
/// effective identity, its groups and any access control list.
#[cfg(unix)]
fn executable_file(path: &str, metadata: &fs::Metadata) -> Option<bool> {
    if !metadata.is_file() {
        return Some(false);
    }
    let path = std::ffi::CString::new(path).ok()?;
    // SAFETY: `path` is a NUL-terminated string that outlives the call.
    let status =
        unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), libc::X_OK, libc::AT_EACCESS) };
    Some(status == 0)
}

#[cfg(not(unix))]
fn executable_file(_path: &str, _metadata: &fs::Metadata) -> Option<bool> {
    None
}

fn entry_path(path: &Path) -> Result<AbsolutePath, ObservationFailure> {
    let Some(name) = path.file_name() else {
        return fs::canonicalize(path)
            .map_err(|error| map_io_error(&error))
            .and_then(|path| absolute_from_path(&path));
    };
    let parent = path.parent().ok_or(ObservationFailure::InvalidPath)?;
    let parent = match fs::canonicalize(parent) {
        Ok(parent) => absolute_from_path(&parent)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => missing_realpath(parent)?,
        Err(error) => return Err(map_io_error(&error)),
    };
    absolute_from_path(&Path::new(parent.as_str()).join(name))
}

#[cfg(unix)]
pub(crate) fn has_multiple_links(
    _path: &Path,
    metadata: &fs::Metadata,
) -> Result<bool, ObservationFailure> {
    use std::os::unix::fs::MetadataExt;
    Ok(metadata.nlink() > 1)
}

#[cfg(windows)]
pub(crate) fn has_multiple_links(
    path: &Path,
    _metadata: &fs::Metadata,
) -> Result<bool, ObservationFailure> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let file = fs::File::open(path).map_err(|error| map_io_error(&error))?;
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // The file owns this valid handle for the duration of the call, and the
    // output pointer refers to an initialized value of the required type.
    let succeeded =
        unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut information) };
    if succeeded == 0 {
        return Err(map_io_error(&io::Error::last_os_error()));
    }
    Ok(information.nNumberOfLinks > 1)
}

// wasm (homepage demo) never observes a real filesystem; fulfillment there
// reports the fact as unavailable rather than guessing
#[cfg(not(any(unix, windows)))]
pub(crate) fn has_multiple_links(
    _path: &Path,
    _metadata: &fs::Metadata,
) -> Result<bool, ObservationFailure> {
    Err(ObservationFailure::Unavailable)
}

/// A file with several names has no single path identity, except the running
/// nah binary: whichever name reaches it, it is the executable nah runs from,
/// so that canonical path identifies it. Cargo's `target/debug/nah` is such a
/// hard link on Linux.
#[cfg(unix)]
fn running_executable(metadata: &fs::Metadata) -> Option<AbsolutePath> {
    use std::os::unix::fs::MetadataExt;
    let executable = fs::canonicalize(std::env::current_exe().ok()?).ok()?;
    let running = fs::metadata(&executable).ok()?;
    (running.dev() == metadata.dev() && running.ino() == metadata.ino())
        .then(|| absolute_from_path(&executable).ok())
        .flatten()
}

#[cfg(not(unix))]
fn running_executable(_metadata: &fs::Metadata) -> Option<AbsolutePath> {
    None
}

fn missing_realpath(path: &Path) -> Result<AbsolutePath, ObservationFailure> {
    missing_realpath_with_depth(path, 0)
}

fn missing_realpath_with_depth(
    path: &Path,
    depth: usize,
) -> Result<AbsolutePath, ObservationFailure> {
    if depth >= 40 {
        return Err(ObservationFailure::InvalidPath);
    }
    let mut ancestor = path;
    loop {
        match fs::canonicalize(ancestor) {
            Ok(real_ancestor) => {
                #[cfg(any(target_os = "macos", test))]
                {
                    let metadata = fs::symlink_metadata(&real_ancestor)
                        .map_err(|error| map_io_error(&error))?;
                    if crate::io_paths::dataless(&real_ancestor, &metadata) {
                        return Err(ObservationFailure::Unavailable);
                    }
                }
                let suffix = path
                    .strip_prefix(ancestor)
                    .map_err(|_| ObservationFailure::InvalidPath)?;
                return absolute_from_path(&lexically_normalize(&real_ancestor.join(suffix)));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if fs::symlink_metadata(ancestor)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink())
                {
                    let link = fs::read_link(ancestor).map_err(|error| map_io_error(&error))?;
                    let target = if link.is_absolute() {
                        link
                    } else {
                        ancestor
                            .parent()
                            .ok_or(ObservationFailure::InvalidPath)?
                            .join(link)
                    };
                    let real_target = missing_realpath_with_depth(&target, depth + 1)?;
                    let suffix = path
                        .strip_prefix(ancestor)
                        .map_err(|_| ObservationFailure::InvalidPath)?;
                    return absolute_from_path(&lexically_normalize(
                        &Path::new(real_target.as_str()).join(suffix),
                    ));
                }
                ancestor = ancestor.parent().ok_or(ObservationFailure::InvalidPath)?;
            }
            Err(error) => return Err(map_io_error(&error)),
        }
    }
}

fn lexically_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn path_kind(metadata: &fs::Metadata) -> PathKind {
    let file_type = metadata.file_type();
    if is_reparse_point(metadata) || file_type.is_symlink() {
        PathKind::Symlink
    } else if file_type.is_file() {
        PathKind::File
    } else if file_type.is_dir() {
        PathKind::Directory
    } else if is_fifo(&file_type) {
        PathKind::Fifo
    } else {
        PathKind::Other
    }
}

#[cfg(unix)]
fn is_fifo(file_type: &fs::FileType) -> bool {
    use std::os::unix::fs::FileTypeExt;
    file_type.is_fifo()
}

#[cfg(not(unix))]
fn is_fifo(_file_type: &fs::FileType) -> bool {
    false
}
