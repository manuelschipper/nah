//! The append-only record files of a managed install's tamper evidence: the
//! system append-only flag and the one way Nah opens such a file.
//!
//! The flag is `chattr +a` (`FS_APPEND_FL`) on Linux and `chflags sappnd`
//! (`SF_APPEND`) on macOS. Only root sets or clears it, and on a running
//! machine; while it is set nobody, the file's owner included, can truncate,
//! rewrite, rename, delete or change the mode of the file, and every write
//! lands at its end. Nah never uses the immutable flags (`chattr +i`,
//! `schg`), which macOS lets no one clear without recovery mode.
//!
//! Each file belongs to its agent account, mode 0600, in a root-owned
//! directory, so the account's hook can append and read it and nothing else.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

/// Which append-only flag Nah sets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AppendOnlyFlag {
    /// The system flag, which only root sets or clears: production.
    System,
    /// A flag the test's own account can set: macOS `uappnd`. Linux has no
    /// such flag, so a Linux test sets none.
    #[cfg(test)]
    Owner,
}

/// Sets (`on`) or clears the append-only `flag` on `file`. Clearing also
/// clears the other append-only flag a test may have set.
pub(crate) fn set_append_only_flag(
    file: &File,
    flag: AppendOnlyFlag,
    on: bool,
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{IFlags, ioctl_getflags, ioctl_setflags};

        #[cfg(test)]
        if flag == AppendOnlyFlag::Owner {
            return Ok(());
        }
        let _ = flag;
        let flags = ioctl_getflags(file)?;
        let wanted = if on {
            flags.union(IFlags::APPEND)
        } else {
            flags.difference(IFlags::APPEND)
        };
        if wanted != flags {
            ioctl_setflags(file, wanted)?;
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        use std::os::macos::fs::MetadataExt as _;

        let current = file.metadata()?.st_flags();
        let bit = match flag {
            AppendOnlyFlag::System => libc::SF_APPEND,
            #[cfg(test)]
            AppendOnlyFlag::Owner => libc::UF_APPEND,
        };
        let wanted = if on {
            current | bit
        } else {
            current & !(libc::SF_APPEND | libc::UF_APPEND)
        };
        if wanted == current {
            return Ok(());
        }
        // SAFETY: the descriptor is open for the call and `fchflags` reads
        // nothing else.
        if unsafe { libc::fchflags(file.as_raw_fd(), wanted) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

/// Whether `file` carries an append-only flag.
pub(crate) fn has_append_only_flag(file: &File) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        Ok(rustix::fs::ioctl_getflags(file)?.contains(rustix::fs::IFlags::APPEND))
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as _;

        Ok(file.metadata()?.st_flags() & (libc::SF_APPEND | libc::UF_APPEND) != 0)
    }
}

/// Whether `file` carries the append-only `flag` as Nah sets it. A Linux
/// test's owner flag sets nothing, so it always does.
pub(crate) fn carries_append_only_flag(file: &File, flag: AppendOnlyFlag) -> std::io::Result<bool> {
    #[cfg(all(test, target_os = "linux"))]
    if flag == AppendOnlyFlag::Owner {
        return Ok(true);
    }
    let _ = flag;
    has_append_only_flag(file)
}

/// How long an opener retries a record file that is missing, which happens
/// only for the moment the rotation job moves the old file aside.
const ROTATION_GAP_WAIT: Duration = Duration::from_millis(20);

/// Why an append-only record file could not be opened or written. Each
/// message ends with its stable code.
pub(crate) fn record_file_error(path: &Path, why: &str, code: &str) -> String {
    format!("{}: {why}: {code}", path.display())
}

/// Opens the record file at `path` without creating or following a link,
/// for appending (`append`) or reading. The file must be a regular file with
/// one link. Nah takes no lock on it, so the account cannot stall its own
/// hook by holding one: each append is one `O_APPEND` write of whole lines,
/// which lands whole at the end. An append that opened the file just before
/// the rotation job moved it aside lands in the archive, which keeps it.
/// `give_up` bounds the wait for the moment rotation leaves no file.
pub(crate) fn open_append_only_record(
    path: &Path,
    append: bool,
    give_up: Instant,
) -> Result<File, String> {
    let started = Instant::now();
    let file = loop {
        let opened = OpenOptions::new()
            .read(true)
            .append(append)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path);
        match opened {
            Ok(file) => break file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if started.elapsed() < ROTATION_GAP_WAIT && Instant::now() < give_up {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                return Err(record_file_error(
                    path,
                    "absent; root sets the files up with `nah tamper-evidence on`",
                    "tamper-evidence-record-missing",
                ));
            }
            Err(error) => {
                return Err(record_file_error(
                    path,
                    &format!("cannot be opened ({error})"),
                    "tamper-evidence-record-io",
                ));
            }
        }
    };
    let metadata = file.metadata().map_err(|error| {
        record_file_error(path, &error.to_string(), "tamper-evidence-record-io")
    })?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(record_file_error(
            path,
            "not a regular file with one link",
            "tamper-evidence-record-unsafe",
        ));
    }
    Ok(file)
}

/// Appends `line` (one JSON value, no newline) to a record file opened by
/// [`open_append_only_record`] for appending, as one write. A last line
/// left without its newline, by a writer that stopped or by anyone else,
/// is ended first, so it stays a line of its own. Returns a note when the
/// file has lost its append-only flag, which the caller reports.
pub(crate) fn append_record_line(
    path: &Path,
    file: &mut File,
    line: &[u8],
) -> Result<Option<String>, String> {
    let io = |error: std::io::Error| {
        record_file_error(path, &error.to_string(), "tamper-evidence-record-io")
    };
    let length = file.metadata().map_err(io)?.len();
    let mut bytes = Vec::with_capacity(line.len() + 2);
    if length > 0 {
        let mut last = [0_u8; 1];
        file.seek(SeekFrom::Start(length - 1)).map_err(io)?;
        file.read_exact(&mut last).map_err(io)?;
        if last[0] != b'\n' {
            bytes.push(b'\n');
        }
    }
    bytes.extend_from_slice(line);
    bytes.push(b'\n');
    file.write_all(&bytes).map_err(io)?;
    Ok((!has_append_only_flag(file).map_err(io)?).then(|| {
        record_file_error(
            path,
            "written, but it is not append-only, so this account can change it",
            "tamper-evidence-record-not-append-only",
        )
    }))
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    /// An append-only record keeps every line and refuses truncation; a
    /// torn last line stays a line of its own; and a file without the flag
    /// is written and reported.
    #[test]
    fn append_only_record_keeps_every_line_and_reports_a_missing_flag() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        std::fs::write(&path, b"{\"torn\":").unwrap();
        let give_up = || Instant::now() + Duration::from_millis(200);

        let mut file = open_append_only_record(&path, true, give_up()).unwrap();
        let note = append_record_line(&path, &mut file, b"{\"n\":1}").unwrap();
        assert!(
            note.as_deref()
                .is_some_and(|note| note.ends_with("tamper-evidence-record-not-append-only")),
            "{note:?}"
        );
        drop(file);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"{\"torn\":\n{\"n\":1}\n".to_vec()
        );

        // macOS lets the test's own account set `uappnd`, which behaves as
        // the system flag does for everyone but root; Linux has no flag a
        // test can set.
        #[cfg(target_os = "macos")]
        {
            let file = File::open(&path).unwrap();
            set_append_only_flag(&file, AppendOnlyFlag::Owner, true).unwrap();
            assert!(has_append_only_flag(&file).unwrap());
            let mut appended = open_append_only_record(&path, true, give_up()).unwrap();
            assert_eq!(
                append_record_line(&path, &mut appended, b"{\"n\":2}"),
                Ok(None)
            );
            drop(appended);
            assert!(
                OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&path)
                    .is_err()
            );
            assert!(std::fs::remove_file(&path).is_err());
            assert!(std::fs::rename(&path, directory.path().join("moved")).is_err());
            set_append_only_flag(&file, AppendOnlyFlag::Owner, false).unwrap();
            assert!(!has_append_only_flag(&file).unwrap());
            assert!(std::fs::read(&path).unwrap().ends_with(b"{\"n\":2}\n"));
        }

        // A link is not followed, and a missing file names its code.
        let link = directory.path().join("link.jsonl");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            open_append_only_record(&link, true, give_up())
                .unwrap_err()
                .ends_with("tamper-evidence-record-io")
        );
        assert!(
            open_append_only_record(&directory.path().join("absent"), false, give_up())
                .unwrap_err()
                .ends_with("tamper-evidence-record-missing")
        );
    }
}
