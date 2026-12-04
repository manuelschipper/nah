//! Inspects and removes the user-level Cline hook scripts of Nah 1.x.

use std::path::{Path, PathBuf};

use nah_proto::ctx::{AbsolutePath, Platform};

use crate::{live_state, runtime::FailurePolicy};

use super::super::RuntimeMutation;
use super::super::hook_paths::{
    HookLockErrorCodes, acquire_hook_lock_in_unlinked_directory, reject_hook_path_symlink,
};
use super::super::shell_word::quote_posix_shell_word;
use super::RetiredWiringStatus;

/// The hook events Nah installed a script for: the first decided.
const EVENTS: [&str; 2] = ["PreToolUse", "PostToolUse"];

pub(super) fn uninstall() -> Result<RuntimeMutation, String> {
    let platform = live_state::host_platform();
    let home = live_state::session_home(platform)?;
    let home = Path::new(home.as_str());
    let path = uninstall_cline_hook(home, platform, documents_paths(home)?)?;
    Ok(RuntimeMutation::new(false, "Cline hook", path, None))
}

/// Reports owned wiring and edited hooks needing manual removal, without
/// changing configuration.
pub(super) fn cline_hook_status(
    home: &AbsolutePath,
    platform: Platform,
) -> Result<RetiredWiringStatus, String> {
    let home = Path::new(home.as_str());
    let directories = cline_hook_directories(home, documents_paths(home)?);
    let scan = inspect_or_remove_cline_hooks(&directories, platform, false)?;
    match (scan.first_owned, scan.conflict) {
        (Some(_), conflict) => Ok(RetiredWiringStatus::Present { conflict }),
        (None, Some(conflict)) => Err(conflict),
        (None, None) => Ok(RetiredWiringStatus::Absent),
    }
}

fn uninstall_cline_hook(
    home: &Path,
    platform: Platform,
    documents: Vec<PathBuf>,
) -> Result<PathBuf, String> {
    let directories = cline_hook_directories(home, documents);
    let lock = acquire_hook_lock_in_unlinked_directory(
        &home.join(".nah/cline-hook.lock"),
        &CLINE_HOOK_LOCK_ERRORS,
    )?;
    let scan = inspect_or_remove_cline_hooks(&directories, platform, true)?;
    drop(lock);
    if let Some(conflict) = scan.conflict {
        return Err(conflict);
    }
    Ok(scan
        .first_owned
        .unwrap_or_else(|| directories[0].join(hook_file(EVENTS[0], platform))))
}

fn cline_hook_directories(home: &Path, documents: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut directories: Vec<_> = documents
        .into_iter()
        .map(|path| path.join("Cline/Hooks"))
        .collect();
    // Nah 1.x installed here when its Documents lookup helper failed.
    let legacy_hooks = home.join("Documents/Cline/Hooks");
    if !directories.contains(&legacy_hooks) {
        directories.push(legacy_hooks);
    }
    directories.push(home.join(".cline/hooks"));
    directories
}

struct ClineHookScan {
    first_owned: Option<PathBuf>,
    conflict: Option<String>,
}

/// Finds the first owned hook and reports edited hooks separately, removing
/// each owned hook only for uninstall.
fn inspect_or_remove_cline_hooks(
    directories: &[PathBuf],
    platform: Platform,
    remove: bool,
) -> Result<ClineHookScan, String> {
    for directory in directories {
        for path in [directory.parent().unwrap(), directory] {
            reject_hook_path_symlink(path, "cline-hook-symlink-unsupported")?;
        }
    }
    // Only a script Nah generated exactly is Nah's. A link, or a script
    // without Nah's marker, is the user's and stays without being followed:
    // 1.x wrote only the PreToolUse script, so other events' hooks are the
    // user's. A Nah script someone edited stays too, and is reported so it
    // can be removed by hand.
    let mut changed = Vec::new();
    let mut found = None;
    for event in EVENTS {
        let file = hook_file(event, platform);
        for path in directories.iter().map(|directory| directory.join(&file)) {
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_file() => {}
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return Err("cline-hook-read-failed".into()),
            }
            let configured =
                std::fs::read_to_string(&path).map_err(|_| "cline-hook-read-failed".to_owned())?;
            if is_owned_cline_hook(&configured) {
                if remove {
                    std::fs::remove_file(&path).map_err(|_| "cline-hook-remove-failed")?;
                }
                found.get_or_insert(path);
            } else if configured.contains("Managed by nah: Cline") {
                changed.push(path.display().to_string());
            }
        }
    }
    let conflict = (!changed.is_empty()).then(|| {
        format!(
            "cline-hook-file-conflict: {} changed since nah wrote it; remove it by hand",
            changed.join(", ")
        )
    });
    Ok(ClineHookScan {
        first_owned: found,
        conflict,
    })
}

#[cfg(not(any(target_os = "linux", windows)))]
fn documents_paths(home: &Path) -> Result<Vec<PathBuf>, String> {
    Ok(vec![home.join("Documents")])
}

#[cfg(target_os = "linux")]
fn documents_paths(home: &Path) -> Result<Vec<PathBuf>, String> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| home.join(".config"));
    Ok(match xdg_documents(home, &config)? {
        Some(path) => vec![path],
        // Without an XDG setting, 1.x used Documents when the helper was
        // missing and the home directory when the helper was present.
        None => vec![home.join("Documents"), home.to_owned()],
    })
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn xdg_documents(home: &Path, config: &Path) -> Result<Option<PathBuf>, String> {
    use std::os::unix::ffi::OsStrExt;

    let config = config.join("user-dirs.dirs");
    let failed = || format!("cline-documents-lookup-failed: {}", config.display());
    let contents = match std::fs::read(&config) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(failed()),
    };
    let mut documents = None;
    for line in contents.split(|byte| *byte == b'\n') {
        let Some(value) = line
            .trim_ascii_start()
            .strip_prefix(b"XDG_DOCUMENTS_DIR")
            .and_then(|value| value.trim_ascii_start().strip_prefix(b"="))
        else {
            continue;
        };
        // XDG writes a quoted absolute path or one rooted at $HOME.
        // Decode it as path bytes without evaluating shell code.
        let value = value
            .trim_ascii_start()
            .strip_prefix(b"\"")
            .ok_or_else(failed)?;
        let (mut path, value) = if let Some(suffix) = value
            .strip_prefix(b"$HOME")
            .filter(|suffix| suffix.starts_with(b"/") || suffix.starts_with(b"\""))
        {
            (home.as_os_str().to_owned(), suffix)
        } else if value.starts_with(b"/") {
            (std::ffi::OsString::new(), value)
        } else {
            return Err(failed());
        };
        let mut value = value.iter().copied();
        let mut suffix = Vec::new();
        loop {
            match value.next() {
                Some(b'"') => break,
                Some(b'\\') => suffix.push(value.next().ok_or_else(failed)?),
                Some(byte) => suffix.push(byte),
                None => return Err(failed()),
            }
        }
        if suffix.contains(&0) {
            return Err(failed());
        }
        path.push(std::ffi::OsStr::from_bytes(&suffix));
        documents = Some(PathBuf::from(path));
    }
    Ok(documents)
}

#[cfg(windows)]
fn documents_paths(_home: &Path) -> Result<Vec<PathBuf>, String> {
    use std::os::windows::ffi::OsStringExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Documents, KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath,
    };

    let failed = || "cline-documents-lookup-failed: Windows Documents known folder".to_owned();
    // SAFETY: COM is initialized on this thread and uninitialized below
    // after the caller-owned path allocation is freed.
    unsafe {
        if CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) < 0 {
            return Err(failed());
        }
        let mut path = null_mut();
        let result = SHGetKnownFolderPath(
            &FOLDERID_Documents,
            KF_FLAG_DONT_VERIFY as u32,
            null_mut(),
            &mut path,
        );
        let documents = if result >= 0 && !path.is_null() {
            // The successful call returns a NUL-terminated UTF-16 path.
            let mut len = 0;
            while *path.add(len) != 0 {
                len += 1;
            }
            let wide = std::slice::from_raw_parts(path, len);
            Some(PathBuf::from(std::ffi::OsString::from_wide(wide)))
        } else {
            None
        };
        CoTaskMemFree(path.cast());
        CoUninitialize();
        documents
            .filter(|path| path.is_absolute())
            .map(|path| vec![path])
            .ok_or_else(failed)
    }
}

#[cfg(all(test, unix))]
#[test]
fn removes_hooks_from_redirected_xdg_and_legacy_documents() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let config = home.join("settings");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(
        config.join("user-dirs.dirs"),
        r#"XDG_DOCUMENTS_DIR="$HOME//Données \$ archived""#,
    )
    .unwrap();
    let documents = xdg_documents(home, &config).unwrap().unwrap();
    let script = desired_cline_hook(
        Path::new("/usr/bin/nah"),
        Platform::Linux,
        FailurePolicy::Delegate,
        EVENTS[0],
    )
    .unwrap();
    for folder in ["Données $ archived", "Documents"] {
        let hook = home.join(folder).join("Cline/Hooks/PreToolUse");
        std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
        std::fs::write(&hook, &script).unwrap();
        assert_eq!(
            uninstall_cline_hook(home, Platform::Linux, vec![documents.clone()]).unwrap(),
            hook
        );
        assert!(!hook.exists());
    }
}

#[cfg(all(test, windows))]
#[test]
fn windows_documents_lookup_survives_an_empty_search_path() {
    const DOCUMENTS: &str = "NAH_TEST_CLINE_DOCUMENTS";
    let scratch = tempfile::tempdir().unwrap();
    if let Some(expected) = std::env::var_os(DOCUMENTS) {
        assert_eq!(
            documents_paths(scratch.path()).unwrap(),
            [PathBuf::from(expected)]
        );
        return;
    }

    let documents = documents_paths(scratch.path()).unwrap();
    let current = std::thread::current();
    let test = current.name().expect("libtest names each test's thread");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact"])
        .env("PATH", scratch.path())
        .env(DOCUMENTS, &documents[0])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}"
    );
}

/// The file Cline runs for `event`.
fn hook_file(event: &str, platform: Platform) -> String {
    if platform == Platform::Windows {
        format!("{event}.ps1")
    } else {
        event.to_owned()
    }
}

fn desired_cline_hook(
    executable: &Path,
    platform: Platform,
    policy: FailurePolicy,
    event: &str,
) -> Result<String, String> {
    let executable = executable
        .to_str()
        .ok_or_else(|| "invalid-nah-executable-path".to_owned())?;
    let marker = format!("Managed by nah: Cline {event}");
    if platform == Platform::Windows {
        let executable = executable.replace('\'', "''");
        Ok(format!(
            "# {marker}\n$payload = [Console]::In.ReadToEnd()\n$payload | & '{executable}' hook cline run{}\nexit $LASTEXITCODE\n",
            policy.command_suffix()
        ))
    } else {
        Ok(format!(
            "#!/bin/sh\n# {marker}\nexec {} hook cline run{}\n",
            quote_posix_shell_word(executable),
            policy.command_suffix()
        ))
    }
}

/// Whether `contents` is exactly a hook `desired_hook` generates for some nah
/// executable and failure policy. Any other content makes the script the
/// user's, even with nah's marker.
fn is_owned_cline_hook(contents: &str) -> bool {
    let Some((executable, platform)) = generated_executable(contents) else {
        return false;
    };
    [FailurePolicy::Delegate, FailurePolicy::Block]
        .into_iter()
        .flat_map(|policy| EVENTS.map(|event| (policy, event)))
        .any(|(policy, event)| {
            desired_cline_hook(Path::new(&executable), platform, policy, event)
                .is_ok_and(|hook| hook == contents)
        })
}

/// The unquoted nah executable on a generated hook's command line, with the
/// platform whose script form names it.
fn generated_executable(contents: &str) -> Option<(String, Platform)> {
    let command = contents.lines().nth(2)?;
    if let Some(command) = command.strip_prefix("exec '") {
        let (quoted, _) = command.rsplit_once("' hook cline run")?;
        let executable = quoted.replace("'\"'\"'", "'");
        return executable
            .ends_with("/nah")
            .then_some((executable, Platform::Linux));
    }
    let command = command.strip_prefix("$payload | & '")?;
    let (quoted, _) = command.rsplit_once("' hook cline run")?;
    let executable = quoted.replace("''", "'");
    executable
        .to_ascii_lowercase()
        .ends_with("nah.exe")
        .then_some((executable, Platform::Windows))
}

const CLINE_HOOK_LOCK_ERRORS: HookLockErrorCodes = HookLockErrorCodes {
    invalid_path: "invalid-cline-hook-lock-path",
    failed: "cline-hook-lock-failed",
    permissions: "cline-hook-permissions-failed",
};
