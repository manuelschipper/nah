//! Finds and runs OpenClaw's CLI, the owner of OpenClaw's config, plugin
//! install records and plugin reports.
//!
//! The CLI is an npm shim under the account's npm prefix, which the caller's
//! `PATH` usually names. `sudo nah hook openclaw install --user NAME` runs
//! as the account with `PATH=/usr/bin:/bin`, so the search continues on the
//! `PATH` the account's login shell builds, run as that account.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
#[cfg(unix)]
use std::time::Duration;

use serde_json::Value;

/// How long the account's login shell may take to print its `PATH`.
#[cfg(unix)]
const LOGIN_SHELL_PATH_DEADLINE: Duration = Duration::from_secs(10);

/// The line prefix under which the login shell prints its `PATH`, apart from
/// anything its startup files print.
#[cfg(unix)]
const LOGIN_PATH_MARKER: &str = "nah-openclaw-login-path=";

/// OpenClaw's `config get` failure for a path the config does not set.
const UNSET_CONFIG_PATH: &str = "Config path is valid but unset:";

/// OpenClaw's CLI, found on the caller's `PATH` or the account's login
/// `PATH`, with the `PATH` it runs under so its `node` resolves too.
pub(super) struct OpenClawCli {
    program: PathBuf,
    search_path: OsString,
}

impl OpenClawCli {
    /// Finds `openclaw` on the caller's `PATH`, then on the `PATH` the
    /// account's login shell sets.
    pub(super) fn locate() -> Result<Self, String> {
        let caller_path = std::env::var_os("PATH").unwrap_or_default();
        if let Some(program) = find_openclaw(&caller_path) {
            return Ok(Self {
                program,
                search_path: caller_path,
            });
        }
        let login_path = login_shell_path()?;
        let program = find_openclaw(&login_path).ok_or_else(|| {
            "`openclaw` is on neither this PATH nor the account's login-shell PATH, and nah records its plugin with OpenClaw's CLI: openclaw-cli-not-found".to_owned()
        })?;
        let mut search_path = caller_path;
        search_path.push(":");
        search_path.push(login_path);
        Ok(Self {
            program,
            search_path,
        })
    }

    /// Runs `openclaw ARGUMENTS`; Err names the command and what OpenClaw
    /// printed.
    pub(super) fn run(&self, arguments: &[&OsStr]) -> Result<(), String> {
        let output = self.output(arguments)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(failure(arguments, &output))
        }
    }

    /// The `plugins` section of OpenClaw's config, as `openclaw config get`
    /// reads it (JSON5 and `$include` resolved); an empty object when unset.
    pub(super) fn plugins_config(&self) -> Result<Value, String> {
        let arguments = ["config", "get", "plugins", "--json"].map(OsStr::new);
        let output = self.output(&arguments)?;
        let value: Option<Value> = serde_json::from_slice(&output.stdout).ok();
        if output.status.success() {
            return value.ok_or_else(|| failure(&arguments, &output));
        }
        match value
            .as_ref()
            .and_then(|value| value.pointer("/error/message"))
            .and_then(Value::as_str)
        {
            Some(message) if message.starts_with(UNSET_CONFIG_PATH) => {
                Ok(Value::Object(Default::default()))
            }
            _ => Err(failure(&arguments, &output)),
        }
    }

    /// OpenClaw's report on plugin `id`, with this CLI process loading its
    /// module and the running Gateway's state when one answers.
    pub(super) fn plugin_report(&self, id: &str) -> Result<Value, String> {
        let arguments = ["plugins", "inspect", id, "--runtime", "--json"].map(OsStr::new);
        let output = self.output(&arguments)?;
        if !output.status.success() {
            return Err(failure(&arguments, &output));
        }
        serde_json::from_slice(&output.stdout).map_err(|_| failure(&arguments, &output))
    }

    fn output(&self, arguments: &[&OsStr]) -> Result<Output, String> {
        Command::new(&self.program)
            .args(arguments)
            .env("PATH", &self.search_path)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| {
                format!(
                    "`{}` could not run ({error}): openclaw-cli-failed",
                    self.program.display()
                )
            })
    }
}

fn failure(arguments: &[&OsStr], output: &Output) -> String {
    let words = arguments
        .iter()
        .map(|argument| argument.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    let printed = if output.stderr.iter().any(|byte| !byte.is_ascii_whitespace()) {
        &output.stderr
    } else {
        &output.stdout
    };
    format!(
        "`openclaw {words}` failed: {}: openclaw-cli-failed",
        String::from_utf8_lossy(printed).trim()
    )
}

/// The first executable `openclaw` in the directories of `search_path`.
fn find_openclaw(search_path: &OsStr) -> Option<PathBuf> {
    std::env::split_paths(search_path)
        .map(|directory| directory.join("openclaw"))
        .find(|candidate| is_executable_file(candidate))
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// The `PATH` the account's login shell (its account-database shell, run
/// with `-l` as this process's account) sets after its startup files.
///
/// Unix-only: the lookup reads the account database (`getpwuid_r`) and runs
/// a POSIX login shell, neither of which Windows has; there an npm shim is
/// found on the caller's `PATH` or not at all.
#[cfg(unix)]
fn login_shell_path() -> Result<OsString, String> {
    use std::io::Read;
    use std::os::unix::ffi::OsStringExt;
    use std::time::Instant;

    let shell = account_login_shell()?;
    let mut child = Command::new(&shell)
        .args([
            "-l",
            "-c",
            &format!(r#"printf '\n{LOGIN_PATH_MARKER}%s\n' "$PATH""#),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| {
            format!(
                "the login shell `{}` could not run ({error}): openclaw-login-shell-failed",
                shell.display()
            )
        })?;
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let reader = std::thread::spawn(move || {
        let mut printed = Vec::new();
        stdout.read_to_end(&mut printed).map(|_| printed)
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < LOGIN_SHELL_PATH_DEADLINE => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "the login shell `{}` did not print its PATH within {} seconds: openclaw-login-shell-failed",
                    shell.display(),
                    LOGIN_SHELL_PATH_DEADLINE.as_secs()
                ));
            }
        }
    };
    let printed = reader.join().ok().and_then(Result::ok).unwrap_or_default();
    let path = printed
        .split(|byte| *byte == b'\n')
        .filter_map(|line| line.strip_prefix(LOGIN_PATH_MARKER.as_bytes()))
        .next_back()
        .filter(|_| status.success());
    path.map(|path| OsString::from_vec(path.to_vec()))
        .ok_or_else(|| {
            format!(
                "the login shell `{}` did not print its PATH: openclaw-login-shell-failed",
                shell.display()
            )
        })
}

#[cfg(not(unix))]
fn login_shell_path() -> Result<OsString, String> {
    Err("`openclaw` is not on PATH, and nah records its plugin with OpenClaw's CLI: openclaw-cli-not-found".to_owned())
}

/// This process's account's shell, from the account database.
#[cfg(unix)]
fn account_login_shell() -> Result<PathBuf, String> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    let lookup_failed = || {
        "this account's login shell could not be looked up: openclaw-login-shell-failed".to_owned()
    };
    let mut buffer = vec![0_u8; 4096];
    loop {
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: entry and buffer are writable for the call, and the
        // reentrant form writes only into them; both outlive every read below.
        let status = unsafe {
            libc::getpwuid_r(
                libc::getuid(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || found.is_null() {
            return Err(lookup_failed());
        }
        // SAFETY: a successful lookup points `pw_shell` at a NUL-terminated
        // string inside `buffer`, or leaves it null.
        let shell = unsafe {
            let shell = (*found).pw_shell;
            (!shell.is_null())
                .then(|| PathBuf::from(OsStr::from_bytes(CStr::from_ptr(shell).to_bytes())))
        };
        return shell
            .filter(|shell| shell.is_absolute())
            .ok_or_else(lookup_failed);
    }
}
