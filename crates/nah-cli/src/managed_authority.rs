//! The root gate on Nah's authority commands in managed mode.
//!
//! A managed machine keeps one root-owned set of authority state (rule
//! switches, the nap) in the managed directory, so only root changes it, and
//! only from a program no agent account can have rewritten: the running
//! program's real path and every ancestor must pass the owned-path check with
//! owner root ([`crate::state_protection::check_owned_path`]). This replaces a
//! user install's operator-terminal check (`dispatch::require_operator_terminal`),
//! which any pseudo-terminal satisfies. The operator runs these commands with
//! `sudo` from an account the agent does not control; Nah never runs `sudo`
//! itself, and the TUI only prints the command ([`operator_command`]).
//!
//! Every managed writer of authority state takes a [`ManagedRoot`], which
//! only [`require_managed_root`] grants. The managed installers, which may
//! run before any managed install exists, pass the same gate through
//! [`require_root_program`].

use std::path::{Path, PathBuf};

use crate::managed_mode::ManagedInstall;
use crate::state_protection::{OwnedPathError, check_owned_path};

/// Proof that this process may write `install`'s authority state: it runs as
/// root, from a program that passes the owned-path check.
pub(crate) struct ManagedRoot<'a> {
    install: &'a ManagedInstall,
}

impl<'a> ManagedRoot<'a> {
    pub(crate) const fn install(&self) -> &'a ManagedInstall {
        self.install
    }
}

/// Grants [`ManagedRoot`] to this process for `install`, or refuses with
/// `managed-not-root` or `managed-program-path-writable`. `arguments` are the
/// command's words after `nah`, which the refusal repeats as the command to
/// run from the operator account.
pub(crate) fn require_managed_root<'a>(
    install: &'a ManagedInstall,
    arguments: &[String],
) -> Result<ManagedRoot<'a>, String> {
    check_managed_root(install, arguments, effective_uid(), running_program())
}

/// Why the root gate refused: its stable code (`managed-not-root` or
/// `managed-program-path-writable`) and what to do instead.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RootGateRefusal {
    pub(crate) code: &'static str,
    pub(crate) detail: String,
}

impl std::fmt::Display for RootGateRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "managed install refused: {}: {}",
            self.detail, self.code
        )
    }
}

/// The root gate for a command that may run before any managed install
/// exists, such as `hook <runtime> install --managed`: this process must
/// run as `owner` (root in production) from `program`, which must pass the
/// owned-path check for that owner.
pub(crate) fn require_root_program(
    owner: u32,
    program: &Path,
    arguments: &[String],
) -> Result<(), RootGateRefusal> {
    check_root_program(owner, arguments, effective_uid(), Some(program.to_owned()))
}

/// The gate for `install`'s authority state, with the effective uid and the
/// running program injected ([`check_root_program`]).
fn check_managed_root<'a>(
    install: &'a ManagedInstall,
    arguments: &[String],
    effective_uid: u32,
    program: Option<PathBuf>,
) -> Result<ManagedRoot<'a>, String> {
    check_root_program(install.owner(), arguments, effective_uid, program)
        .map(|()| ManagedRoot { install })
        .map_err(|refusal| refusal.to_string())
}

/// The gate itself: `owner` (root in production) must be the effective
/// uid, and the program must pass the owned-path check for that owner and
/// be a regular file.
fn check_root_program(
    owner: u32,
    arguments: &[String],
    effective_uid: u32,
    program: Option<PathBuf>,
) -> Result<(), RootGateRefusal> {
    let checked = program
        .as_deref()
        .map(|program| checked_program(program, owner));
    if effective_uid != owner {
        let run = match &checked {
            Some(Ok(real)) => format!(
                "run `{}` from the operator account",
                operator_command_line(real, arguments)
            ),
            _ => "run it with sudo from the operator account, naming the root-owned managed program by its absolute path".to_owned(),
        };
        return Err(RootGateRefusal {
            code: "managed-not-root",
            detail: format!(
                "`nah {}` changes this machine's authority state, which only root may change; {run}",
                arguments.join(" ")
            ),
        });
    }
    match checked {
        Some(Ok(_)) => Ok(()),
        Some(Err((real, error))) => Err(RootGateRefusal {
            code: "managed-program-path-writable",
            detail: format!(
                "the running program {} must be root-owned and reached only through root-owned, unwritable directories ({error})",
                real.display()
            ),
        }),
        None => Err(RootGateRefusal {
            code: "managed-program-path-writable",
            detail: "the running program's path is unavailable".to_owned(),
        }),
    }
}

/// The command the operator runs for `arguments` (the words after `nah`):
/// `sudo` and the running program's real path. `Err` names why the running
/// program cannot be the managed one, ending with
/// `managed-program-path-writable`; no command naming it would pass the gate.
pub(crate) fn operator_command(
    install: &ManagedInstall,
    arguments: &[String],
) -> Result<String, String> {
    let program = running_program().ok_or_else(|| {
        "this program's path is unavailable: managed-program-path-writable".to_owned()
    })?;
    match checked_program(&program, install.owner()) {
        Ok(real) => Ok(operator_command_line(&real, arguments)),
        Err((real, error)) => Err(format!(
            "{} is not the root-owned managed program ({error}); run the managed program with sudo from the operator account: managed-program-path-writable",
            real.display()
        )),
    }
}

/// The program's real path once it passes the owned-path check and is a
/// regular file; otherwise the path to name and why it failed.
fn checked_program(program: &Path, owner: u32) -> Result<PathBuf, (PathBuf, OwnedPathError)> {
    let real = std::fs::canonicalize(program).unwrap_or_else(|_| program.to_owned());
    match check_owned_path(program, owner) {
        Ok((real, metadata)) if metadata.is_file() => Ok(real),
        Ok((real, _)) => Err((real.clone(), OwnedPathError::NotRegularFile(real))),
        Err(error) => Err((real, error)),
    }
}

/// `sudo <program> <arguments>`, each word quoted for a POSIX shell only
/// where it needs it.
fn operator_command_line(program: &Path, arguments: &[String]) -> String {
    std::iter::once("sudo".to_owned())
        .chain(std::iter::once(operator_word(&program.to_string_lossy())))
        .chain(arguments.iter().map(|word| operator_word(word)))
        .collect::<Vec<_>>()
        .join(" ")
}

fn operator_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-=+:,@".contains(&byte));
    if plain {
        word.to_owned()
    } else {
        crate::commands::quote_posix_shell_word(word)
    }
}

/// Whether this process runs as `install`'s owner, root in production, and
/// so may change its authority state once [`require_managed_root`] passes.
pub(crate) fn runs_as_owner(install: &ManagedInstall) -> bool {
    effective_uid() == install.owner()
}

fn running_program() -> Option<PathBuf> {
    std::env::current_exe().ok()
}

fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The real uid: the account whose hook is running, which a managed nap
/// names and whose account home holds its wake marker.
pub(crate) fn real_uid() -> u32 {
    // SAFETY: `getuid` has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Root, from a program the owner alone can write, passes; any other
    /// effective uid, or a program another account could have rewritten,
    /// is refused with its stable code.
    #[test]
    fn managed_root_gate_needs_the_owner_and_an_owned_program() {
        let fixture = crate::managed_mode::test_fixture_directory();
        let install = crate::managed_mode::test_install(fixture.path(), &[]);
        let owner = install.owner();
        let bin = fixture.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let program = bin.join("nah");
        std::fs::write(&program, "").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let arguments = words(&["rule", "off", "work/stash-clear"]);
        let gate = |euid, program: Option<PathBuf>| {
            check_managed_root(&install, &arguments, euid, program).map(|_| ())
        };

        assert_eq!(gate(owner, Some(program.clone())), Ok(()));

        let not_root = gate(owner + 1, Some(program.clone())).unwrap_err();
        assert!(
            not_root.starts_with("managed install refused:"),
            "{not_root}"
        );
        assert!(not_root.ends_with(": managed-not-root"), "{not_root}");
        // The refusal names the command to run, with this program's real
        // path and the same arguments.
        let real = std::fs::canonicalize(&program).unwrap();
        assert!(
            not_root.contains(&format!(
                "sudo {} rule off work/stash-clear",
                real.display()
            )),
            "{not_root}"
        );

        // A writable program, then a writable directory on its path, then a
        // link to it from a directory anyone could write.
        for (path, mode) in [(&program, 0o775), (&bin, 0o777)] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            let refused = gate(owner, Some(program.clone())).unwrap_err();
            assert!(refused.starts_with("managed install refused:"), "{refused}");
            assert!(
                refused.ends_with(": managed-program-path-writable"),
                "{refused}"
            );
            assert!(refused.contains(&real.display().to_string()), "{refused}");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(
            gate(owner, None)
                .unwrap_err()
                .ends_with(": managed-program-path-writable")
        );
        // A directory is not a program.
        assert!(
            gate(owner, Some(bin.clone()))
                .unwrap_err()
                .ends_with(": managed-program-path-writable")
        );
    }

    #[test]
    fn operator_command_quotes_only_words_that_need_it() {
        assert_eq!(
            operator_command_line(
                Path::new("/opt/nah/bin/nah"),
                &words(&["nap", "--user", "agents", "work"])
            ),
            "sudo /opt/nah/bin/nah nap --user agents work"
        );
        assert_eq!(
            operator_command_line(Path::new("/Applications/My Nah/nah"), &words(&["it's"])),
            "sudo '/Applications/My Nah/nah' 'it'\"'\"'s'"
        );
    }
}
