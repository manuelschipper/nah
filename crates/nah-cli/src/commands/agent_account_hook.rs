//! `sudo /opt/nah/bin/nah hook <runtime> install|uninstall --user NAME`: root
//! changes an agent account's own user-level hook wiring. On a managed machine
//! that account's `uninstall` and `install --fail-open` need root, and root's
//! own `HOME` names root's files, not the account's.
//!
//! After the root gate, the process becomes the account for good
//! ([`become_agent_account`]): its groups, gid and uid, a login-like
//! environment and its home as the working directory. The ordinary user
//! installer then runs as if the account had run it, so every file it opens
//! is checked against the account's permissions (root never writes through a
//! link the account planted) and keeps the account as owner. The installer
//! reads the account's default runtime locations: a `CODEX_HOME` or
//! `XDG_CONFIG_HOME` the account sets in its own shell is not seen.

use std::ffi::CString;

use super::managed_installation::account_by_name;

/// Makes this process the agent account `name` for the rest of its life,
/// once it has passed the root gate: running as root, from a root-owned
/// program (`managed-not-root`, `managed-program-path-writable`).
/// `arguments` are the command's words after `nah`, which a refusal repeats.
pub(crate) fn become_agent_account(name: &str, arguments: &[String]) -> Result<(), String> {
    let program = std::env::current_exe().map_err(
        |_| "the running program's path is unavailable: nah-executable-path-unavailable",
    )?;
    crate::managed_authority::require_root_program(
        crate::managed_mode::ROOT_UID,
        &program,
        arguments,
    )
    .map_err(|refusal| format!("{}: {}", refusal.detail, refusal.code))?;
    let account = account_by_name(name)?.ok_or_else(|| {
        format!("account `{name}` is not in the account database: managed-user-unknown")
    })?;
    if account.uid == crate::managed_mode::ROOT_UID {
        return Err(format!(
            "`--user` names the agent account whose hook changes, and `{name}` is root: hook-user-is-root"
        ));
    }
    let switch_failed = || format!("could not become account `{name}`: hook-user-switch-failed");
    let c_name = CString::new(name).map_err(|_| switch_failed())?;
    // SAFETY: plain system calls on values that outlive them. Groups first,
    // then the gid, then the uid, since giving up root ends the right to
    // change the others. `setuid` as root sets the real, effective and saved
    // uid, so the process cannot become root again.
    let switched = unsafe {
        libc::initgroups(c_name.as_ptr(), account.gid as _) == 0
            && libc::setgid(account.gid) == 0
            && libc::setuid(account.uid) == 0
            && libc::getuid() == account.uid
            && libc::geteuid() == account.uid
    };
    if !switched {
        return Err(switch_failed());
    }
    let home = account.home.clone();
    for (variable, _) in std::env::vars_os() {
        // SAFETY: a CLI command runs on the main thread alone, and nothing
        // reads the environment while it changes.
        unsafe { std::env::remove_var(variable) };
    }
    // SAFETY: as above.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("USER", name);
        std::env::set_var("LOGNAME", name);
        std::env::set_var("PATH", "/usr/bin:/bin");
    }
    std::env::set_current_dir(&home).map_err(|_| {
        format!(
            "account `{name}`'s home {} is unavailable: hook-user-home-unavailable",
            home.display()
        )
    })
}
