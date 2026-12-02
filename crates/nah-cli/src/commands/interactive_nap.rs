//! The guards or rules an interactive `nah nap` pauses and the confirmation it requires.

use std::collections::BTreeSet;
use std::io::Write;

use nah_proto::decision::ExitCode;
use time::{OffsetDateTime, UtcOffset};

use nah_proto::ctx::Guard;

use crate::args::NapArgs;
use crate::catalog::NAP_ALL;
use crate::live_state;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::managed_mode::ManagedAccount;
use crate::nap::{self, NapMode};

/// Resolves `nah nap` arguments against what `nah guards` lists: a guard or a
/// rule (`guard/rule`). `self` alone is the bare nap.
fn nap_mode(requested: Vec<String>, rules: &[&str]) -> Result<NapMode, String> {
    let requested = requested.into_iter().collect::<BTreeSet<_>>();
    if requested.is_empty() {
        return Ok(NapMode::SelfProtection);
    }
    for whole in [NAP_ALL, Guard::SelfProtection.name()] {
        if requested.contains(whole) {
            if requested.len() > 1 {
                return Err(format!("`{whole}` cannot be combined with other names"));
            }
            return Ok(if whole == NAP_ALL {
                NapMode::All
            } else {
                NapMode::SelfProtection
            });
        }
    }
    for name in &requested {
        if Guard::from_name(name).is_some() || rules.contains(&name.as_str()) {
            continue;
        }
        if let Some(error) = crate::catalog::legacy_name_error(name) {
            return Err(error);
        }
        return Err(format!(
            "unknown guard or rule `{name}`; run `nah guards` to list them"
        ));
    }
    Ok(NapMode::Guards(requested.into_iter().collect()))
}

/// Where a confirmed nap is written, and whom it pauses.
enum NapWriter {
    /// A user install's `~/.nah/nap.json`, for every session of that home.
    User,
    /// The managed nap, written by root for the named agent accounts.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    Managed {
        root: crate::managed_authority::ManagedRoot<'static>,
        accounts: Vec<ManagedAccount>,
    },
}

/// `nah nap`: resolves what to pause and for whom, asks the operator to
/// confirm, and writes the nap. `arguments` are the command's words, which a
/// managed refusal repeats as the `sudo` command to run.
pub(crate) fn run_interactive_nap<R: std::io::BufRead, W: Write, E: Write>(
    args: NapArgs,
    arguments: &[String],
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> u8 {
    let mode = match nap_mode(args.guards, crate::catalog::rule_ids()) {
        Ok(mode) => mode,
        Err(error) => {
            let _ = writeln!(stderr, "nah: {error}");
            return ExitCode::USAGE.value();
        }
    };
    let writer = match nap_writer(&args.users, arguments) {
        Ok(writer) => writer,
        Err(error) => {
            let _ = writeln!(stderr, "nah: {error}");
            return ExitCode::USAGE.value();
        }
    };
    let _ = writeln!(stdout, "{}", nap_prompt(&mode, &applies_to(&writer)));
    let _ = stdout.flush();
    let mut input = String::new();
    if stdin.read_line(&mut input).is_err() {
        let _ = writeln!(stderr, "nah: nap confirmation failed");
        return ExitCode::COMMAND_FAILURE.value();
    }
    if !nap_confirmation(&input) {
        let _ = writeln!(stderr, "nah: nap cancelled");
        return ExitCode::COMMAND_FAILURE.value();
    }
    let platform = live_state::host_platform();
    let result = match &writer {
        NapWriter::User => live_state::account_home(platform)
            .and_then(|home| nap::start(&home, platform, mode).map_err(|error| error.to_string())),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        NapWriter::Managed { root, accounts } => nap::start_managed(
            root,
            mode,
            accounts.iter().map(|account| account.uid).collect(),
        )
        .map_err(|error| error.to_string()),
    };
    match result {
        Ok((active, replaced_other_version)) => {
            if replaced_other_version {
                let _ = writeln!(stdout, "replaced a nap written by another nah version");
            }
            let _ = writeln!(
                stdout,
                "{}",
                nap_result(active.mode(), active.expires_at(), &end_early(&writer))
            );
            0
        }
        Err(error) => {
            let _ = writeln!(stderr, "nah: {error}");
            ExitCode::COMMAND_FAILURE.value()
        }
    }
}

/// The writer this machine's mode gives a nap for `users` (`--user`), which
/// only a managed install takes.
fn nap_writer(users: &[String], arguments: &[String]) -> Result<NapWriter, String> {
    use crate::managed_mode::{MachineMode, machine_mode};

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = arguments;

    match machine_mode() {
        MachineMode::User if users.is_empty() => Ok(NapWriter::User),
        MachineMode::User => Err(
            "`--user` names an agent account of a managed install, and this machine has none"
                .to_owned(),
        ),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        MachineMode::Managed(install) => {
            let root = crate::managed_authority::require_managed_root(install, arguments)?;
            let accounts = nap_accounts(users, &install.marker().accounts)?;
            Ok(NapWriter::Managed { root, accounts })
        }
        MachineMode::Broken(error) => Err(error.to_string()),
    }
}

/// The agent accounts a managed nap pauses: those `users` names, each of
/// which the managed install must name, or every account it names. A name
/// it does not name is refused rather than looked up: the operator named the
/// agent accounts at install, and a typo must not pause nobody.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn nap_accounts(users: &[String], named: &[ManagedAccount]) -> Result<Vec<ManagedAccount>, String> {
    if named.is_empty() {
        return Err(
            "managed install refused: the managed install names no agent account for a nap to pause: managed-user-required"
                .to_owned(),
        );
    }
    if users.is_empty() {
        return Ok(named.to_vec());
    }
    let mut accounts = Vec::new();
    for user in users {
        let Some(account) = named.iter().find(|account| account.name == *user) else {
            let names = named
                .iter()
                .map(|account| account.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "managed install refused: `--user {user}` is not an agent account of the managed install ({names}): managed-user-not-named"
            ));
        };
        if !accounts.contains(account) {
            accounts.push(account.clone());
        }
    }
    Ok(accounts)
}

/// Whom the nap applies to, as the confirmation states it.
fn applies_to(writer: &NapWriter) -> String {
    match writer {
        NapWriter::User => "every session using this nah installation".to_owned(),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        NapWriter::Managed { accounts, .. } => format!(
            "the hooks of {}",
            accounts
                .iter()
                .map(|account| format!("{} (uid {})", account.name, account.uid))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// How the nap can end before it expires.
fn end_early(writer: &NapWriter) -> String {
    match writer {
        NapWriter::User => "`nah wake`".to_owned(),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        NapWriter::Managed { root, .. } => {
            let every =
                crate::managed_authority::operator_command(root.install(), &["wake".to_owned()])
                    .map_or_else(
                        |_| String::new(),
                        |command| format!(", or `{command}` for every account"),
                    );
            format!("`nah wake` in a paused account, for that account{every}")
        }
    }
}

fn nap_confirmation(input: &str) -> bool {
    input
        .trim_end_matches(['\r', '\n'])
        .eq_ignore_ascii_case("nap")
}

fn nap_prompt(mode: &NapMode, applies_to: &str) -> String {
    let scope = nap_scope(mode);
    let (detail, stays_on) = match mode {
        NapMode::SelfProtection => (
            " (nah's files, hooks and settings)",
            "enabled guard rules and protection for the nap itself",
        ),
        NapMode::All => (
            "",
            "protection for the nap itself\n              `nah nap` and `nah wake` remain available",
        ),
        NapMode::Guards(_) => ("", "self-protection and other enabled rules"),
    };
    let delegation = if *mode == NapMode::All {
        "  Other calls go to your agent runtime's own permission checks.\n"
    } else {
        ""
    };
    format!(
        "nah nap (10 minutes)\n\n  applies to  {applies_to}\n  pauses      {scope}{detail}\n  stays on    {stays_on}\n\n{delegation}  Changes made during the nap stay in place.\n  If nah or its hook is removed, ending the nap cannot restore it.\n\nType nap to continue:"
    )
}

fn nap_result(mode: &NapMode, expires_at: u64, end_early: &str) -> String {
    let expiry = i64::try_from(expires_at)
        .ok()
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
        .and_then(|utc| utc.checked_to_offset(UtcOffset::local_offset_at(utc).ok()?));
    let until = expiry.map_or_else(String::new, |local| {
        format!(" until {:02}:{:02}", local.hour(), local.minute())
    });
    format!(
        "Napping{until}\n  paused      {}\n  end early   {end_early}",
        nap_scope(mode)
    )
}

fn nap_scope(mode: &NapMode) -> String {
    match mode {
        NapMode::All => "every guard and non-permanent self-protection".to_owned(),
        _ => mode.scope(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nap_mode_resolves_guard_and_rule_names() {
        let rules = ["work/stash-clear", "machine/system-halt"];
        let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        assert_eq!(nap_mode(vec![], &rules), Ok(NapMode::SelfProtection));
        assert_eq!(
            nap_mode(names(&["self"]), &rules),
            Ok(NapMode::SelfProtection)
        );
        assert_eq!(nap_mode(names(&["all", "all"]), &rules), Ok(NapMode::All));
        assert_eq!(
            nap_mode(names(&["work", "machine/system-halt"]), &rules),
            Ok(NapMode::Guards(names(&["machine/system-halt", "work"])))
        );
        assert_eq!(
            nap_mode(names(&["work/stash-clear", "work/stash-clear"]), &rules),
            Ok(NapMode::Guards(names(&["work/stash-clear"])))
        );
        assert!(nap_mode(names(&["all", "work"]), &rules).is_err());
        assert!(nap_mode(names(&["self", "work"]), &rules).is_err());
        let unknown = nap_mode(names(&["work", "nope"]), &rules).unwrap_err();
        assert!(unknown.contains("nope"), "{unknown}");
        // A 1.x name names the rules it became.
        let legacy = nap_mode(names(&["git-hard-reset"]), &rules).unwrap_err();
        assert!(legacy.contains("work/changes-discard"), "{legacy}");
        assert!(nap_mode(names(&["custom/corp"]), &rules).is_err());
    }

    #[test]
    fn confirmation_copy_distinguishes_self_and_all() {
        let guards = NapMode::Guards(vec!["secrets".into(), "work".into()]);
        let scopes = [
            nap_prompt(&NapMode::SelfProtection, "every session"),
            nap_prompt(&NapMode::All, "every session"),
            nap_prompt(&guards, "every session"),
        ];
        for (index, scope) in scopes.iter().enumerate() {
            assert!(!scope.trim().is_empty());
            assert!(!scopes[..index].contains(scope));
        }
        assert!(scopes[2].contains("secrets") && scopes[2].contains("work"));
    }

    /// A managed nap pauses the agent accounts the managed install names,
    /// all of them by default; a name it does not name is refused, never
    /// looked up.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn managed_nap_accounts_come_from_the_managed_install() {
        let account = |name: &str, uid| ManagedAccount {
            name: name.to_owned(),
            uid,
        };
        let named = [account("agents", 502), account("builder", 503)];
        let users = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(nap_accounts(&[], &named), Ok(named.to_vec()));
        assert_eq!(
            nap_accounts(&users(&["builder", "builder"]), &named),
            Ok(vec![account("builder", 503)])
        );
        let unknown = nap_accounts(&users(&["agents", "root"]), &named).unwrap_err();
        assert!(unknown.starts_with("managed install refused:"), "{unknown}");
        assert!(unknown.ends_with(": managed-user-not-named"), "{unknown}");
        assert!(unknown.contains("root"), "{unknown}");
        assert!(
            nap_accounts(&[], &[])
                .unwrap_err()
                .ends_with(": managed-user-required")
        );
    }

    #[test]
    fn nap_confirmation_is_case_insensitive() {
        for input in ["NAP\n", "nap\r\n", "Nap\n", "nAP"] {
            assert!(nap_confirmation(input), "{input:?}");
        }
        for input in ["NAP ALL\n", "nap all", "", "naps\n"] {
            assert!(!nap_confirmation(input), "{input:?}");
        }
    }
}
