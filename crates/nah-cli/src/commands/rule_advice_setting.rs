//! `nah rule advice set|clear|list`: the operator's own advice for a rule's
//! block message (`crate::rule_advice`).
//!
//! `set` and `clear` need what turning a rule off needs: an operator terminal
//! on a user install, and root running the managed program on a managed one
//! (`dispatch::authorize_command`). `list` needs neither.

use std::path::Path;

use nah_proto::ctx::Guard;

use super::guard_config::shipped_rule;
use super::hook_paths::{
    HookFileWriteErrorCodes, HookLockErrorCodes, acquire_hook_lock, write_hook_file_atomically,
};
use crate::live_state::{account_home, host_platform};
use crate::managed_mode::{MachineMode, machine_mode};
use crate::rule_advice::{
    StoredRuleAdvice, enforced_rule_advice, user_rule_advice_path, validate_rule_advice_text,
};

const LOCK_ERRORS: HookLockErrorCodes = HookLockErrorCodes {
    invalid_path: "rule-advice-write-failed",
    failed: "rule-advice-write-failed",
    permissions: "rule-advice-write-failed",
};

const WRITE_ERRORS: HookFileWriteErrorCodes = HookFileWriteErrorCodes {
    invalid_path: "rule-advice-write-failed",
    write_failed: "rule-advice-write-failed",
    permissions: "rule-advice-write-failed",
    sync_failed: "rule-advice-write-failed",
};

/// `nah rule advice set <guard/rule | self> <TEXT>`. `arguments` are the words
/// after `nah`, for a managed refusal.
pub(crate) fn set_rule_advice(name: &str, text: &str, arguments: &[String]) -> Result<(), String> {
    let name = rule_advice_name(name)?;
    let text = validate_rule_advice_text(text)?;
    change_rule_advice(arguments, |stored| {
        stored.rules.insert(name.to_owned(), text.into());
        Ok(())
    })
}

/// `nah rule advice clear <guard/rule | self>`. It also clears an entry the
/// hooks ignore, as of a rule this build does not have.
pub(crate) fn clear_rule_advice(name: &str, arguments: &[String]) -> Result<(), String> {
    change_rule_advice(arguments, |stored| {
        if stored.rules.remove(name).is_some() {
            return Ok(());
        }
        let name = rule_advice_name(name)?;
        Err(format!("`{name}` has no custom advice"))
    })
}

/// `nah rule advice list`: the advice the hooks use, and the warnings about
/// what they ignore.
pub(crate) fn list_rule_advice() -> Result<(String, Vec<String>), String> {
    let platform = host_platform();
    let (advice, warnings) = enforced_rule_advice(&account_home(platform)?, platform);
    let lines = advice
        .entries()
        .map(|(name, text)| format!("{name}: {text}\n"))
        .collect::<String>();
    let output = if lines.is_empty() {
        "no rule has custom advice\n".to_owned()
    } else {
        lines
    };
    Ok((output, warnings))
}

/// The name advice is stored under: a shipped rule's ID, or `self`, whose
/// rules share one step.
fn rule_advice_name(name: &str) -> Result<&str, String> {
    let own = Guard::SelfProtection.name();
    if name == own {
        Ok(name)
    } else if Guard::of_rule(name) == Some(Guard::SelfProtection) {
        Err(format!(
            "the `{own}` rules share one advice; name it `{own}`"
        ))
    } else {
        shipped_rule(name)
    }
}

/// Changes the file this machine's hooks read. A file that is not rule advice
/// is refused and left as it is.
fn change_rule_advice(
    arguments: &[String],
    change: impl FnOnce(&mut StoredRuleAdvice) -> Result<(), String>,
) -> Result<(), String> {
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = arguments;
    match machine_mode().as_ref() {
        MachineMode::User => {
            let platform = host_platform();
            let home = account_home(platform)?;
            crate::state_protection::ensure_nah_state_directory(&home, platform)
                .map_err(|_| WRITE_ERRORS.write_failed.to_owned())?;
            change_rule_advice_file(
                &user_rule_advice_path(&home, platform),
                change,
                |path, bytes| write_hook_file_atomically(path, bytes, &WRITE_ERRORS),
            )
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        MachineMode::Managed(install) => {
            let root = crate::managed_authority::require_managed_root(install, arguments)?;
            let path = root
                .install()
                .rule_advice_path()
                .map_err(|error| format!("{error}: unsafe-rule-advice-ownership"))?;
            change_rule_advice_file(&path, change, write_managed_rule_advice)
        }
        MachineMode::Broken(error) => Err(error.to_string()),
    }
}

/// Root writes the machine-wide advice; every account's hook reads it.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn write_managed_rule_advice(path: &Path, bytes: &[u8]) -> Result<(), String> {
    super::hook_paths::write_managed_file_atomically(
        path,
        bytes,
        |written| written == bytes,
        &WRITE_ERRORS,
    )
}

fn change_rule_advice_file(
    path: &Path,
    change: impl FnOnce(&mut StoredRuleAdvice) -> Result<(), String>,
    write: impl FnOnce(&Path, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let _lock = acquire_hook_lock(&path.with_extension("lock"), &LOCK_ERRORS)?;
    let mut stored = StoredRuleAdvice::read(path)
        .map_err(|error| format!("{error}; repair the file, or delete it and set it again"))?;
    change(&mut stored)?;
    let bytes = stored
        .to_file_bytes()
        .map_err(|error| format!("{}: {error}", path.display()))?;
    write(path, &bytes).map_err(|code| format!("{}: {code}", path.display()))
}
