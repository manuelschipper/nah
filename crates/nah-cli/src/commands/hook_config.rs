//! Shared mutation of the PreToolUse group inside runtime hook JSON, and the
//! quoted executable check that identifies Nah-owned hook handlers.

use std::path::Path;

use serde_json::{Map, Value, json};

use crate::runtime::FailurePolicy;

use super::RuntimeHookStatus;
use super::shell_word::quote_posix_shell_word;

pub(super) fn inspect_modes(
    config: &Value,
    delegate: &Value,
    fail_closed: &Value,
    is_owned: fn(&Value) -> bool,
    is_fail_closed: fn(&Value) -> bool,
    invalid: &'static str,
) -> Result<RuntimeHookStatus, String> {
    let count = matching_handler_count(config, is_owned, invalid)?;
    if count == 0 {
        return Ok(RuntimeHookStatus::NotConfigured);
    }
    if count == 1 && has_global_hook(config, delegate) {
        return Ok(RuntimeHookStatus::WiringCurrent);
    }
    if count == 1 && has_global_hook(config, fail_closed) {
        return Ok(RuntimeHookStatus::WiringCurrentFailClosed);
    }
    let mut owned = config["hooks"]["PreToolUse"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|group| group["hooks"].as_array().into_iter().flatten())
        .filter(|handler| is_owned(handler));
    let strict = owned.next().is_some_and(is_fail_closed) && owned.all(is_fail_closed);
    Ok(RuntimeHookStatus::stale(if strict {
        FailurePolicy::Block
    } else {
        FailurePolicy::Delegate
    }))
}

pub(super) fn add(
    config: &mut Value,
    desired: Value,
    is_owned: fn(&Value) -> bool,
    invalid: &'static str,
) -> Result<bool, String> {
    if matching_handler_count(config, is_owned, invalid)? == 1 && has_global_hook(config, &desired)
    {
        return Ok(false);
    }
    remove(config, is_owned, invalid)?;
    pre_tool_hooks(config, invalid)?.push(json!({
        "matcher": "*",
        "hooks": [desired]
    }));
    Ok(true)
}

pub(super) fn remove(
    config: &mut Value,
    is_owned: fn(&Value) -> bool,
    invalid: &'static str,
) -> Result<bool, String> {
    let root = config.as_object_mut().ok_or_else(|| invalid.to_owned())?;
    let Some(hooks_value) = root.get_mut("hooks") else {
        return Ok(false);
    };
    let hooks = hooks_value
        .as_object_mut()
        .ok_or_else(|| invalid.to_owned())?;
    let Some(groups_value) = hooks.get_mut("PreToolUse") else {
        return Ok(false);
    };
    let groups = groups_value
        .as_array_mut()
        .ok_or_else(|| invalid.to_owned())?;
    for group in groups.iter() {
        if group
            .as_object()
            .and_then(|group| group.get("hooks"))
            .is_some_and(|handlers| !handlers.is_array())
        {
            return Err(invalid.into());
        }
    }
    let mut changed = false;
    groups.retain_mut(|group| {
        let Some(handlers) = group
            .as_object_mut()
            .and_then(|group| group.get_mut("hooks"))
            .and_then(Value::as_array_mut)
        else {
            return true;
        };
        let before = handlers.len();
        handlers.retain(|handler| !is_owned(handler));
        let removed = handlers.len() != before;
        changed |= removed;
        !removed || !handlers.is_empty()
    });
    if changed && groups.is_empty() {
        hooks.remove("PreToolUse");
    }
    if changed && hooks.is_empty() {
        root.remove("hooks");
    }
    Ok(changed)
}

/// Makes the handlers `is_owned` finds under the hook `event` `desired`,
/// each under its matcher (none for every tool), and reports whether that
/// changed `config`: the post-call hooks of the runtimes that deliver one.
pub(super) fn set_event_handlers(
    config: &mut Value,
    event: &str,
    desired: Vec<(Option<&str>, Value)>,
    is_owned: fn(&Value) -> bool,
    invalid: &'static str,
) -> Result<bool, String> {
    let root = config.as_object_mut().ok_or_else(|| invalid.to_owned())?;
    let before = root.get("hooks").cloned();
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| invalid.to_owned())?;
    let groups = hooks
        .entry(event)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| invalid.to_owned())?;
    groups.retain_mut(|group| {
        let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = handlers.len();
        handlers.retain(|handler| !is_owned(handler));
        handlers.len() == before || !handlers.is_empty()
    });
    for (matcher, desired) in desired {
        let mut group = json!({"hooks": [desired]});
        if let Some(matcher) = matcher {
            group["matcher"] = json!(matcher);
        }
        groups.push(group);
    }
    if groups.is_empty() {
        hooks.remove(event);
    }
    if hooks.is_empty() {
        root.remove("hooks");
    }
    Ok(root.get("hooks") != before.as_ref())
}

/// Whether an executable name denotes Nah, including a versioned or conventional
/// backup such as `nah-1.8.0-before-2.0-dev` or `nah.old`. A hook must also
/// match Nah's command grammar; unrelated executables, even ones given
/// `hook <runtime> run`, are not ours.
/// An arbitrary rename without a Nah name cannot be identified safely by
/// hook arguments alone.
pub(super) fn is_nah_hook_program(program: &str) -> bool {
    let Some(name) = Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
    else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    let name = [".old", ".bak", ".backup", "-old", "-bak", "-backup", "~"]
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .map(|stem| stem.strip_suffix(".exe").unwrap_or(stem))
        .unwrap_or(name);
    name == "nah"
        || name.strip_prefix("nah-").is_some_and(|version| {
            version
                .strip_prefix('v')
                .unwrap_or(version)
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_digit)
        })
}

/// Decodes the single, installer-quoted executable path before a shell hook's
/// argument tail. Never interprets a command line or invokes the program.
pub(super) fn quoted_hook_program(word: &str) -> Option<String> {
    if !is_one_quoted_word(word) {
        return None;
    }
    if let Some(inner) = word
        .strip_prefix('\'')
        .and_then(|word| word.strip_suffix('\''))
    {
        return Some(inner.replace("'\"'\"'", "'"));
    }
    word.strip_prefix('"')
        .and_then(|word| word.strip_suffix('"'))
        .map(str::to_owned)
}

/// The literal Nah program before a shell hook's fixed argument tail, using
/// the quoting that the installer for this platform writes.
pub(super) fn quoted_nah_hook_program(word: &str) -> Option<String> {
    if !word.starts_with(if cfg!(windows) { '"' } else { '\'' }) {
        return None;
    }
    let program = quoted_hook_program(word)?;
    (Path::new(&program).is_absolute() && is_nah_hook_program(&program)).then_some(program)
}

/// The handlers under one event of a grouped runtime hook configuration.
pub(super) fn event_handlers(groups: &Value) -> impl Iterator<Item = &Value> {
    groups
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|group| group["hooks"].as_array().into_iter().flatten())
}

/// The programs of Nah's own handlers in the runtime events being replaced.
pub(super) fn previous_grouped_hook_programs(
    hooks: &Value,
    events: &[&str],
    owned_program: impl Fn(&Value) -> Option<String>,
    executable: &Path,
) -> Vec<String> {
    super::runtime::previous_hook_programs(
        events
            .iter()
            .flat_map(|event| event_handlers(&hooks[*event]))
            .filter_map(owned_program),
        executable,
    )
}

/// Whether a runtime hook command's executable word is a quoted path to Nah.
///
/// Installers use this ownership check to find Nah's handlers when removing or
/// replacing hooks; each runtime keeps its own command-tail grammar. Matching is
/// case-insensitive and accepts only one single-quoted `/nah` or double-quoted
/// `/nah`, `/nah.exe` or `\nah.exe` path; bare or unquoted words, and several
/// quoted words such as `'/bin/echo' '/opt/nah'`, are not Nah's.
pub(super) fn is_quoted_nah_hook_executable(executable: &str) -> bool {
    let executable = executable.to_ascii_lowercase();
    is_one_quoted_word(&executable)
        && ((executable.starts_with('\'') && executable.ends_with("/nah'"))
            || (executable.starts_with('"')
                && (executable.ends_with("/nah\"")
                    || executable.ends_with("\\nah.exe\"")
                    || executable.ends_with("/nah.exe\""))))
}

/// Whether `word` is exactly one quoted shell word as installers write an
/// executable path: POSIX single quotes with each `'` written as `'"'"'`, or
/// Windows double quotes with no `"` inside.
pub(super) fn is_one_quoted_word(word: &str) -> bool {
    if let Some(inner) = word
        .strip_prefix('\'')
        .and_then(|word| word.strip_suffix('\''))
    {
        return quote_posix_shell_word(&inner.replace("'\"'\"'", "'")) == word;
    }
    word.strip_prefix('"')
        .and_then(|word| word.strip_suffix('"'))
        .is_some_and(|inner| !inner.contains('"'))
}

fn matching_handler_count(
    config: &Value,
    is_owned: fn(&Value) -> bool,
    invalid: &'static str,
) -> Result<usize, String> {
    let Some(hooks_value) = config.get("hooks") else {
        return Ok(0);
    };
    let hooks = hooks_value.as_object().ok_or_else(|| invalid.to_owned())?;
    let Some(groups_value) = hooks.get("PreToolUse") else {
        return Ok(0);
    };
    let groups = groups_value.as_array().ok_or_else(|| invalid.to_owned())?;
    let mut count = 0;
    for group in groups {
        let Some(handlers_value) = group.as_object().and_then(|group| group.get("hooks")) else {
            continue;
        };
        let handlers = handlers_value
            .as_array()
            .ok_or_else(|| invalid.to_owned())?;
        count += handlers.iter().filter(|handler| is_owned(handler)).count();
    }
    Ok(count)
}

fn has_global_hook(config: &Value, desired: &Value) -> bool {
    config["hooks"]["PreToolUse"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|group| group["matcher"].as_str() == Some("*"))
        .flat_map(|group| group["hooks"].as_array().into_iter().flatten())
        .any(|handler| handler == desired)
}

fn pre_tool_hooks<'a>(
    config: &'a mut Value,
    invalid: &'static str,
) -> Result<&'a mut Vec<Value>, String> {
    let root = config.as_object_mut().ok_or_else(|| invalid.to_owned())?;
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| invalid.to_owned())?;
    hooks
        .entry("PreToolUse")
        .or_insert_with(|| Value::Array(vec![]))
        .as_array_mut()
        .ok_or_else(|| invalid.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(handler: &Value) -> bool {
        handler.get("owned").and_then(Value::as_bool) == Some(true)
    }

    fn fail_closed(handler: &Value) -> bool {
        handler.get("strict").and_then(Value::as_bool) == Some(true)
    }

    #[test]
    fn inspection_distinguishes_absent_current_and_stale_wiring() {
        let desired = json!({"owned":true,"command":"nah"});
        let strict = json!({"owned":true,"command":"nah --fail-closed","strict":true});
        let inspect = |config: &Value| {
            inspect_modes(config, &desired, &strict, owned, fail_closed, "invalid").unwrap()
        };
        assert_eq!(inspect(&json!({})), RuntimeHookStatus::NotConfigured);
        assert_eq!(
            inspect(&json!({"hooks":{"PreToolUse":[{"matcher":"*","hooks":[desired.clone()]}]}})),
            RuntimeHookStatus::WiringCurrent
        );
        assert_eq!(
            inspect(
                &json!({"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"owned":true,"command":"old"}]}]}})
            ),
            RuntimeHookStatus::NeedsReinstall
        );
    }

    #[test]
    fn mixed_stale_modes_default_to_delegate() {
        let delegate = json!({"owned":true,"strict":false});
        let strict = json!({"owned":true,"strict":true});
        let config = json!({"hooks":{"PreToolUse":[{
            "matcher":"*",
            "hooks":[delegate.clone(),strict.clone()]
        }]}});
        assert_eq!(
            inspect_modes(&config, &delegate, &strict, owned, fail_closed, "invalid").unwrap(),
            RuntimeHookStatus::NeedsReinstall
        );
    }
}
