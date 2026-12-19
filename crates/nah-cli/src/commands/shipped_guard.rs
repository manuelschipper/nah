//! Shipped rule switches, changed only by explicit human CLI commands.

use std::fmt::Write;

use nah_proto::ctx::Guard;

use crate::catalog::{is_on, on_by_default, rule_ids, rules_of};
use crate::guard_knowledge::{guard_record, knowledge_for_rule, tui_examples};
use crate::guard_presets::{GuardPreset, guard_presets};
use crate::legacy_import::import_once;
use crate::live_state::{self, host_platform};
use crate::managed_mode::{MachineMode, machine_mode};
use crate::nap::{self, ActiveNap};
use crate::private_files::StateFileReaders;
use crate::shipped_state::{
    RuleSwitchesFile, ShippedState, ShippedStateError, import_notices, reset_rules, state_path,
    switch_rules,
};

use super::{GuardEntry, GuardTarget};

/// Switches shipped rules on or off. `command` names the change (`nah rule
/// off`) for the refusal a change gets without the authority it needs: on a
/// user install, an operator terminal for a change that turns a rule off; on
/// a managed machine, root for every change.
pub(crate) fn set_shipped_rules(
    command: &str,
    changes: &[(&str, bool)],
) -> Result<Vec<String>, String> {
    mutate_shipped(command, |file, operator| {
        switch_rules(file, rule_ids(), operator, changes)
    })
}

/// Returns every rule to its default, as [`set_shipped_rules`] switches them.
pub(crate) fn reset_shipped_rules(command: &str) -> Result<Vec<String>, String> {
    mutate_shipped(command, |file, operator| {
        reset_rules(file, rule_ids(), operator)
    })
}

/// Turns on every rule in `preset` without turning any rule off, and returns
/// the rendered switch report alongside any diagnostics.
pub(crate) fn apply_shipped_preset(preset: &GuardPreset) -> Result<(String, Vec<String>), String> {
    let changes = preset
        .rules
        .iter()
        .map(|member| (member.rule.as_str(), true))
        .collect::<Vec<_>>();
    let mut already_on = vec![false; preset.rules.len()];
    let command = format!("nah guards preset {}", preset.id);
    let warnings = mutate_shipped(&command, |file, operator| {
        if let Ok((state, _)) = ShippedState::load_deferring_import(file.path, rule_ids()) {
            let settings = state.settings();
            for (slot, member) in already_on.iter_mut().zip(&preset.rules) {
                *slot = is_on(settings, &member.rule);
            }
        }
        switch_rules(file, rule_ids(), operator, &changes)
    })?;
    let mut output = format!("applied preset `{}` ({}):\n", preset.id, preset.title);
    for (member, was_on) in preset.rules.iter().zip(already_on) {
        let note = if was_on { "already on" } else { "turned on" };
        writeln!(output, "- [x] {} ({note})", member.rule).expect("writing to a string succeeds");
    }
    Ok((output, warnings))
}

/// Lists every intent preset with its exact switches, live state, and one-line
/// rule reasons.
pub(crate) fn list_guard_presets() -> Result<(String, Vec<String>), String> {
    let (entries, mut diagnostics) = shipped_guard_entries()?;
    let nap = active_nap(&mut diagnostics)?;
    let nap = nap.as_ref().map(ActiveNap::mode);
    let hint = crate::operator_hint::operator_hint();
    let configured = super::entry_settings(&entries);
    let mut output = String::new();
    write_guard_presets_section(&mut output, &configured, nap, &hint, true);
    Ok((output, diagnostics))
}

/// The nap this account's hooks honour. One they ignore reads as none, with a
/// diagnostic.
pub(super) fn active_nap(diagnostics: &mut Vec<String>) -> Result<Option<ActiveNap>, String> {
    let platform = host_platform();
    let home = live_state::account_home(platform)?;
    Ok(nap::load(&home, platform).unwrap_or_else(|error| {
        diagnostics.push(format!("{error}; self-protection remains awake"));
        None
    }))
}

fn mutate_shipped(
    command: &str,
    write: impl FnOnce(RuleSwitchesFile<'_>, bool) -> Result<Vec<String>, ShippedStateError>,
) -> Result<Vec<String>, String> {
    let platform = host_platform();
    match machine_mode().as_ref() {
        MachineMode::User => {
            let home = live_state::account_home(platform)?;
            let mut warnings = import_once(&home, platform).map_err(|error| error.to_string())?;
            let operator = crate::dispatch::require_operator_terminal(command);
            let file = RuleSwitchesFile {
                path: &state_path(&home, platform),
                readers: StateFileReaders::Owner,
            };
            warnings.extend(
                write(file, operator.is_ok()).map_err(|error| operator_error(error, operator))?,
            );
            Ok(warnings)
        }
        // Root writes the machine-wide switches; the agent accounts' hooks
        // read them.
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        MachineMode::Managed(install) => {
            let arguments = command
                .split_whitespace()
                .skip(1)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let root = crate::managed_authority::require_managed_root(install, &arguments)?;
            let path = root
                .install()
                .rule_switches_path()
                .map_err(|error| format!("{error}: {}", ShippedStateError::UnsafeOwnership))?;
            let file = RuleSwitchesFile {
                path: &path,
                readers: StateFileReaders::Everyone,
            };
            write(file, true).map_err(|error| error.to_string())
        }
        MachineMode::Broken(error) => Err(error.to_string()),
    }
}

fn operator_error(error: ShippedStateError, operator: Result<(), String>) -> String {
    match (error, operator) {
        (ShippedStateError::OperatorRequired, Err(terminal)) => terminal,
        (error, _) => error.to_string(),
    }
}

/// The rule switches this machine enforces: a user install's
/// `~/.nah/built-ins.json` under `home`, or the managed directory's.
fn enforced_rule_switches(
    home: &nah_proto::ctx::AbsolutePath,
    platform: nah_proto::ctx::Platform,
) -> Result<std::path::PathBuf, String> {
    match machine_mode().as_ref() {
        MachineMode::User => Ok(state_path(home, platform)),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        MachineMode::Managed(install) => install
            .rule_switches_path()
            .map_err(|error| format!("{error}: {}", ShippedStateError::UnsafeOwnership)),
        MachineMode::Broken(error) => Err(error.to_string()),
    }
}

/// Whether a rule is on by default, in the words `nah guards` and the guard
/// reference use.
pub(crate) fn default_name(rule: &str) -> &'static str {
    if on_by_default(rule) { "on" } else { "off" }
}

/// How many of `guard`'s rules `settings` runs, as `nah guards` heads the
/// guard with it.
fn rules_on(guard: Guard, settings: &nah_proto::ctx::GuardSettings) -> String {
    let rules = rules_of(guard).collect::<Vec<_>>();
    let on = rules.iter().filter(|rule| is_on(settings, rule)).count();
    format!("{on} of {} rules on", rules.len())
}

/// One-line summary of how many shipped rules are currently off under the
/// enforced switches, printed at the end of `nah hook <runtime> install`.
/// When the switches cannot be read, names the failure instead of falling back
/// to a default count.
pub(crate) fn off_rules_install_line() -> String {
    let platform = host_platform();
    let loaded = live_state::account_home(platform)
        .and_then(|home| enforced_rule_switches(&home, platform))
        .and_then(|path| {
            ShippedState::load_deferring_import(&path, rule_ids())
                .map(|(state, _)| state.settings().clone())
                .map_err(|error| error.to_string())
        });
    format_off_rules_install_line(loaded)
}

/// One-line summary of how many shipped rules are currently off under the
/// switches file at `path`, for managed installs whose switches live under a
/// host-specific directory. When the switches cannot be read, names the
/// failure instead of falling back to a default count.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn off_rules_install_line_at(path: &std::path::Path) -> String {
    let loaded = ShippedState::load_deferring_import(path, rule_ids())
        .map(|(state, _)| state.settings().clone())
        .map_err(|error| error.to_string());
    format_off_rules_install_line(loaded)
}

fn format_off_rules_install_line(
    settings: Result<nah_proto::ctx::GuardSettings, String>,
) -> String {
    let settings = match settings {
        Ok(settings) => settings,
        Err(error) => {
            return format!(
                "rules: unknown; rule switches could not be read: {error}; run `nah guards` to inspect"
            );
        }
    };
    let rules = rule_ids();
    let total = rules.len();
    let off = rules.iter().filter(|rule| !is_on(&settings, rule)).count();
    match off {
        0 => format!("rules: 0 of {total} rules are off; `nah guards` lists all rules"),
        1 => format!(
            "rules: 1 of {total} rules is off; run `nah guards` to see what is not protected"
        ),
        off => format!(
            "rules: {off} of {total} rules are off; run `nah guards` to see what is not protected"
        ),
    }
}

pub(crate) fn list_shipped_guards(docs: bool) -> Result<(String, Vec<String>), String> {
    let (entries, mut diagnostics) = shipped_guard_entries()?;
    let platform = host_platform();
    let home = live_state::account_home(platform)?;
    let nap = active_nap(&mut diagnostics)?;
    let nap = nap.as_ref().map(ActiveNap::mode);
    let mut output = String::new();
    // A managed machine converts no nah 1.x configuration, so it has no
    // import notices.
    if !docs && machine_mode().is_user() {
        let notices =
            import_notices(&state_path(&home, platform)).map_err(|error| error.to_string())?;
        if let Some(notices) = notices {
            // The run that converts also returns these notices as warnings;
            // the list above the catalog already shows them.
            diagnostics.retain(|warning| !notices.lines().any(|notice| notice == warning));
            output.push_str("The nah 1.x import could not carry these choices exactly:\n");
            for notice in notices.lines() {
                writeln!(output, "- {notice}").expect("writing to a string succeeds");
            }
            output.push('\n');
        }
    }
    let hint = crate::operator_hint::operator_hint();
    let configured = super::entry_settings(&entries);
    let mut active = configured.clone();
    for entry in &entries {
        if let GuardTarget::Rule { rule } = &entry.target
            && entry.target.napping(nap)
        {
            active.pause(rule);
        }
    }
    if docs {
        write_guard_docs(&mut output, &entries, &configured, &active, nap, &hint);
    } else {
        write_guard_listing(&mut output, &entries, &configured, &active, nap, &hint);
    }
    // The catalog ends with the nah 1.x custom guards that no longer run.
    if !docs
        && let Some(stopped) =
            crate::legacy_custom_guards::StoppedCustomGuards::find(&home, platform)
    {
        output.push('\n');
        output.push_str(&stopped.notice());
    }
    Ok((output, diagnostics))
}

fn write_guard_docs(
    output: &mut String,
    entries: &[GuardEntry],
    configured: &nah_proto::ctx::GuardSettings,
    active: &nah_proto::ctx::GuardSettings,
    nap: Option<&crate::nap::NapMode>,
    hint: &crate::operator_hint::OperatorHint,
) {
    output.push_str(
        "Built-in:\n\nExamples are non-exhaustive. Inspect them with `nah test <command>`; do not execute them directly.\n\n",
    );
    for entry in entries {
        let napping = entry.target.napping(nap);
        match &entry.target {
            GuardTarget::Guard { guard } => writeln!(
                output,
                "# {}: {}\n\n{}\n",
                guard.name(),
                guard_status(*guard, active, napping),
                guard_record(*guard).protects.trim(),
            ),
            GuardTarget::Rule { rule } => {
                let on = is_on(configured, rule);
                let changed = if entry.switch.is_some() {
                    " (changed)"
                } else {
                    ""
                };
                let examples = tui_examples(knowledge_for_rule(rule), host_platform());
                let examples = if examples.is_empty() {
                    format!("See `nah docs guards {rule}` for detailed examples.")
                } else {
                    let items = examples
                        .into_iter()
                        .map(|command| format!("- `{command}`"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    format!("Examples this rule blocks when enabled:\n\n{items}")
                };
                writeln!(
                    output,
                    "## {rule}\n\nStatus: {}{changed}\n\nDefault: {}\n\n{}\n\n{examples}\n\nWhile off, matching calls are no longer blocked by this rule and fall through to other rules or delegation.\n\nTurn on: `{}`\nTurn off: `{}`\n",
                    if !on {
                        "off"
                    } else if napping {
                        "napping"
                    } else {
                        "on"
                    },
                    default_name(rule),
                    entry.behavior.as_deref().unwrap_or_default(),
                    hint.command(&["rule", "on", rule]),
                    hint.command(&["rule", "off", rule]),
                )
            }
        }
        .expect("writing to a string succeeds");
    }
    output.push_str(
        "# Presets\n\nIntent presets turn on additive bundles of off-by-default rules and never turn a rule off. Presets combine.\n\n",
    );
    for preset in guard_presets() {
        writeln!(
            output,
            "## {} \u{2014} {}\n\n{}\n\nApply: `{}`\n",
            preset.id,
            preset.title,
            preset.summary.trim(),
            hint.command(&["guards", "preset", &preset.id]),
        )
        .expect("writing to a string succeeds");
        for member in &preset.rules {
            let status = preset_rule_status(&member.rule, configured, nap);
            writeln!(
                output,
                "- `{}` ({status}): {}",
                member.rule,
                member.reason.trim(),
            )
            .expect("writing to a string succeeds");
        }
        output.push('\n');
    }
}

/// Renders `nah guards`: configured-on rules (active or paused by a nap)
/// grouped by guard under `Protected`, then rules that are off under
/// `configured` (regardless of any active nap) grouped under `Not protected`
/// with each rule's one-line summary from its record.
fn write_guard_listing(
    output: &mut String,
    entries: &[GuardEntry],
    configured: &nah_proto::ctx::GuardSettings,
    active: &nah_proto::ctx::GuardSettings,
    nap: Option<&crate::nap::NapMode>,
    hint: &crate::operator_hint::OperatorHint,
) {
    let mut total = 0usize;
    let mut on_count = 0usize;
    let mut napping_count = 0usize;
    let mut off_entries = Vec::new();
    for entry in entries {
        if let GuardTarget::Rule { rule } = &entry.target {
            total += 1;
            if !is_on(configured, rule) {
                off_entries.push((entry, rule.as_str()));
            } else if entry.target.napping(nap) {
                napping_count += 1;
            } else {
                on_count += 1;
            }
        }
    }
    if napping_count > 0 {
        writeln!(
            output,
            "Protected ({on_count} of {total} rules on, {napping_count} napping):"
        )
    } else {
        writeln!(output, "Protected ({on_count} of {total} rules on):")
    }
    .expect("writing to a string succeeds");

    for entry in entries {
        let napping = entry.target.napping(nap);
        match &entry.target {
            GuardTarget::Guard { guard } => writeln!(
                output,
                "{}: {}",
                guard.name(),
                guard_status(*guard, active, napping)
            )
            .expect("writing to a string succeeds"),
            GuardTarget::Rule { rule } if is_on(configured, rule) => {
                let changed = if entry.switch.is_some() {
                    " (changed)"
                } else {
                    ""
                };
                writeln!(
                    output,
                    "- [{}] {rule}{changed}",
                    if napping { "z" } else { "x" }
                )
                .expect("writing to a string succeeds");
            }
            GuardTarget::Rule { .. } => {}
        }
    }

    if !off_entries.is_empty() {
        let off_default = off_entries
            .iter()
            .filter(|(_, rule)| !on_by_default(rule))
            .count();
        let off_changed = off_entries.len() - off_default;
        output.push('\n');
        match (off_default, off_changed) {
            (_, 0) => writeln!(
                output,
                "Not protected ({} of {total} rules off by default):",
                off_entries.len()
            ),
            (0, _) => writeln!(
                output,
                "Not protected ({} of {total} rules off):",
                off_entries.len()
            ),
            (off_default, off_changed) => writeln!(
                output,
                "Not protected ({} of {total} rules off: {off_default} off by default, {off_changed} turned off):",
                off_entries.len()
            ),
        }
        .expect("writing to a string succeeds");
        writeln!(
            output,
            "Turn a rule on with `{}`, a preset with `{}`, or all rules with `{}`.",
            hint.command(&["rule", "on", "RULE"]),
            hint.command(&["guards", "preset", "NAME"]),
            hint.command(&["guards", "strict"]),
        )
        .expect("writing to a string succeeds");
        for (entry, rule) in off_entries {
            let note = if on_by_default(rule) {
                " (changed)"
            } else {
                " (off by default)"
            };
            let summary = entry.behavior.as_deref().unwrap_or_default().trim();
            writeln!(output, "- [ ] {rule}{note}\n  {summary}")
                .expect("writing to a string succeeds");
        }
    }

    output.push('\n');
    write_guard_presets_section(output, configured, nap, hint, false);
}

fn preset_rule_status(
    rule: &str,
    configured: &nah_proto::ctx::GuardSettings,
    nap: Option<&crate::nap::NapMode>,
) -> &'static str {
    if !is_on(configured, rule) {
        "off"
    } else if (GuardTarget::Rule {
        rule: rule.to_owned(),
    })
    .napping(nap)
    {
        "napping"
    } else {
        "on"
    }
}

fn write_guard_presets_section(
    output: &mut String,
    configured: &nah_proto::ctx::GuardSettings,
    nap: Option<&crate::nap::NapMode>,
    hint: &crate::operator_hint::OperatorHint,
    include_reasons: bool,
) {
    writeln!(
        output,
        "Presets (apply with `{}`; presets add up and never turn rules off):",
        hint.command(&["guards", "preset", "NAME"]),
    )
    .expect("writing to a string succeeds");
    for preset in guard_presets() {
        let total = preset.rules.len();
        let mut on = 0usize;
        let mut napping = 0usize;
        for member in &preset.rules {
            match preset_rule_status(&member.rule, configured, nap) {
                "on" => on += 1,
                "napping" => napping += 1,
                _ => {}
            }
        }
        if napping > 0 {
            writeln!(
                output,
                "{} \u{2014} {} ({on} of {total} rules on, {napping} napping)",
                preset.id, preset.title
            )
        } else {
            writeln!(
                output,
                "{} \u{2014} {} ({on} of {total} rules on)",
                preset.id, preset.title
            )
        }
        .expect("writing to a string succeeds");
        writeln!(output, "  {}", preset.summary.trim()).expect("writing to a string succeeds");
        for member in &preset.rules {
            let marker = match preset_rule_status(&member.rule, configured, nap) {
                "on" => "[x]",
                "napping" => "[z]",
                _ => "[ ]",
            };
            if include_reasons {
                writeln!(
                    output,
                    "  {marker} {} \u{2014} {}",
                    member.rule,
                    member.reason.trim()
                )
                .expect("writing to a string succeeds");
            } else {
                writeln!(output, "  {marker} {}", member.rule)
                    .expect("writing to a string succeeds");
            }
        }
    }
}

fn guard_status(guard: Guard, settings: &nah_proto::ctx::GuardSettings, napping: bool) -> String {
    if napping {
        "napping".to_owned()
    } else if guard.configurable() {
        rules_on(guard, settings)
    } else {
        "no permanent switch".to_owned()
    }
}

/// Every guard, in catalog order, each followed by its rules.
pub(crate) fn shipped_guard_entries() -> Result<(Vec<GuardEntry>, Vec<String>), String> {
    let platform = host_platform();
    let home = live_state::account_home(platform)?;
    let mut diagnostics = import_once(&home, platform).map_err(|error| error.to_string())?;
    let (state, loaded) = ShippedState::load(&enforced_rule_switches(&home, platform)?, rule_ids())
        .map_err(|error| error.to_string())?;
    diagnostics.extend(loaded);
    let settings = state.settings();
    let mut entries = Vec::new();
    for guard in Guard::ALL {
        entries.push(GuardEntry {
            target: GuardTarget::Guard { guard },
            switch: None,
            behavior: None,
            examples: vec![],
        });
        for rule in rules_of(guard) {
            let knowledge = knowledge_for_rule(rule);
            entries.push(GuardEntry {
                target: GuardTarget::Rule {
                    rule: rule.to_owned(),
                },
                switch: settings.switch(rule),
                behavior: Some(knowledge.summary.clone()),
                examples: tui_examples(knowledge, platform)
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            });
        }
    }
    Ok((entries, diagnostics))
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn unreadable_switches_report_failure_instead_of_default_count() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("built-ins.json");
        let total = rule_ids().len();
        let default_off = rule_ids()
            .iter()
            .filter(|rule| !on_by_default(rule))
            .count();

        let absent = off_rules_install_line_at(&path);
        assert!(
            absent.contains(&format!("{default_off} of {total}")),
            "{absent}"
        );

        std::fs::write(&path, "not-json\n").unwrap();
        let unreadable = off_rules_install_line_at(&path);
        assert!(unreadable.contains("invalid-shipped-state"), "{unreadable}");
        assert!(
            !unreadable.contains(&format!("{default_off} of {total}")),
            "{unreadable}"
        );
    }
}
