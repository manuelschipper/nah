//! Shipped rule switches, changed only by explicit human CLI commands.

use std::fmt::Write;

use nah_proto::ctx::Guard;

use crate::catalog::{is_on, on_by_default, rule_ids, rules_of};
use crate::guard_knowledge::{guard_record, knowledge_for_rule, tui_examples};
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

pub(crate) fn list_shipped_guards(docs: bool) -> Result<(String, Vec<String>), String> {
    let (entries, mut diagnostics) = shipped_guard_entries()?;
    let platform = host_platform();
    let home = live_state::account_home(platform)?;
    let nap = match nap::load(&home, platform) {
        Ok(nap) => nap,
        Err(error) => {
            diagnostics.push(format!("{error}; self-protection remains awake"));
            None
        }
    };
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
    output.push_str(if docs {
        "Built-in:\n\nExamples are non-exhaustive. Inspect them with `nah test <command>`; do not execute them directly.\n\n"
    } else {
        "Built-in:\n"
    });
    let hint = crate::operator_hint::operator_hint();
    let mut settings = super::entry_settings(&entries);
    for entry in &entries {
        if let GuardTarget::Rule { rule } = &entry.target
            && entry.target.napping(nap)
        {
            settings.pause(rule);
        }
    }
    for entry in &entries {
        let napping = entry.target.napping(nap);
        match &entry.target {
            GuardTarget::Guard { guard } if docs => writeln!(
                output,
                "# {}: {}\n\n{}\n",
                guard.name(),
                guard_status(*guard, &settings, napping),
                guard_record(*guard).protects.trim(),
            ),
            GuardTarget::Guard { guard } => {
                writeln!(output, "{}: {}", guard.name(), guard_status(*guard, &settings, napping))
            }
            GuardTarget::Rule { rule } => {
                let on = is_on(&settings, rule);
                let changed = if entry.switch.is_some() {
                    " (changed)"
                } else {
                    ""
                };
                if docs {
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
                        if napping { "napping" } else if on { "on" } else { "off" },
                        default_name(rule),
                        entry.behavior.as_deref().unwrap_or_default(),
                        hint.command(&["rule", "on", rule]),
                        hint.command(&["rule", "off", rule]),
                    )
                } else {
                    writeln!(
                        output,
                        "- [{}] {rule}{changed}",
                        if napping { "z" } else if on { "x" } else { " " }
                    )
                }
            }
        }
        .expect("writing to a string succeeds");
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
