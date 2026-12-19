//! The PowerShell scheduled-task cmdlets `Register-ScheduledTask`,
//! `Set-ScheduledTask`, `Enable-ScheduledTask`, `Disable-ScheduledTask` and
//! `Unregister-ScheduledTask`, entered from the PowerShell walker's
//! `statement` as a whole statement. They emit through
//! the scheduled-task emitter that `schtasks` uses.
//!
//! Their action and trigger arguments are usually written as a grouping
//! expression around `New-ScheduledTaskAction` or `New-ScheduledTaskTrigger`,
//! which builds the object and changes nothing. Those groups are read here;
//! any other group, and a group nested in one, leaves the statement
//! incomplete.

use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::lang::{Cmdlet, PsBoundParameters, PsWord, ps_statement_words, read_cmdlet_parameters};

use super::scheduled_tasks::{
    ScheduledTask, ScheduledTaskChange, TaskTrigger, emit_scheduled_task_change,
};

const REGISTER_SCHEDULED_TASK: Cmdlet = Cmdlet {
    name: "Register-ScheduledTask",
    switches: &["Force", "AsJob"],
    values: &[
        "TaskName",
        "TaskPath",
        "Action",
        "Trigger",
        "Settings",
        "Principal",
        "User",
        "Password",
        "RunLevel",
        "Description",
        "Xml",
        "InputObject",
        "CimSession",
        "ThrottleLimit",
    ],
    positions: &["TaskName", "TaskPath"],
};

const SET_SCHEDULED_TASK: Cmdlet = Cmdlet {
    name: "Set-ScheduledTask",
    switches: &["AsJob"],
    values: &[
        "TaskName",
        "TaskPath",
        "Action",
        "Trigger",
        "Settings",
        "Principal",
        "User",
        "Password",
        "InputObject",
        "CimSession",
        "ThrottleLimit",
    ],
    positions: &["TaskName", "TaskPath"],
};

/// Enabling or disabling a registered task changes whether its triggers
/// fire, as `schtasks /change /enable` and `/disable` do.
const ENABLE_SCHEDULED_TASK: Cmdlet = Cmdlet {
    name: "Enable-ScheduledTask",
    switches: &["AsJob"],
    values: &[
        "TaskName",
        "TaskPath",
        "InputObject",
        "CimSession",
        "ThrottleLimit",
    ],
    positions: &["TaskName", "TaskPath"],
};

const DISABLE_SCHEDULED_TASK: Cmdlet = Cmdlet {
    name: "Disable-ScheduledTask",
    ..ENABLE_SCHEDULED_TASK
};

const UNREGISTER_SCHEDULED_TASK: Cmdlet = Cmdlet {
    name: "Unregister-ScheduledTask",
    switches: &["AsJob", "PassThru"],
    values: &[
        "TaskName",
        "TaskPath",
        "InputObject",
        "CimSession",
        "ThrottleLimit",
    ],
    positions: &["TaskName", "TaskPath"],
};

const NEW_SCHEDULED_TASK_ACTION: Cmdlet = Cmdlet {
    name: "New-ScheduledTaskAction",
    switches: &["AsJob"],
    values: &[
        "Execute",
        "Argument",
        "WorkingDirectory",
        "Id",
        "CimSession",
        "ThrottleLimit",
    ],
    positions: &["Execute", "Argument", "WorkingDirectory"],
};

/// Each trigger switch names when the task fires.
const TRIGGER_SWITCHES: &[&str] = &["AtLogOn", "AtStartup", "Once", "Daily", "Weekly"];

const NEW_SCHEDULED_TASK_TRIGGER: Cmdlet = Cmdlet {
    name: "New-ScheduledTaskTrigger",
    switches: &["AtLogOn", "AtStartup", "Once", "Daily", "Weekly", "AsJob"],
    values: &[
        "At",
        "User",
        "DaysOfWeek",
        "DaysInterval",
        "WeeksInterval",
        "RandomDelay",
        "RepetitionInterval",
        "RepetitionDuration",
        "CimSession",
        "ThrottleLimit",
    ],
    positions: &[],
};

/// Cmdlets that only build a settings or principal object for a task.
const OBJECT_BUILDERS: &[&str] = &["New-ScheduledTaskSettingsSet", "New-ScheduledTaskPrincipal"];

/// The placeholder word a grouping argument stands as while the statement's
/// words are read. A statement that already holds it is not read.
const GROUP_PLACEHOLDER: &str = "NahScheduledTaskGroup";

/// Model a scheduled-task cmdlet statement. Returns whether the statement was
/// one of these cmdlets and fully understood; otherwise the walker goes on and
/// records what it could not read. `-?` prints help and `-WhatIf` only
/// describes the change, so neither emits an effect.
pub(crate) fn powershell_scheduled_task_cmdlet(
    builder: &mut PlanBuilder,
    command: &str,
    statement: &str,
    node: ProvenanceRef,
) -> bool {
    let (cmdlet, change) = match () {
        _ if command.eq_ignore_ascii_case(REGISTER_SCHEDULED_TASK.name) => {
            (&REGISTER_SCHEDULED_TASK, ScheduledTaskChange::Register)
        }
        _ if command.eq_ignore_ascii_case(SET_SCHEDULED_TASK.name) => {
            (&SET_SCHEDULED_TASK, ScheduledTaskChange::Change)
        }
        _ if command.eq_ignore_ascii_case(ENABLE_SCHEDULED_TASK.name) => {
            (&ENABLE_SCHEDULED_TASK, ScheduledTaskChange::Change)
        }
        _ if command.eq_ignore_ascii_case(DISABLE_SCHEDULED_TASK.name) => {
            (&DISABLE_SCHEDULED_TASK, ScheduledTaskChange::Change)
        }
        _ if command.eq_ignore_ascii_case(UNREGISTER_SCHEDULED_TASK.name) => {
            (&UNREGISTER_SCHEDULED_TASK, ScheduledTaskChange::Delete)
        }
        _ => return false,
    };
    let Some((statement, groups)) = grouped_arguments(statement) else {
        return false;
    };
    let Ok(parsed) = ps_statement_words(&statement) else {
        return false;
    };
    let arguments = &parsed.words[1..];
    let unredirected = parsed.redirections.is_empty();
    // A grouping expression runs before the cmdlet binds its parameters,
    // even when the cmdlet only prints its help.
    if arguments
        .iter()
        .any(|word| word.text == "-?" && !word.quoted)
    {
        return unredirected && groups.is_empty();
    }
    let Ok(bound) = read_cmdlet_parameters(arguments, cmdlet) else {
        return false;
    };
    builder.declare_coverage(Domain::new("system"), CoverageLevel::Full);
    let mut complete = unredirected && !bound.has_unknown() && bound.unbound == 0;
    // Only a group that is the whole value of an action, trigger, settings or
    // principal parameter, and builds that object, is read. Every other group
    // (another parameter's value, a collection element, a group touching more
    // text) is an expression this reader does not evaluate, so each group
    // must be read for the statement to be complete.
    let grouped = |name: &str| {
        bound
            .word(name)
            .and_then(|index| group(&arguments[index], &groups))
    };
    let mut read_groups = 0;
    let program = match grouped("Action").map(task_action) {
        Some(Some(program)) => {
            read_groups += 1;
            program
        }
        _ => None,
    };
    let trigger = match grouped("Trigger").map(task_trigger) {
        Some(Some(trigger)) => {
            read_groups += 1;
            TaskTrigger::Stated(trigger)
        }
        Some(None) => TaskTrigger::Supplied,
        // A trigger object from a variable or a task definition brings
        // triggers the request does not show. So does a task object:
        // Register-ScheduledTask needs -Action, -Xml or a task object, so
        // without the first two the task comes from -InputObject or the
        // pipeline, with whatever triggers it holds.
        None if ["Trigger", "Xml", "InputObject"]
            .iter()
            .any(|name| bound.bound(name))
            || !bound.bound("Action") =>
        {
            TaskTrigger::Supplied
        }
        None => TaskTrigger::Absent,
    };
    for name in ["Settings", "Principal"] {
        if grouped(name).is_some_and(builds_task_object) {
            read_groups += 1;
        }
    }
    complete &= read_groups == groups.len();
    if bound.switch("WhatIf") {
        return complete;
    }
    let model = builder.node(
        effinterp_proto::ProvenanceKind::ModelApplication {
            model: "windows/scheduled-task-cmdlets@v1".into(),
        },
        &[node],
    );
    let task = ScheduledTask {
        name: bound.literal_value(arguments, "TaskName"),
        program: program.as_deref(),
        account: bound.literal_value(arguments, "User"),
    };
    emit_scheduled_task_change(builder, &[node, model], change, &task, trigger);
    complete
}

/// The statement with each top-level grouping argument `( ... )` replaced by
/// a placeholder word, and the source of each group. `None` where a group is
/// unbalanced or the statement already holds the placeholder.
fn grouped_arguments(statement: &str) -> Option<(String, Vec<String>)> {
    if statement
        .to_ascii_lowercase()
        .contains(&GROUP_PLACEHOLDER.to_ascii_lowercase())
    {
        return None;
    }
    let mut rewritten = String::new();
    let mut groups = Vec::new();
    let mut quote = None;
    let mut characters = statement.char_indices().peekable();
    let mut previous = ' ';
    while let Some((start, character)) = characters.next() {
        if let Some(open) = quote {
            if character == open {
                quote = None;
            }
            rewritten.push(character);
            previous = character;
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            // A group starts a word; `$(` and `@(` are other expressions.
            '(' if previous.is_whitespace() => {
                let mut depth = 1;
                let mut inner_quote = None;
                let mut end = None;
                for (index, character) in characters.by_ref() {
                    match (inner_quote, character) {
                        (Some(open), _) if character == open => inner_quote = None,
                        (Some(_), _) => {}
                        (None, '\'' | '"') => inner_quote = Some(character),
                        (None, '(') => depth += 1,
                        (None, ')') => {
                            depth -= 1;
                            if depth == 0 {
                                end = Some(index);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let end = end?;
                groups.push(statement[start + 1..end].to_string());
                rewritten.push_str(&format!("{GROUP_PLACEHOLDER}{}", groups.len() - 1));
                previous = ')';
                continue;
            }
            _ => {}
        }
        rewritten.push(character);
        previous = character;
    }
    Some((rewritten, groups))
}

/// The source of the group a word stands for.
fn group<'a>(word: &PsWord, groups: &'a [String]) -> Option<&'a str> {
    if word.quoted {
        return None;
    }
    let index = word
        .text
        .strip_prefix(GROUP_PLACEHOLDER)?
        .parse::<usize>()
        .ok()?;
    groups.get(index).map(String::as_str)
}

/// Read a group that is one invocation of `cmdlet` with parameters it binds.
fn group_invocation(source: &str, cmdlet: &Cmdlet) -> Option<(Vec<PsWord>, PsBoundParameters)> {
    let parsed = ps_statement_words(source).ok()?;
    let (head, arguments) = parsed.words.split_first()?;
    if head.quoted
        || !head.text.eq_ignore_ascii_case(cmdlet.name)
        || !parsed.redirections.is_empty()
    {
        return None;
    }
    let bound = read_cmdlet_parameters(arguments, cmdlet).ok()?;
    if bound.has_unknown() || bound.unbound > 0 {
        return None;
    }
    Some((parsed.words, bound))
}

/// The program a `New-ScheduledTaskAction` group runs: `Some(None)` where its
/// `-Execute` is not a literal.
fn task_action(source: &str) -> Option<Option<String>> {
    let (words, bound) = group_invocation(source, &NEW_SCHEDULED_TASK_ACTION)?;
    Some(
        bound
            .literal_value(&words[1..], "Execute")
            .map(str::to_string),
    )
}

/// The trigger a `New-ScheduledTaskTrigger` group names.
fn task_trigger(source: &str) -> Option<&'static str> {
    let (_, bound) = group_invocation(source, &NEW_SCHEDULED_TASK_TRIGGER)?;
    let mut triggers = TRIGGER_SWITCHES.iter().filter(|name| bound.switch(name));
    match (triggers.next(), triggers.next()) {
        (Some(trigger), None) => Some(trigger),
        _ => None,
    }
}

/// Whether a group only builds a task settings or principal object.
fn builds_task_object(source: &str) -> bool {
    ps_statement_words(source).is_ok_and(|parsed| {
        parsed.redirections.is_empty()
            && parsed.words.first().is_some_and(|head| {
                !head.quoted
                    && OBJECT_BUILDERS
                        .iter()
                        .any(|name| head.text.eq_ignore_ascii_case(name))
            })
    })
}
