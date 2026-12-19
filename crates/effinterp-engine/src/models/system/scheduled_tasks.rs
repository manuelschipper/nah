//! Windows scheduled tasks: what registering, changing or deleting a task in
//! the Task Scheduler does, and the native `schtasks` that asks for it. The
//! scheduled-task cmdlets in `powershell_scheduled_tasks.rs` emit through the
//! same [`emit_scheduled_task_change`].

use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, arg_node, fs_full_no_spawn, system_full};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

use super::windows_services::{
    runs_windows_tool, windows_help_requested, windows_unmodeled_subcommand,
};
use super::{SCHEDULED_JOB_DELETE, SCHEDULED_JOB_WRITE, flag_attr, text_attr};

/// The `scheduler` of every Windows scheduled-task resource.
const TASK_SCHEDULER: &str = "task-scheduler";

/// What starts a task without anyone asking.
#[derive(Clone, Copy)]
pub(super) enum TaskTrigger<'a> {
    /// A trigger the request names: a logon, the boot, or a schedule
    /// (`onlogon`, `atstartup`, `daily`, ...). Every trigger is persistent:
    /// it fires after this session ends.
    Stated(&'a str),
    /// Triggers the request supplies without showing them: a task
    /// definition, or a trigger object held in a variable.
    Supplied,
    /// No trigger: the task runs only when someone starts it.
    Absent,
}

/// One change to a registered task.
#[derive(Clone, Copy)]
pub(super) enum ScheduledTaskChange {
    Register,
    Change,
    Delete,
}

/// The task a change names, as far as the request shows it.
#[derive(Default)]
pub(super) struct ScheduledTask<'a> {
    pub(super) name: Option<&'a str>,
    /// The program the task runs. The job resource names no command, so the
    /// program is recorded as the effect's `program` attribute.
    pub(super) program: Option<&'a str>,
    /// The account the task runs as.
    pub(super) account: Option<&'a str>,
}

/// Emit what one change does to a task. Registering a task that has a
/// trigger, and changing a registered one, write a scheduled job; deleting
/// one removes it. A task registered with no trigger runs only when someone
/// starts it, so it is no startup change and emits nothing.
pub(super) fn emit_scheduled_task_change(
    builder: &mut PlanBuilder,
    provenance: &[ProvenanceRef],
    change: ScheduledTaskChange,
    task: &ScheduledTask,
    trigger: TaskTrigger,
) {
    let mut attributes = Attrs::new();
    let operation = match change {
        ScheduledTaskChange::Register => {
            flag_attr(&mut attributes, "create");
            SCHEDULED_JOB_WRITE
        }
        ScheduledTaskChange::Change => SCHEDULED_JOB_WRITE,
        ScheduledTaskChange::Delete => SCHEDULED_JOB_DELETE,
    };
    match trigger {
        TaskTrigger::Stated(trigger) => {
            text_attr(&mut attributes, "trigger", &trigger.to_ascii_lowercase())
        }
        TaskTrigger::Supplied => flag_attr(&mut attributes, "trigger_supplied"),
        TaskTrigger::Absent if matches!(change, ScheduledTaskChange::Register) => return,
        TaskTrigger::Absent => {}
    }
    if let Some(name) = task.name {
        text_attr(&mut attributes, "task", name);
    }
    if let Some(program) = task.program {
        text_attr(&mut attributes, "program", program);
    }
    let resource = ResourceExpr::Concrete {
        identity: ResourceIdentity::ScheduledJob {
            scheduler: TASK_SCHEDULER.into(),
            owner: task.account.map(str::to_string),
        },
    };
    crate::models::infrastructure::emit_with_attributes(
        builder, provenance, operation, resource, attributes,
    );
}

/// The native task scheduler client, `schtasks`.
pub(super) struct ScheduledTaskControl;

impl CommandModel for ScheduledTaskControl {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process", "system"]
    }

    fn id(&self) -> &'static str {
        "windows/schtasks@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["schtasks"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        if !runs_windows_tool(builder, ctx, node) {
            return;
        }
        fs_full_no_spawn(builder);
        system_full(builder);
        if windows_help_requested(ctx) {
            return;
        }
        model_schtasks(builder, ctx, node);
    }
}

/// The `schtasks` options that take the next word as their value.
const SCHTASKS_VALUES: &[&str] = &[
    "s", "u", "p", "ru", "rp", "sc", "mo", "d", "m", "i", "tn", "tr", "st", "ri", "et", "du", "sd",
    "ed", "ec", "rl", "delay", "xml", "fo",
];

/// The `schtasks` options that stand alone.
const SCHTASKS_SWITCHES: &[&str] = &[
    "f", "it", "np", "z", "v1", "k", "hresult", "enable", "disable", "nh", "v",
];

/// The `/sc` schedules. Each is a trigger that fires after this session.
const SCHTASKS_SCHEDULES: &[&str] = &[
    "minute", "hourly", "daily", "weekly", "monthly", "once", "onstart", "onlogon", "onidle",
    "onevent",
];

/// Model `schtasks /ACTION [/option value ...]`. Options start with `/` or
/// `-` and match without regard to case. With no action schtasks lists the
/// tasks, as `/query` does.
fn model_schtasks(builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
    let mut action = None;
    let mut values: Vec<(&str, usize)> = Vec::new();
    let mut index = 1;
    while index < ctx.argv.len() {
        let Some(option) = ctx.argv[index]
            .as_literal()
            .and_then(|word| word.strip_prefix(['/', '-']))
        else {
            // A word in an option's place, or one whose text is unknown.
            windows_unmodeled_subcommand(builder, node);
            return;
        };
        let option = option.to_ascii_lowercase();
        match option.as_str() {
            name if schtasks_action(name) && action.is_none() => {
                action = Some((option, index));
            }
            name if SCHTASKS_SWITCHES.contains(&name) => {}
            // `/rp` with no password after it asks for one when the task is saved.
            "rp" if ctx.argv.get(index + 1).is_none_or(names_schtasks_option) => {}
            name if SCHTASKS_VALUES.contains(&name) => {
                index += 1;
                if index == ctx.argv.len() {
                    builder.argument_rejection(node, "schtasks option has no value");
                    return;
                }
                values.push((value_name(name), index));
            }
            _ => {
                builder.argument_rejection(node, "schtasks rejects this option");
                return;
            }
        }
        index += 1;
    }
    let value = |name: &str| {
        values
            .iter()
            .rev()
            .find(|(bound, _)| *bound == name)
            .map(|(_, index)| *index)
    };
    let literal = |name: &str| value(name).and_then(|index| ctx.argv[index].as_literal());
    // `/s` runs the action on another computer, which is not modeled.
    if value("s").is_some() {
        windows_unmodeled_subcommand(builder, node);
        return;
    }
    let Some((action, action_index)) = action else {
        return;
    };
    let (change, trigger) = match action.as_str() {
        "query" | "showsid" => return,
        // `/run` starts a registered task once, now, as `systemctl start`
        // starts a unit: it registers and changes nothing, and what the task
        // runs was set when it was registered.
        "run" => return,
        // `/end` stops a task's running program.
        "end" => {
            windows_unmodeled_subcommand(builder, node);
            return;
        }
        "create" => {
            let trigger = if value("xml").is_some() {
                TaskTrigger::Supplied
            } else {
                match value("sc").map(|index| ctx.argv[index].as_literal()) {
                    Some(Some(schedule)) => {
                        match SCHTASKS_SCHEDULES
                            .iter()
                            .find(|known| known.eq_ignore_ascii_case(schedule))
                        {
                            Some(schedule) => TaskTrigger::Stated(schedule),
                            None => {
                                builder.argument_rejection(node, "schtasks rejects this schedule");
                                return;
                            }
                        }
                    }
                    Some(None) => TaskTrigger::Supplied,
                    // schtasks needs a schedule or a definition to create a task.
                    None => {
                        builder.argument_rejection(node, "schtasks /create needs /sc or /xml");
                        return;
                    }
                }
            };
            (ScheduledTaskChange::Register, trigger)
        }
        "change" => (ScheduledTaskChange::Change, TaskTrigger::Absent),
        "delete" => (ScheduledTaskChange::Delete, TaskTrigger::Absent),
        _ => unreachable!(),
    };
    // A `/change` that enables or disables a task, or replaces what it
    // runs, changes when or what a registered task fires: each writes it.
    let task = ScheduledTask {
        name: literal("tn"),
        program: literal("tr"),
        account: literal("ru"),
    };
    let argument = arg_node(builder, ctx, action_index as u32);
    emit_scheduled_task_change(builder, &[argument, node], change, &task, trigger);
}

/// Whether an option names a `schtasks` action.
fn schtasks_action(option: &str) -> bool {
    matches!(
        option,
        "create" | "change" | "delete" | "query" | "run" | "end" | "showsid"
    )
}

/// Whether a word is a `schtasks` action or option rather than a value.
fn names_schtasks_option(word: &Word) -> bool {
    word.as_literal()
        .and_then(|word| word.strip_prefix(['/', '-']))
        .is_some_and(|option| {
            let option = option.to_ascii_lowercase();
            schtasks_action(&option)
                || SCHTASKS_SWITCHES.contains(&option.as_str())
                || SCHTASKS_VALUES.contains(&option.as_str())
        })
}

/// The static name of a value option, so the parsed options borrow nothing.
fn value_name(name: &str) -> &'static str {
    SCHTASKS_VALUES
        .iter()
        .find(|known| **known == name)
        .expect("a known value option")
}
