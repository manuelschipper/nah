mod systemctl_unit_edit;

use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_effect};
use crate::nest::{Transition, word_resource};
use crate::word::{Word, WordPart};

use super::{
    POWER, SERVICE_DISABLE, SERVICE_ENABLE, SERVICE_RESTART, SERVICE_START, SERVICE_STOP,
    all_service_units, flag_attr, has_system_flag, host_system, service_unit,
    set_system_change_attrs, system_unmodeled_subcommand, text_attr,
};
use systemctl_unit_edit::systemctl_unit_edit;

/// Model systemctl control. The last host or machine option selects where the remaining command runs.
pub(super) fn model_systemctl(builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
    let mut attributes = Attrs::new();
    if ctx
        .argv
        .iter()
        .skip(1)
        .any(|w| matches!(w.as_literal(), Some("--help" | "-h" | "--version")))
    {
        return;
    }
    let mut systemctl_operands = Vec::new();
    // Options that take a value, joined (`--when=now`, `-Hhost`) or
    // as the next word, in command-line order.
    let mut values = Vec::new();
    let mut pending = None;
    // -H and -M words, which choose where the command runs.
    let mut realm_words = Vec::new();
    let mut after_options = false;
    let mut dry_run = false;
    let mut unknown = false;
    for (index, word) in ctx.argv.iter().enumerate().skip(1) {
        let Some(value) = word.as_literal() else {
            // A tilde path is an operand; it cannot spell an option.
            if pending.is_none()
                && matches!(word.parts.first(), Some(WordPart::Env(name)) if name == "HOME")
            {
                systemctl_operands.push((index, word));
                continue;
            }
            system_unmodeled_subcommand(builder, node);
            return;
        };
        if let Some(option) = pending.take() {
            if matches!(option, "--host" | "-H" | "--machine" | "-M") {
                realm_words.push(index);
            }
            values.push((option, value));
            continue;
        }
        if after_options {
            systemctl_operands.push((index, word));
            continue;
        }
        if value == "--" {
            after_options = true;
            continue;
        }
        if value.starts_with('-') && value != "-" {
            let (name, inline) = match value.split_once('=') {
                Some((name, inline)) if value.starts_with("--") => (name, Some(inline)),
                _ if value.len() > 2 && (value.starts_with("-H") || value.starts_with("-M")) => {
                    (&value[..2], Some(&value[2..]))
                }
                _ => (value, None),
            };
            let takes_value = matches!(
                name,
                "--type"
                    | "--property"
                    | "--signal"
                    | "--kill-who"
                    | "--job-mode"
                    | "--preset-mode"
                    | "--lines"
                    | "--output"
                    | "--state"
                    | "--when"
                    | "--drop-in"
                    | "--host"
                    | "-H"
                    | "--machine"
                    | "-M"
            );
            if takes_value {
                if matches!(name, "--host" | "-H" | "--machine" | "-M") {
                    realm_words.push(index);
                }
                match inline {
                    Some(inline) => values.push((name, inline)),
                    None => pending = Some(name),
                }
            } else if inline.is_some()
                || !matches!(
                    value,
                    "--help"
                        | "--version"
                        | "--user"
                        | "--runtime"
                        | "--dry-run"
                        | "--now"
                        | "--no-block"
                        | "--quiet"
                        | "-q"
                        | "--full"
                        | "--force"
                        | "--wait"
                        | "--no-legend"
                        | "--no-pager"
                        | "--no-reload"
                        | "--global"
                        | "--check"
                        | "--all"
                        | "--failed"
                        | "--recursive"
                        | "--reverse"
                        | "--no-ask-password"
                        | "--stdin"
                )
            {
                unknown = true;
            } else if name == "--dry-run" {
                dry_run = true;
            }
        } else {
            systemctl_operands.push((index, word));
        }
    }
    if unknown || pending.is_some() {
        builder.argument_rejection(node, "systemctl may reject these arguments");
        system_unmodeled_subcommand(builder, node);
    }
    let option = |names: &[&str]| {
        values
            .iter()
            .rev()
            .find(|(name, _)| names.contains(name))
            .map(|(_, value)| *value)
    };
    // -H runs the operation on a remote host over SSH and -M in a
    // local container; the last one given decides. The rest of the
    // command runs there as it would here.
    let realm = values.iter().rev().find_map(|(name, value)| match *name {
        "--host" | "-H" => Some(effinterp_proto::ExecutionRealm::Remote {
            endpoint: value.rsplit('@').next().unwrap_or_default().to_string(),
        }),
        "--machine" | "-M" => Some(effinterp_proto::ExecutionRealm::Container {
            runtime: "systemd-nspawn".to_string(),
            name: value.to_string(),
        }),
        _ => None,
    });
    if let Some(realm) = realm {
        // A machine systemd-nspawn runs shares this kernel; `--host`
        // reaches another machine's.
        let process_table = match realm {
            effinterp_proto::ExecutionRealm::Container { .. } => builder.current_process_table(),
            _ => effinterp_proto::ProcessTable::entering(&realm, builder.current_process_table()),
        };
        let words = ctx
            .argv
            .iter()
            .enumerate()
            .filter(|(index, _)| !realm_words.contains(index))
            .map(|(_, word)| word.clone())
            .collect::<Vec<_>>();
        ctx.nest.nest(
            builder,
            Transition::exec(words.iter().map(word_resource).collect(), words.clone())
                .stdin(ctx.stdin)
                .kind(effinterp_proto::ExecutionEdgeKind::ContainerRealm)
                .realm(realm)
                .process_table(process_table),
            &[node],
            ctx.depth,
        );
        return;
    }
    let operands = systemctl_operands;
    if has_system_flag(ctx, "--user") {
        flag_attr(&mut attributes, "user_scope");
    }
    if has_system_flag(ctx, "--runtime") {
        flag_attr(&mut attributes, "runtime");
    }
    let verb = operands
        .first()
        .and_then(|(_, w)| w.as_literal())
        .unwrap_or("");
    if verb == "--help" || verb == "--version" {
        return;
    }
    const POWER_VERBS: &[&str] = &[
        "poweroff",
        "reboot",
        "halt",
        "kexec",
        "suspend",
        "hibernate",
        "hybrid-sleep",
        "suspend-then-hibernate",
        "rescue",
        "emergency",
    ];
    if dry_run {
        // systemctl(1) documents dry runs for selected power and target verbs.
        if POWER_VERBS.contains(&verb) || matches!(verb, "default" | "exit") {
            return;
        }
        builder.argument_rejection(node, "systemctl --dry-run does not apply to this verb");
    }
    if has_system_flag(ctx, "--global") && (POWER_VERBS.contains(&verb) || verb == "isolate") {
        system_unmodeled_subcommand(builder, node);
        return;
    }
    // --when schedules a shutdown instead of starting it now; only
    // the shutdown verbs take it.
    let when = option(&["--when"]);
    if when.is_some() && !matches!(verb, "poweroff" | "reboot" | "halt" | "kexec") {
        system_unmodeled_subcommand(builder, node);
        return;
    }
    if POWER_VERBS.contains(&verb) {
        match when {
            Some("show") => return,
            Some("" | "cancel") => {
                flag_attr(&mut attributes, "cancel");
                set_system_change_attrs(&mut attributes, false, true, false, false, false);
            }
            _ => {
                text_attr(&mut attributes, "action", verb);
                if let Some(when) = when {
                    text_attr(&mut attributes, "when", when);
                }
                set_system_change_attrs(&mut attributes, true, false, false, false, false);
            }
        }
        arg_effect(
            builder,
            ctx,
            node,
            operands[0].0 as u32,
            POWER,
            host_system(),
            attributes,
        );
        return;
    }
    if (option(&["--drop-in"]).is_some() || has_system_flag(ctx, "--stdin")) && verb != "edit" {
        system_unmodeled_subcommand(builder, node);
        return;
    }
    // The unit-file commands change which units the boot and the
    // service manager can start: enabling covers every command
    // that links or unmasks a unit, disabling every one that
    // unlinks or masks it.
    let mut units = operands.iter().skip(1).copied().collect::<Vec<_>>();
    let ops: &[&str] = match verb {
        "start" => &[SERVICE_START],
        "stop" | "kill" => &[SERVICE_STOP],
        "restart" | "reload-or-restart" | "try-restart" => &[SERVICE_RESTART],
        "reload" => {
            flag_attr(&mut attributes, "reload");
            &[SERVICE_RESTART]
        }
        "enable" => &[SERVICE_ENABLE],
        "disable" => &[SERVICE_DISABLE],
        "reenable" => &[SERVICE_DISABLE, SERVICE_ENABLE],
        "preset" | "preset-all" => {
            if verb == "preset-all" && !units.is_empty() {
                system_unmodeled_subcommand(builder, node);
                return;
            }
            match option(&["--preset-mode"]) {
                Some("enable-only") => &[SERVICE_ENABLE],
                Some("disable-only") => &[SERVICE_DISABLE],
                _ if verb == "preset" => &[SERVICE_ENABLE],
                _ => &[SERVICE_ENABLE, SERVICE_DISABLE],
            }
        }
        "mask" => {
            flag_attr(&mut attributes, "mask");
            &[SERVICE_DISABLE]
        }
        // Revert also removes a unit's mask with its overrides.
        "unmask" | "revert" | "link" => {
            flag_attr(&mut attributes, verb);
            &[SERVICE_ENABLE]
        }
        "set-default" => {
            if units.len() != 1 {
                system_unmodeled_subcommand(builder, node);
                return;
            }
            flag_attr(&mut attributes, "default");
            &[SERVICE_ENABLE]
        }
        // TARGET UNIT...: TARGET pulls each UNIT in when it starts.
        "add-wants" | "add-requires" => {
            if units.len() < 2 {
                system_unmodeled_subcommand(builder, node);
                return;
            }
            let target = units.remove(0).1;
            let Some(target) = target.as_literal() else {
                system_unmodeled_subcommand(builder, node);
                return;
            };
            text_attr(&mut attributes, "dependency", &verb[4..]);
            text_attr(&mut attributes, "target", target);
            &[SERVICE_ENABLE]
        }
        // `edit --stdin` writes the new contents without an editor.
        "edit"
            if has_system_flag(ctx, "--stdin")
                && !(has_system_flag(ctx, "--user")
                    && (has_system_flag(ctx, "--runtime") || has_system_flag(ctx, "--global"))) =>
        {
            systemctl_unit_edit(builder, ctx, node, &units, option(&["--drop-in"]));
            return;
        }
        "isolate" => {
            let mut isolate = attributes.clone();
            flag_attr(&mut isolate, "isolate");
            set_system_change_attrs(&mut isolate, true, false, false, false, false);
            arg_effect(
                builder,
                ctx,
                node,
                operands[0].0 as u32,
                SERVICE_STOP,
                all_service_units(),
                isolate,
            );
            &[SERVICE_START]
        }
        "status" | "show" | "cat" | "daemon-reload" | "daemon-reexec" => return,
        v if v.starts_with("list-") || v.starts_with("is-") => return,
        _ => {
            system_unmodeled_subcommand(builder, node);
            return;
        }
    };
    if has_system_flag(ctx, "--global")
        && ops
            .iter()
            .any(|op| !matches!(*op, SERVICE_ENABLE | SERVICE_DISABLE))
    {
        system_unmodeled_subcommand(builder, node);
        return;
    }
    let now = has_system_flag(ctx, "--now")
        && matches!(verb, "enable" | "disable" | "reenable" | "mask" | "preset");
    let targets = if verb == "preset-all" {
        vec![(operands[0].0, all_service_units())]
    } else {
        units
            .iter()
            .map(|(i, w)| {
                (
                    *i,
                    if verb == "link" {
                        // A unit is linked from its file; its name is the file's.
                        match w.parts.last() {
                            Some(WordPart::Literal(path))
                                if path.contains('/') || w.as_literal().is_some() =>
                            {
                                service_unit(
                                    "systemd",
                                    &Word::literal(path.rsplit('/').next().unwrap()),
                                )
                            }
                            _ => service_unit("systemd", &Word::new(vec![WordPart::Unknown])),
                        }
                    } else {
                        service_unit("systemd", w)
                    },
                )
            })
            .collect()
    };
    for (i, resource) in targets {
        for &op in ops {
            let mut effect_attributes = attributes.clone();
            if op == SERVICE_STOP {
                set_system_change_attrs(
                    &mut effect_attributes,
                    true,
                    false,
                    false,
                    has_system_flag(ctx, "--runtime"),
                    false,
                );
            }
            arg_effect(
                builder,
                ctx,
                node,
                i as u32,
                op,
                resource.clone(),
                effect_attributes,
            );
            if now && matches!(op, SERVICE_ENABLE | SERVICE_DISABLE) {
                arg_effect(
                    builder,
                    ctx,
                    node,
                    i as u32,
                    if op == SERVICE_ENABLE {
                        SERVICE_START
                    } else {
                        SERVICE_STOP
                    },
                    resource.clone(),
                    attributes.clone(),
                );
            }
        }
    }
}
