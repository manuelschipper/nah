use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{Attrs, arg_effect};
use crate::word::Word;

use super::{
    POWER, SERVICE_RESTART, SERVICE_START, SERVICE_STOP, all_service_units, flag_attr, host_system,
    service_unit, set_system_change_attrs, system_unmodeled_subcommand, text_attr,
};

/// Model SysV service control. The service name is the first operand and status leaves it unchanged.
pub(super) fn model_sysv_service(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    let mut attributes = Attrs::new();
    // Debian service recognizes the --h* pattern before assigning operands.
    if ctx.argv.iter().skip(1).any(|w| {
        w.literal_prefix().starts_with("--h")
            || matches!(w.as_literal(), Some("-h" | "--version" | "-V"))
    }) {
        return;
    }
    if ctx.argv.get(1).and_then(Word::as_literal) == Some("--status-all") && ctx.argv.len() == 2 {
        return;
    }
    // Rejected options before the action do not take an operand. Once an
    // action is selected, the remaining arguments belong to the init script.
    let mut operands = ctx.argv.iter().enumerate().skip(1).filter(|(_, word)| {
        let rejected = word.as_literal().is_some_and(|text| {
            text.starts_with('-') && !matches!(text, "-" | "--" | "--full-restart")
        });
        if rejected {
            builder.argument_rejection(node, "unrecognized service option");
        }
        !rejected
    });
    let Some((index, name)) = operands.next() else {
        system_unmodeled_subcommand(builder, node);
        return;
    };
    let op = match operands
        .next()
        .and_then(|(index, word)| Some((index, word.as_literal()?)))
    {
        Some((_, "start")) => SERVICE_START,
        Some((_, "stop")) => SERVICE_STOP,
        Some((_, "restart")) => SERVICE_RESTART,
        Some((index, "--full-restart")) if index + 1 == ctx.argv.len() => SERVICE_RESTART,
        Some((_, "reload")) => {
            flag_attr(&mut attributes, "reload");
            SERVICE_RESTART
        }
        Some((_, "status")) => return,
        _ => {
            system_unmodeled_subcommand(builder, node);
            return;
        }
    };
    if op == SERVICE_STOP {
        set_system_change_attrs(&mut attributes, true, false, false, false, false);
    }
    arg_effect(
        builder,
        ctx,
        node,
        index as u32,
        op,
        service_unit("sysv", name),
        attributes,
    );
}

/// Model SysV runlevel changes. Runlevels 0 and 6 are power actions, and other runlevels can stop services.
pub(super) fn model_sysv_runlevel(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    let mut attributes = Attrs::new();
    let parsed = scan(
        ctx.argv,
        &FlagSpec {
            allow_abbreviation: true,
            value_flags: &["-t", "-e"],
            known_flags: &["--help", "--no-wall", "--init", "-i"],
        },
    );
    if parsed.informational(ctx.argv) || parsed.has(&["-e", "--init", "-i"]) {
        return;
    }
    let power = match parsed.operands.as_slice() {
        [(index, word)]
            if parsed.unknown_flags.iter().all(|(unknown, name)| {
                name.starts_with("--") && ctx.argv[*unknown as usize].as_literal().is_some()
            }) && parsed
                .flags
                .iter()
                .all(|flag| flag.name != "-t" || flag.value.is_some()) =>
        {
            word.as_literal()
                .filter(|value| matches!(*value, "0" | "6"))
                .map(|value| (*index, value))
        }
        _ => None,
    };
    match power {
        Some((index, v)) => {
            if !parsed.unknown_flags.is_empty() {
                builder.argument_rejection(
                    node,
                    "init or telinit may reject an unrecognized long option",
                );
            }
            text_attr(
                &mut attributes,
                "action",
                if v == "0" { "poweroff" } else { "reboot" },
            );
            set_system_change_attrs(&mut attributes, true, false, false, false, false);
            arg_effect(builder, ctx, node, index, POWER, host_system(), attributes);
        }
        _ => {
            if ctx
                .argv
                .get(1)
                .is_some_and(|word| word.as_literal().is_none())
            {
                system_unmodeled_subcommand(builder, node);
            }

            flag_attr(&mut attributes, "isolate");
            set_system_change_attrs(&mut attributes, true, false, false, false, false);
            arg_effect(
                builder,
                ctx,
                node,
                0,
                SERVICE_STOP,
                all_service_units(),
                attributes,
            );
        }
    }
}
