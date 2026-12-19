use effinterp_proto::{OsDialect, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_effect};
use crate::word::Word;

use super::{
    POWER, flag_attr, host_system, set_system_change_attrs, system_unmodeled_subcommand, text_attr,
};

/// Model shutdown and its companion commands. Only shutdown accepts a time or cancels a pending shutdown.
pub(super) fn model_shutdown(
    command: &str,
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    let linux = matches!(
        ctx.os_dialect(builder),
        OsDialect::Linux | OsDialect::Unknown
    );
    let mut attributes = Attrs::new();
    let mut power_operands = Vec::new();
    let mut after_options = false;
    let mut cancel = false;
    let mut wall_only = false;
    let mut accounting_only = false;
    let mut show = false;
    let mut reboot = false;
    let mut halt = false;
    let mut uncertain = false;
    for word in ctx.argv.iter().skip(1) {
        let Some(value) = word.as_literal() else {
            uncertain = true;
            continue;
        };
        if after_options || !value.starts_with('-') || value == "-" {
            after_options = true;
            power_operands.push(value);
            continue;
        }
        if value == "--" {
            after_options = true;
            continue;
        }
        if linux && value == "--help" {
            return;
        }
        if !valid_power_option(command, value) {
            uncertain = true;
            continue;
        }
        if command != "shutdown" {
            accounting_only |= linux
                && (value == "--wtmp-only" || !value.starts_with("--") && value[1..].contains('w'));
        } else if value == "--show" {
            show = true;
        } else if value == "-c" {
            cancel = true;
        } else if value == "-k" {
            wall_only = true;
        } else if value == "-r" || value == "--reboot" {
            reboot = true;
        } else if value == "-H" || value == "--halt" {
            halt = true;
        } else if !value.starts_with("--") {
            for flag in value[1..].chars() {
                match flag {
                    'c' => cancel = true,
                    'k' => wall_only = true,
                    'r' => reboot = true,
                    'H' => halt = true,
                    _ => {}
                }
            }
        }
    }
    if show || wall_only || accounting_only {
        return;
    }
    if command != "shutdown" && !power_operands.is_empty() {
        uncertain = true;
    }
    if command == "shutdown" {
        if cancel {
            flag_attr(&mut attributes, "cancel");
            set_system_change_attrs(&mut attributes, false, true, false, false, false);
        } else {
            text_attr(
                &mut attributes,
                "action",
                if reboot {
                    "reboot"
                } else if halt {
                    "halt"
                } else {
                    "poweroff"
                },
            );
            let time = power_operands.first().copied().unwrap_or("+1");
            if valid_shutdown_time(time) {
                text_attr(&mut attributes, "when", time);
            } else {
                uncertain = true;
            }
            set_system_change_attrs(&mut attributes, true, false, false, false, false);
        }
    } else {
        text_attr(&mut attributes, "action", command);
        set_system_change_attrs(&mut attributes, true, false, false, false, false);
    }
    if uncertain {
        builder.argument_rejection(node, "shutdown-family command may reject these arguments");
        system_unmodeled_subcommand(builder, node);
    }
    arg_effect(builder, ctx, node, 0, POWER, host_system(), attributes);
}

fn valid_shutdown_time(value: &str) -> bool {
    if value == "now" {
        return true;
    }
    if let Some(minutes) = value.strip_prefix('+') {
        return !minutes.is_empty() && minutes.chars().all(|c| c.is_ascii_digit());
    }
    if value.len() != 5 || !value.is_ascii() || value.as_bytes()[2] != b':' {
        return false;
    }
    let bytes = value.as_bytes();
    bytes[..2].iter().all(|d| d.is_ascii_digit())
        && bytes[3..].iter().all(|d| d.is_ascii_digit())
        && bytes[..2].iter().fold(0u8, |n, d| n * 10 + *d - b'0') < 24
        && bytes[3..].iter().fold(0u8, |n, d| n * 10 + *d - b'0') < 60
}
fn valid_power_option(command: &str, value: &str) -> bool {
    if command == "shutdown" {
        return matches!(
            value,
            "-c" | "-f"
                | "-F"
                | "-H"
                | "-h"
                | "-k"
                | "-P"
                | "-p"
                | "-q"
                | "-r"
                | "-n"
                | "--no-wall"
                | "--no-sync"
                | "--force"
                | "--halt"
                | "--poweroff"
                | "--reboot"
                | "--show"
        ) || (value.starts_with('-')
            && !value.starts_with("--")
            && value[1..].chars().all(|c| {
                matches!(
                    c,
                    'c' | 'f' | 'F' | 'H' | 'h' | 'k' | 'P' | 'p' | 'q' | 'r' | 'n'
                )
            }));
    }
    matches!(
        value,
        "--no-wall" | "--no-sync" | "--force" | "--wtmp-only" | "--no-wtmp"
    ) || !value.starts_with("--") && value[1..].chars().all(|flag| "dfnw".contains(flag))
}

/// Model Windows `shutdown.exe`, whose switches start with `/` or `-` in any
/// case: `/s`, `/sg`, `/p` and `/hybrid` power off, `/r`, `/g` and `/o`
/// restart, `/h` hibernates, `/a` aborts a pending shutdown, and `/?`, `/i`
/// (the remote dialog) and `/e` (documenting a past shutdown) change no power
/// state. `/l` logs the user off, which leaves the computer running, so it is
/// not a power change either. `/t SECONDS`, `/d REASON`, `/c COMMENT` and
/// `/m \\COMPUTER` take values; `/f`, `/soft` and `/fw` only qualify the
/// action. Without an action shutdown.exe prints its usage. An unknown switch,
/// a second action or an out-of-range timeout makes it print usage and change
/// nothing, so those keep the action with an argument rejection.
pub(super) fn model_windows_shutdown(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    let mut actions = Vec::new();
    let mut uncertain = false;
    let mut words = ctx.argv.iter().skip(1);
    while let Some(word) = words.next() {
        let Some(value) = word.as_literal() else {
            uncertain = true;
            continue;
        };
        let Some(switch) = value
            .strip_prefix('/')
            .or_else(|| value.strip_prefix('-'))
            .map(str::to_ascii_lowercase)
        else {
            uncertain = true;
            continue;
        };
        match switch.as_str() {
            "?" | "i" | "e" | "l" => return,
            "s" | "sg" | "p" | "hybrid" => actions.push("poweroff"),
            "r" | "g" | "o" => actions.push("reboot"),
            "h" => actions.push("hibernate"),
            "a" => actions.push("cancel"),
            "f" | "soft" | "fw" => {}
            "t" => {
                // The timeout runs from 0 to 315360000 seconds (ten years).
                let seconds = words.next().and_then(|word| word.as_literal());
                if !seconds.is_some_and(|seconds| {
                    !seconds.is_empty()
                        && seconds.bytes().all(|byte| byte.is_ascii_digit())
                        && seconds.parse::<u64>().is_ok_and(|n| n <= 315_360_000)
                }) {
                    uncertain = true;
                }
            }
            "d" | "c" | "m" => uncertain |= words.next().and_then(Word::as_literal).is_none(),
            _ => uncertain = true,
        }
    }
    // `/hybrid` and `/o` qualify `/s` and `/r`; they name no second action.
    actions.dedup();
    let Some(&action) = actions.first() else {
        return;
    };
    uncertain |= actions.len() > 1;
    let mut attributes = Attrs::new();
    if action == "cancel" {
        flag_attr(&mut attributes, "cancel");
        set_system_change_attrs(&mut attributes, false, true, false, false, false);
    } else {
        text_attr(&mut attributes, "action", action);
        set_system_change_attrs(&mut attributes, true, false, false, false, false);
    }
    if uncertain {
        builder.argument_rejection(node, "shutdown.exe may reject these arguments");
        system_unmodeled_subcommand(builder, node);
    }
    arg_effect(builder, ctx, node, 0, POWER, host_system(), attributes);
}
