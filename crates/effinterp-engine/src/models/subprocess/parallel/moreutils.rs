//! The moreutils parallel.c parser requires `--` before the jobs. Without
//! a command each job is shell source. With one, it calls execvp directly.

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{arg_node, boundary, code_execution};
use crate::word::Word;
use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef, RequestAssurance, Subject};

pub(super) fn apply(builder: &mut PlanBuilder, ctx: &InvocationCtx, model: ProvenanceRef) {
    let Some(separator) = ctx
        .argv
        .iter()
        .position(|word| word.as_literal() == Some("--"))
    else {
        return;
    };
    let mut start = 1;
    let mut replace = false;
    let mut batch = 1;
    while start < separator {
        let Some(option) = ctx.argv[start].as_literal() else {
            unresolved_input(builder, model);
            return;
        };
        if let Some(long) = option.strip_prefix("--") {
            // An option belonging to GNU Parallel selects that reading.
            // For an unknown option retain the job with the rejected word removed.
            if super::options::known(long.split_once('=').map_or(long, |(name, _)| name)) {
                return;
            }
            start += 1;
            continue;
        }
        let Some(mut flags) = option.strip_prefix('-').filter(|flags| !flags.is_empty()) else {
            break;
        };
        while let Some(flag) = flags.chars().next() {
            flags = &flags[flag.len_utf8()..];
            match flag {
                'i' => replace = true,
                'j' | 'l' | 'n' => {
                    let value = if flags.is_empty() {
                        start += 1;
                        let Some(value) = ctx.argv.get(start).and_then(Word::as_literal) else {
                            return;
                        };
                        value
                    } else {
                        flags
                    };
                    if flag == 'l' {
                        if value.parse::<f64>().is_err() {
                            return;
                        }
                    } else {
                        let Some(number) = c_unsigned(value) else {
                            return;
                        };
                        if flag == 'n' {
                            if number == 0 {
                                return;
                            }
                            batch = number;
                        }
                    }
                    break;
                }
                'h' => return,
                _ if super::options::known(flag.encode_utf8(&mut [0; 4])) => return,
                _ => {}
            }
        }
        start += 1;
    }
    if start > separator || batch > 1 && (replace || start == separator) {
        return;
    }
    let command = &ctx.argv[start..separator];
    let jobs = &ctx.argv[separator + 1..];
    for (offset, arguments) in jobs.chunks(batch).enumerate() {
        let first_arg = separator + 1 + offset * batch;
        if command.is_empty() {
            let Some(source) = arguments[0].as_literal() else {
                unresolved_input(builder, model);
                continue;
            };
            code_execution(
                RequestAssurance::Conservative,
                builder,
                ctx,
                model,
                Some(first_arg as u32),
                "argument",
                Default::default(),
            );
            let origin = arg_node(builder, ctx, first_arg as u32);
            ctx.nest_subject(
                builder,
                Subject::Shell {
                    source: source.to_string(),
                    cwd: ctx.cwd.map(str::to_string),
                    context: Default::default(),
                },
                &[model, origin],
            );
            continue;
        }
        let mut argv = command.to_vec();
        let mut provenance = ctx.argv_provenance_range(builder, start..separator);
        let arg_provenance =
            ctx.argv_provenance_range(builder, first_arg..first_arg + arguments.len());
        if replace {
            let Some(argument) = arguments[0].as_literal() else {
                unresolved_input(builder, model);
                continue;
            };
            if argv.iter().any(|word| word.as_literal().is_none()) {
                unresolved_input(builder, model);
                continue;
            }
            for (word, origins) in argv.iter_mut().zip(&mut provenance) {
                if let Some(literal) = word.as_literal().filter(|text| text.contains("{}")) {
                    *word = Word::literal(literal.replace("{}", argument));
                    origins.extend(arg_provenance[0].iter().copied());
                }
            }
        } else {
            argv.extend_from_slice(arguments);
            provenance.extend(arg_provenance);
        }
        ctx.nest_exec(builder, &argv, ctx.runtime_cwd, Some(&provenance), &[model]);
    }
}

fn c_unsigned(value: &str) -> Option<usize> {
    let value = value.trim_start();
    let magnitude = value.strip_prefix(['+', '-']).unwrap_or(value);
    let parsed = if let Some(hex) = magnitude
        .strip_prefix("0x")
        .or_else(|| magnitude.strip_prefix("0X"))
    {
        usize::from_str_radix(hex, 16)
    } else if magnitude.starts_with('0') {
        usize::from_str_radix(magnitude, 8)
    } else {
        magnitude.parse()
    }
    .ok()?;
    Some(if value.starts_with('-') {
        parsed.wrapping_neg()
    } else {
        parsed
    })
}

fn unresolved_input(builder: &mut PlanBuilder, model: ProvenanceRef) {
    boundary(
        builder,
        model,
        BoundaryReason::MODEL_COVERAGE,
        BoundaryClass::Unmodeled,
        &crate::models::subprocess::WRAP_DOMAINS,
        "moreutils parallel job input is not recoverable",
    );
}
