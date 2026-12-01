use std::collections::BTreeMap;

use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{operand_effect, unrecognized_arguments_boundary};
use crate::models::subprocess::shell_invocation::nest_inline_shell;
use crate::models::subprocess::{WRAP_DOMAINS, nest_wrapped_command};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// A flock lock operand names a file write unless it is a numeric file descriptor.
pub(super) struct Flock;

impl CommandModel for Flock {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "util-linux/flock@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["flock"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        const VALUES: &[&str] = &["-E", "--conflict-exit-code", "-w", "--wait", "--timeout"];
        const BOOLEAN: &[&str] = &[
            "-s",
            "--shared",
            "-x",
            "--exclusive",
            "-n",
            "--nb",
            "--nonblock",
            "-o",
            "--close",
            "-u",
            "--unlock",
            "-F",
            "--no-fork",
            "--verbose",
            "-h",
            "-V",
        ];
        let mut unknown = Vec::new();
        let mut lock = None;
        let mut i = 1;
        while i < ctx.argv.len() {
            match ctx.argv[i].as_literal() {
                Some("--") => {
                    i += 1;
                    lock = ctx.argv.get(i).map(|word| (i, word));
                    break;
                }
                Some(flag) if VALUES.contains(&flag) => i += 2,
                Some(flag)
                    if scan(
                        &[Word::literal(""), Word::literal(flag)],
                        &FlagSpec {
                            value_flags: VALUES,
                            known_flags: &[],
                            allow_abbreviation: false,
                        },
                    )
                    .flags
                    .iter()
                    .any(|flag| flag.value_index == Some(flag.index)) =>
                {
                    i += 1
                }
                Some(flag) if BOOLEAN.contains(&flag) => i += 1,
                Some(flag) if flag.starts_with('-') => {
                    unknown.push((i as u32, flag.to_string()));
                    i += 1;
                }
                _ => {
                    lock = Some((i, &ctx.argv[i]));
                    break;
                }
            }
        }
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        let Some((lock_index, lock_word)) = lock else {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            return;
        };
        if !lock_word
            .as_literal()
            .is_some_and(|value| value.chars().all(|ch| ch.is_ascii_digit()))
        {
            builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
            operand_effect(
                builder,
                ctx,
                model_node,
                lock_index as u32,
                lock_word,
                "filesystem.write",
                BTreeMap::new(),
            );
        }
        let command = lock_index + 1;
        match ctx.argv.get(command).and_then(Word::as_literal) {
            Some("-c") => {
                if let Some(source) = ctx.argv.get(command + 1) {
                    nest_inline_shell(builder, ctx, model_node, command + 1, Some(source));
                } else {
                    builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
                }
            }
            Some(flag) if flag.starts_with("-c") && flag.len() > 2 => {
                let source = Word::literal(&flag[2..]);
                nest_inline_shell(builder, ctx, model_node, command, Some(&source));
            }
            _ => nest_wrapped_command(builder, ctx, model_node, command),
        }
    }
}
