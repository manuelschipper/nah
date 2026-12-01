use std::collections::BTreeMap;

use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef, Subject};

use super::short_option_cluster::parse_short_option_cluster;
use crate::builder::PlanBuilder;
use crate::models::common::{
    arg_node, code_execution, has_unknown, opaque_source, unrecognized_arguments_boundary,
};
use crate::models::subprocess::{WRAP_DOMAINS, nest_wrapped_command};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// watch models a deferred launch and reads shell source unless `--exec` selects direct argv.
pub(super) struct WatchCommand;

impl CommandModel for WatchCommand {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "procps/watch@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["watch"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        const BOOLEAN: &[&str] = &[
            "--beep",
            "--color",
            "--no-color",
            "--errexit",
            "--chgexit",
            "--precise",
            "--no-rerun",
            "--no-title",
            "--no-wrap",
            "--help",
            "--version",
        ];
        const OPTIONAL: &[&str] = &["--differences", "--equexit"];
        let mut exec = false;
        let mut unknown = Vec::new();
        let mut start = 1;
        while let Some(text) = ctx.argv.get(start).and_then(Word::as_literal) {
            if text == "--" {
                start += 1;
                break;
            }
            if !text.starts_with('-') || text == "-" {
                break;
            }
            start += 1;
            if text.starts_with("--") {
                match text {
                    "--exec" => exec = true,
                    "--interval" => start += 1,
                    _ if text.starts_with("--interval=")
                        || BOOLEAN.contains(&text)
                        || optional_inline_flag(text, OPTIONAL) => {}
                    _ => unknown.push(((start - 1) as u32, text.to_string())),
                }
                continue;
            }
            // `-d` and `-q` take a value only when it is attached.
            match parse_short_option_cluster(text, "bcCegprtwxhv", "ndq") {
                Some((booleans, value)) => {
                    exec |= booleans.contains('x');
                    if value == Some(('n', "")) {
                        start += 1;
                    }
                }
                None => unknown.push(((start - 1) as u32, text.to_string())),
            }
        }
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        let rest = &ctx.argv[start.min(ctx.argv.len())..];
        if rest.is_empty() {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            return;
        }
        // `watch` runs the command again every interval.
        let reruns = crate::deferred_launch(builder, model_node);
        if exec {
            nest_wrapped_command(builder, ctx, reruns, start);
            return;
        }
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            model_node,
            Some(start as u32),
            "argument",
            BTreeMap::new(),
        );
        if rest.iter().any(has_unknown) {
            opaque_source(builder, model_node, "watch command is not recoverable");
            return;
        }
        let source = rest
            .iter()
            .map(Word::render_raw)
            .collect::<Vec<_>>()
            .join(" ");
        let arg = arg_node(builder, ctx, start as u32);
        ctx.nest_subject(
            builder,
            Subject::Shell {
                source,
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            },
            &[reruns, arg],
        );
    }
}

fn optional_inline_flag(flag: &str, optional_flags: &[&str]) -> bool {
    optional_flags.iter().any(|option| {
        flag == *option
            || flag
                .strip_prefix(option)
                .is_some_and(|value| value.starts_with('='))
    })
}
