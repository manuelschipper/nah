use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::common::{arg_node, boundary, unrecognized_arguments_boundary};
use crate::models::subprocess::{WRAP_DOMAINS, nest_wrapped_command};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// Tmux selects a terminal payload according to its server and subcommand options.
pub(super) struct Tmux;

impl CommandModel for Tmux {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "tmux/tmux@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["tmux"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let arg0 = arg_node(builder, ctx, 0);
        crate::exec::terminal_delivery(builder, ctx, model_node, arg0);
    }
}

/// `screen [options] [COMMAND [ARGUMENTS]]` starts a new session that runs
/// COMMAND directly, in this caller's working directory and environment.
/// Operations on an existing session and effects of configuration or logging
/// remain outside the child launch model.
pub(super) struct Screen;

impl CommandModel for Screen {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "gnu/screen@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["screen"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut unknown = Vec::new();
        let mut detach = None;
        let mut new_session = false;
        let mut config = false;
        let mut logging = false;
        let mut start = 1;
        while let Some(text) = ctx.argv.get(start).and_then(Word::as_literal) {
            if text == "--" {
                start += 1;
                break;
            }
            if !text.starts_with('-') || text == "-" {
                break;
            }
            let index = start;
            start += 1;
            if text.starts_with("--help") || text.starts_with("--version") {
                return;
            }
            if text.starts_with("--") {
                unknown.push((index as u32, text.to_string()));
                continue;
            }
            let mut options = text[1..].chars().peekable();
            let mut rejected = false;
            while let Some(option) = options.next() {
                match option {
                    // The running session can interpret these operands itself.
                    'r' | 'R' | 'x' | 'X' | 'Q' => {
                        unknown.push((index as u32, text.to_string()));
                        unrecognized_arguments_boundary(
                            builder,
                            model_node,
                            &WRAP_DOMAINS,
                            &unknown,
                        );
                        return;
                    }
                    'v' => return,
                    'w' if options.clone().eq("ipe".chars()) => return,
                    'l' if matches!(options.peek(), Some('i' | 's')) => return,
                    'f' | 'l' => {
                        if matches!(options.peek(), Some('n' | 'y' | 'a' | '0' | '1')) {
                            options.next();
                        }
                    }
                    'd' | 'D' => detach = Some((index as u32, text)),
                    'm' => new_session = true,
                    // These take an attached value or consume the next word.
                    'c' | 'e' | 'p' => {
                        config |= option == 'c';
                        start += usize::from(options.peek().is_none());
                        break;
                    }
                    // These take a separate value even inside a cluster.
                    'h' | 's' | 'S' | 't' | 'T' => start += 1,
                    'L' if options.clone().eq("ogfile".chars()) => {
                        logging = true;
                        start += 1;
                        break;
                    }
                    'L' => logging |= options.peek().is_none(),
                    '4' | '6' | 'a' | 'A' | 'i' | 'O' | 'P' | 'q' | 'U' => {}
                    _ => rejected = true,
                }
            }
            if rejected {
                unknown.push((index as u32, text.to_string()));
            }
        }
        // Without `-m`, `-d` and `-D` detach a running session.
        let detach = detach.filter(|_| !new_session);
        if let Some((index, text)) = detach {
            unknown.push((index, text.to_string()));
        }
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        if detach.is_none() {
            if config || logging {
                boundary(
                    builder,
                    model_node,
                    BoundaryReason::MODEL_COVERAGE,
                    BoundaryClass::Unmodeled,
                    if config {
                        &WRAP_DOMAINS
                    } else {
                        &["filesystem"]
                    },
                    "screen configuration or logging may access files outside the child launch",
                );
            }
            nest_wrapped_command(builder, ctx, model_node, start);
        }
    }
}
