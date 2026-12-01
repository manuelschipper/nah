use crate::builder::PlanBuilder;
use crate::models::common::{arg_node, opaque_source};
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::{Transition, word_resource};
use crate::program_roles::{ProgramRoleKind, program_role};
use crate::word::Word;
use effinterp_proto::{ExecutionEdgeKind, ProvenanceRef};

use super::WRAP_DOMAINS;

pub(super) struct Rustup;

impl CommandModel for Rustup {
    fn domains(&self) -> &'static [&'static str] {
        &WRAP_DOMAINS
    }

    fn id(&self) -> &'static str {
        "rustup/run@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["rustup"]
    }

    fn accepts_argv(&self, argv: &[Word]) -> bool {
        argv.get(1).and_then(Word::as_literal).is_some_and(|form| {
            program_role("rustup", ProgramRoleKind::Wrapper)
                .is_some_and(|role| role.arguments.contains(&[form].as_slice()))
        })
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut toolchain = false;
        let mut options = true;
        for (index, word) in ctx.argv.iter().enumerate().skip(2) {
            match (options, word.as_literal()) {
                (true, Some("-h" | "--help")) => return,
                (true, Some("--install")) => continue,
                (true, Some("--")) => {
                    options = false;
                    continue;
                }
                (true, Some(flag)) if flag.starts_with('-') => {
                    crate::exec::unmodeled(builder, model_node, "no model for command \"rustup\"");
                    return;
                }
                _ if !toolchain => toolchain = true,
                _ => {
                    // Rustup can use a toolchain binary or modify the child's
                    // PATH. Keep the named command's possible effects without
                    // certifying its identity using the caller's PATH.
                    opaque_source(builder, model_node, "rustup toolchain executable and setup");
                    let child = &ctx.argv[index..];
                    let arg = arg_node(builder, ctx, index as u32);
                    let provenance = ctx.argv_provenance_range(builder, index..ctx.argv.len());
                    ctx.nest.nest(
                        builder,
                        Transition::exec(child.iter().map(word_resource).collect(), child.to_vec())
                            .exec_cwd(ctx.cwd)
                            .cwd(ctx.cwd_resource(), ctx.cwd_node)
                            .runtime_cwd(ctx.runtime_cwd)
                            .stdin(ctx.stdin)
                            .argv_provenance(Some(&provenance))
                            .kind(ExecutionEdgeKind::ToolModel)
                            .environment(
                                [(
                                    "PATH".into(),
                                    Some(crate::exec::host_configured_search_path()),
                                )]
                                .into(),
                                Default::default(),
                                Default::default(),
                            ),
                        &[model_node, arg],
                        ctx.depth,
                    );
                    return;
                }
            }
        }
    }
}
