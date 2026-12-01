use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::common::operand_effect;
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// Filesystem mounts and unmounts target the last operand after option
/// values have been skipped.
pub(super) struct FilesystemMounts;

impl CommandModel for FilesystemMounts {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "util/mount@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["mount", "umount"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let unmount = ctx.argv[0].as_literal() == Some("umount");
        // Value-taking flags whose argument is not a mountpoint.
        let value_flags = ["-t", "-o", "-O", "--types", "--options"];
        let mut operands: Vec<(u32, &Word)> = Vec::new();
        let mut i = 1;
        while i < ctx.argv.len() {
            match ctx.argv[i].as_literal() {
                Some(t) if value_flags.contains(&t) => i += 2,
                Some(t) if t.starts_with('-') && t.len() > 1 => i += 1,
                _ => {
                    operands.push((i as u32, &ctx.argv[i]));
                    i += 1;
                }
            }
        }
        // The mountpoint is the last operand (`mount dev dir` / `umount dir`).
        if let Some((index, target)) = operands.last() {
            let op = if unmount {
                "filesystem.unmount"
            } else {
                "filesystem.mount"
            };
            operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                target,
                op,
                Default::default(),
            );
        }
        builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
        builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
    }
}
