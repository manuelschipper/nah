use std::collections::BTreeMap;

use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::inner_start;
use crate::models::common::operand_effect;
use crate::models::subprocess::prefix_wrapper::{PrefixWrapper, PrefixWrapperLeadingOperands};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

const SSHPASS_PREFIX: PrefixWrapper = PrefixWrapper {
    id: "sshpass/sshpass@v0",
    names: &["sshpass"],
    value_flags: &["-p", "-f", "-d", "-P"],
    boolean_flags: &["-e", "-v", "-h", "-V"],
    allow_assignments: false,
    leading_operands: PrefixWrapperLeadingOperands::Count(0),
};

/// sshpass reads the password file before applying the prefix wrapper to the remaining argv.
pub(super) struct Sshpass;

impl CommandModel for Sshpass {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        SSHPASS_PREFIX.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        SSHPASS_PREFIX.command_names()
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let (start, _) = inner_start(ctx.argv, 1, SSHPASS_PREFIX.value_flags, false);
        let mut password_file: Option<(u32, Word)> = None;
        let mut i = 1;
        while i < start {
            match ctx.argv[i].as_literal() {
                Some("-f") => {
                    password_file = ctx
                        .argv
                        .get(i + 1)
                        .map(|word| ((i + 1) as u32, word.clone()));
                    i += 2;
                }
                Some(flag) if flag.starts_with("-f") && flag.len() > 2 => {
                    password_file = Some((i as u32, Word::literal(&flag[2..])));
                    i += 1;
                }
                Some(flag) if SSHPASS_PREFIX.value_flags.contains(&flag) => i += 2,
                _ => i += 1,
            }
        }
        if let Some((index, file)) = password_file {
            builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                &file,
                "filesystem.read",
                BTreeMap::new(),
            );
        }
        SSHPASS_PREFIX.apply(builder, ctx, model_node);
    }
}
