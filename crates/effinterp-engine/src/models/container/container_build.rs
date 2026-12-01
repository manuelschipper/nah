use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use super::DOMAINS;
use super::container_options::scan_container_operand_options;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::DOCKER_BUILD;
use crate::models::common::{Attrs, arg_effect, operand_effect, unrecognized_arguments_boundary};
use crate::value::unresolved_resource;
use crate::word::Word;

/// Compose builds read an unresolved build context, since it comes from the configuration.
pub(super) fn model_container_build(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    start: usize,
    compose: bool,
) {
    let ContainerBuildContext {
        operand_index: i,
        unknown_flags,
        operand_ambiguous,
    } = match build_context(ctx.argv, start) {
        Ok(context) => context,
        Err((index, flag)) => {
            unrecognized_arguments_boundary(builder, model_node, &DOMAINS, &[(index as u32, flag)]);
            return;
        }
    };
    unrecognized_arguments_boundary(builder, model_node, &DOMAINS, &unknown_flags);
    if compose {
        arg_effect(
            builder,
            ctx,
            model_node,
            start.saturating_sub(1) as u32,
            "filesystem.read",
            unresolved_resource("filesystem"),
            Attrs::new(),
        );
    } else if !operand_ambiguous && let Some(context) = ctx.argv.get(i) {
        operand_effect(
            builder,
            ctx,
            model_node,
            i as u32,
            context,
            "filesystem.read",
            Default::default(),
        );
    }
    builder.declare_coverage(
        Domain::new("filesystem"),
        if operand_ambiguous {
            CoverageLevel::Partial
        } else {
            CoverageLevel::Full
        },
    );
}

struct ContainerBuildContext {
    operand_index: usize,
    unknown_flags: Vec<(u32, String)>,
    operand_ambiguous: bool,
}

fn build_context(argv: &[Word], start: usize) -> Result<ContainerBuildContext, (usize, String)> {
    let (scanned, operand_index, operand_ambiguous) =
        scan_container_operand_options(argv, start, &DOCKER_BUILD, true);
    if let Some(flag) = scanned
        .flags
        .iter()
        .find(|flag| DOCKER_BUILD.value_flags.contains(&flag.name) && flag.value.is_none())
    {
        return Err((flag.index as usize, argv[flag.index as usize].render_raw()));
    }
    Ok(ContainerBuildContext {
        operand_index,
        operand_ambiguous,
        unknown_flags: scanned.unknown_flags,
    })
}
