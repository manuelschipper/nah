use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef, ResourceExpr, ResourceIdentity};

use super::container_runtime;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::inner_start;
use crate::models::common::{arg_effect, operand_effect, unrecognized_arguments_boundary};
use crate::resource_transfer::TransferBinding;
use crate::word::Word;

/// Docker cp models a transfer between the supplied endpoints without nesting a command.
pub(super) fn model_container_copy(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    start: usize,
) {
    let (i, _) = inner_start(ctx.argv, start, &[], false);
    let operands: Vec<(usize, &Word)> = ctx.argv[i..]
        .iter()
        .enumerate()
        .map(|(off, w)| (i + off, w))
        .filter(|(_, w)| !w.as_literal().is_some_and(|t| t.starts_with('-')))
        .collect();
    // `docker cp SRC DEST`: a `container:path` operand is a container
    // resource, a bare path is on the host (read for src, write for dest).
    if let [(si, src), (di, dest)] = operands.as_slice() {
        let source = cp_side(builder, ctx, model_node, *si as u32, src, "filesystem.read");
        let destination = cp_side(
            builder,
            ctx,
            model_node,
            *di as u32,
            dest,
            "filesystem.write",
        );
        if let (Some(source), Some(destination)) = (source, destination) {
            builder.transfer_binding(TransferBinding::new(source, destination));
        }
    }
    builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
}

/// One side of `docker cp`, returning the endpoint slot the transfer pairing
/// anchors on. A `container:path` operand's endpoint is its `container.copy`
/// interaction with the container resource; the host side's is an ordinary
/// filesystem read or write. Pairing them states the direction across the two
/// realms without inventing an execution inside the container.
fn cp_side(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    word: &Word,
    operation: &str,
) -> Option<u32> {
    if word.as_literal().is_none() {
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem", "container"],
            &[(index, word.render_raw())],
        );
    }
    match word.as_literal() {
        // `container:path` — a container-side path, not a host path.
        Some(text) if is_container_path(text) => {
            let name = text.split(':').next().unwrap_or(text).to_string();
            arg_effect(
                builder,
                ctx,
                model_node,
                index,
                "container.copy",
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::Container {
                        runtime: container_runtime(ctx),
                        name: Some(name),
                        image: None,
                        storage: Vec::new(),
                    },
                },
                Default::default(),
            )
        }
        _ => operand_effect(
            builder,
            ctx,
            model_node,
            index,
            word,
            operation,
            Default::default(),
        ),
    }
}

/// A `CONTAINER:path` operand (not a Windows drive or a bare path).
fn is_container_path(text: &str) -> bool {
    match text.split_once(':') {
        Some((name, _)) => name.len() > 1 && !name.contains('/'),
        None => false,
    }
}
