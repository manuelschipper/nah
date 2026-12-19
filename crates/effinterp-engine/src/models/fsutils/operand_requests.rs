use effinterp_proto::{
    Effect, ExecutionRealm, Modality, Operation, ProvenanceRef, RequestAssurance,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, follow_parent_links, fs_arg_node};
use crate::word::Word;

/// An operand effect whose request the model states: `Exact` where the
/// command performs the operation on every entry the operand names, as tee
/// writes each file operand and `shred -u` removes each one. `operand_effect`
/// states a conservative request, which establishes the operation only for
/// one concrete path; an exact request also establishes it for a pattern or
/// a tree selection, such as the entries `find -exec` passes.
#[allow(clippy::too_many_arguments)]
pub(in crate::models) fn requested_operand_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    operand: &Word,
    operation: &str,
    attributes: Attrs,
    request_assurance: RequestAssurance,
) -> Option<u32> {
    let arg = fs_arg_node(builder, ctx, index, operand);
    let mut resource = ctx.resolve_fs_word(operand);
    let provenance = vec![arg, model_node];
    if !follow_parent_links(builder, ctx, operand, &mut resource, &provenance) {
        return None;
    }
    let attributes = crate::models::common::with_operand_cwd_spelling(
        builder, ctx, operand, &resource, attributes,
    );
    builder.effect(Effect {
        request_assurance,
        id: Default::default(),
        operation: Operation::new(operation),
        resource,
        attributes,
        modality: Modality::May,
        realm: ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance,
    })
}
