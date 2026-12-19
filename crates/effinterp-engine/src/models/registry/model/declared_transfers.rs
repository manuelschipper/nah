//! Pairing endpoints of declared resource transfers.

use effinterp_model_schema::BehaviorDeclaration;
use effinterp_proto::CausalAssurance;

use crate::builder::PlanBuilder;
use crate::resource_transfer::TransferBinding;

use super::super::invocation::ParsedInvocation;

/// One effect a declarative rule emitted, with the operand it came from, so a
/// declared transfer can pair its own endpoints.
pub(super) struct EmittedEffect {
    pub(super) operation: String,
    pub(super) operand: u32,
    pub(super) slot: u32,
}

/// Pair each declared transfer's source-side effects with its destination-side
/// effects. A destination emitted from the same operand as the source wins
/// (`cp -t dir a b` writes one entry per source); otherwise every source pairs
/// with the command's shared destination (`cp a b dest`). Nothing is paired
/// across unrelated operands. A declared `exact` assurance certifies the
/// pairing itself, for a destination derived from the source's own operand or
/// for a transfer declared only for the `SOURCE DEST` form (exactly two
/// operands, no glob source) that emitted one source and one destination
/// (`ln a b`): the grammar then admits no other pairing. A shared destination
/// matched by operation alone otherwise stays conservative. Each endpoint keeps
/// its own request assurance.
///
/// A destination whose every paired source operand named files on disk
/// before the command ran (`words_on_disk`, by argv index) is a copy of
/// local bytes ([`PlanBuilder::note_copy_of_files_on_disk`]). A source the
/// command only stats (a `metadata` read: `ln`, `cp -l`) makes a link, not
/// a copy: the link keeps naming the file, so a later write to it changes
/// what the link reads, and its standing is the link's own
/// (`stream_decode::linked_file_on_disk`).
pub(super) fn record_declared_transfers(
    behavior: &BehaviorDeclaration,
    parsed: &ParsedInvocation,
    builder: &mut PlanBuilder,
    emitted: &[EmittedEffect],
    words_on_disk: &[bool],
) {
    let mut local_destinations = std::collections::BTreeMap::<u32, bool>::new();
    for transfer in &behavior.transfers {
        if !parsed.matches_rule_condition(&transfer.when) {
            continue;
        }
        let destinations = emitted
            .iter()
            .filter(|effect| effect.operation == transfer.destination.operation)
            .collect::<Vec<_>>();
        if destinations.is_empty() {
            continue;
        }
        let sources = emitted
            .iter()
            .filter(|effect| effect.operation == transfer.source.operation)
            .collect::<Vec<_>>();
        let one_to_one = transfer.when.min_operands == Some(2)
            && transfer.when.max_operands == Some(2)
            && transfer.when.multiple_operands_before_last == Some(false)
            && sources.len() == 1
            && destinations.len() == 1;
        for source in sources {
            let same_operand = destinations
                .iter()
                .filter(|destination| destination.operand == source.operand)
                .collect::<Vec<_>>();
            let operand_derived = !same_operand.is_empty();
            let paired = if operand_derived {
                same_operand.into_iter().copied().collect()
            } else {
                destinations.clone()
            };
            let source_on_disk = words_on_disk
                .get(source.operand as usize)
                .copied()
                .unwrap_or(false)
                && !builder.effects_since(0)[source.slot as usize]
                    .attributes
                    .get("metadata")
                    .is_some_and(|value| *value == effinterp_proto::AttrValue::Bool(true));
            for destination in paired {
                *local_destinations.entry(destination.slot).or_insert(true) &= source_on_disk;
                builder.transfer_binding(
                    match (transfer.assurance, operand_derived || one_to_one) {
                        (CausalAssurance::Exact, true) => {
                            TransferBinding::exact(source.slot, destination.slot)
                        }
                        _ => TransferBinding::new(source.slot, destination.slot),
                    },
                );
            }
        }
    }
    for (destination, local) in local_destinations {
        if local {
            builder.note_copy_of_files_on_disk(destination);
        }
    }
}
