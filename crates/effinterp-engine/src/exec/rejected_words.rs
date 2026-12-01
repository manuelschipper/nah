//! An argv word a command model rejects, or does not know, never takes
//! away what the rest of the command does: the stage passes on and consumes
//! at least what the same command without that word does. Nah's option
//! tables are not the tool, so "the tool would print an error and do
//! nothing" is never relied on. An option a model documents as ending the
//! invocation (help, version, a preview) is one it knows, so no reading goes
//! without it.
//!
//! After the model's reading of the argv as written, the first option word
//! its evidence lists is left out and the model is applied again, in the
//! same execution, with argument nodes mapped back to their written
//! positions; a word that reading lists in turn is left out too, until a
//! reading states no rejection. A reading that never gets there is dropped.
//! The reading without the words replaces the written one when it does
//! everything the written one does, keeping the written reading's gaps and
//! coverage as the evidence of the rejection; otherwise both readings stay.
//!
//! The evidence is what the model stated during its reading: the argv
//! positions it does not know or rejects as written
//! (`PlanBuilder::reject_argument`), and its `unrecognized_arguments` gaps
//! and argument rejections. A position, not a spelling, names the word, so
//! an option-shaped value keeps its role. The process keeps the rejection
//! and says which words the reading went without; the shell leaves the same
//! positions out of the stage's argv for its flow bindings
//! (`stage_reading_without`).

use effinterp_proto::{AttrValue, Boundary, BoundaryReason, Domain, Effect, ProvenanceRef};

use crate::builder::{BuilderCheckpoint, PlanBuilder};
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::FilesystemSnapshot;
use crate::word::Word;

/// States the inputs a runtime reads before its program for an argv.
pub(super) type RuntimeInputs<'a> = dyn Fn(&mut PlanBuilder, &InvocationCtx) + 'a;

/// Read `model`'s argv once more without the option words its reading as
/// written rejected. That reading's effects start at `first_effect` and its
/// boundaries at `boundaries_from`; `checkpoint` and `filesystem` were
/// taken just before it, when the models had stated `rejections_from`
/// argument rejections and `positions_from` rejected positions. `process` is the invocation's
/// process launch, and `runtime_inputs`, for a runtime that reads inputs
/// before its program, states them for an argv.
#[allow(clippy::too_many_arguments)]
pub(super) fn read_without_rejected_words(
    builder: &mut PlanBuilder,
    model: &dyn CommandModel,
    runtime_inputs: Option<&RuntimeInputs>,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    process: Option<usize>,
    first_effect: usize,
    boundaries_from: usize,
    (rejections_from, positions_from): (usize, usize),
    filesystem: FilesystemSnapshot,
    checkpoint: BuilderCheckpoint,
) {
    let Some(scope) = ctx.scope else {
        return;
    };
    let written_evidence = Evidence::since(
        builder,
        model_node,
        boundaries_from,
        rejections_from,
        positions_from,
    );
    let Some(first) = written_evidence.first_listed(ctx.argv) else {
        return;
    };
    let rejection = builder
        .argument_rejections_from(rejections_from)
        .first()
        .cloned();
    let written = (first_effect..builder.effects_len())
        .filter_map(|index| builder.effect_at(index).cloned())
        .collect::<Vec<_>>();
    let (written_coverage, written_flow_coverage) = builder.declared_coverage();
    builder.rollback(checkpoint);
    builder.budget().restore_filesystem(&filesystem);
    // Leave out the first listed word, then each word the reading without
    // it lists, until a reading states no rejection of its own.
    let mut removed = vec![first];
    let accepted = loop {
        let kept = (0..ctx.argv.len())
            .filter(|index| !removed.contains(index))
            .collect::<Vec<_>>();
        let argv = kept
            .iter()
            .map(|index| ctx.argv[*index].clone())
            .collect::<Vec<_>>();
        let argv_provenance = ctx.argv_provenance.map(|provenance| {
            kept.iter()
                .filter_map(|index| provenance.get(*index).cloned())
                .collect::<Vec<_>>()
        });
        let reading = InvocationCtx {
            argv: &argv,
            stdin: ctx.stdin,
            argv_provenance: argv_provenance.as_deref(),
            cwd: ctx.cwd,
            cwd_resource: ctx.cwd_resource.clone(),
            runtime_cwd: ctx.runtime_cwd,
            scope: ctx.scope,
            cwd_node: ctx.cwd_node,
            nest: ctx.nest,
            depth: ctx.depth,
            model_stack: ctx.model_stack.clone(),
        };
        let attempt = builder.checkpoint();
        let boundaries = builder.boundaries_len();
        let rejections = builder.argument_rejections_len();
        let rejected_positions = builder.rejected_arguments_len();
        let positions = kept.iter().map(|index| *index as u32).collect();
        let outer = builder.argument_positions.replace((scope, positions));
        model.apply(builder, &reading, model_node);
        let evidence = Evidence::since(
            builder,
            model_node,
            boundaries,
            rejections,
            rejected_positions,
        );
        if evidence.is_empty() {
            // The runtime's own inputs are read only for a reading that
            // stays: what it asks to observe cannot be rolled back.
            if let Some(runtime_inputs) = runtime_inputs {
                builder.rollback(attempt);
                builder.budget().restore_filesystem(&filesystem);
                runtime_inputs(builder, &reading);
                model.apply(builder, &reading, model_node);
            }
            builder.argument_positions = outer;
            break true;
        }
        builder.argument_positions = outer;
        let next = evidence
            .first_listed(&argv)
            .map(|index| kept[index])
            .filter(|index| !removed.contains(index));
        builder.rollback(attempt);
        builder.budget().restore_filesystem(&filesystem);
        match next {
            Some(index) => removed.push(index),
            None => break false,
        }
    };
    if !accepted {
        // No reading without listed words is one the model accepts.
        model.apply(builder, ctx, model_node);
        return;
    }
    let current = builder.current_execution();
    // An effect of an execution the invocation launched compares by what it
    // does: the two readings launch it as different executions.
    let same_effect = |a: &Effect, b: &Effect| {
        a.operation == b.operation
            && a.resource == b.resource
            && a.attributes == b.attributes
            && a.modality == b.modality
            && a.condition == b.condition
            && a.realm == b.realm
            && (a.execution == b.execution || a.execution != current && b.execution != current)
    };
    let same_boundary = |a: &Boundary, b: &Boundary| {
        a.reason == b.reason && a.class == b.class && a.domains == b.domains && a.detail == b.detail
    };
    let joined = builder.boundaries_len();
    if written.iter().all(|earlier| {
        (first_effect..builder.effects_len()).any(|index| {
            builder
                .effect_at(index)
                .is_some_and(|added| same_effect(added, earlier))
        })
    }) {
        // This reading does all the written one does, so it stays alone. The
        // written reading's gaps stay as the evidence of its rejection, and
        // what they left uncertain stays so; the step they stand for is
        // modeled, so they mark nothing later as stale.
        let modeled = builder.budget().filesystem_snapshot();
        for mut boundary in written_evidence.boundaries {
            if (boundaries_from..joined)
                .filter_map(|index| builder.boundary_at(index))
                .any(|stated| same_boundary(stated, &boundary))
            {
                continue;
            }
            boundary.provenance = vec![model_node];
            builder.boundary(boundary);
        }
        builder.budget().restore_filesystem(&modeled);
        let explained = (boundaries_from..builder.boundaries_len())
            .filter_map(|index| builder.boundary_at(index))
            .flat_map(|boundary| boundary.domains.clone())
            .collect::<Vec<_>>();
        for (domain, level) in written_coverage {
            if explained.contains(&domain) {
                builder.declare_coverage(domain, level);
            }
        }
        if explained.contains(&Domain::new("dataflow")) {
            builder.declare_coverage(Domain::new("dataflow"), written_flow_coverage);
        }
    } else {
        // The written reading stays beside it, for what it does that this
        // one does not.
        model.apply(builder, ctx, model_node);
        let earlier = (boundaries_from..joined)
            .filter_map(|index| builder.boundary_at(index).cloned())
            .collect::<Vec<_>>();
        builder.drop_boundaries_from(joined, |added| {
            earlier.iter().any(|earlier| same_boundary(added, earlier))
        });
    }
    removed.sort_unstable();
    let words = removed
        .iter()
        .filter_map(|index| ctx.argv[*index].as_literal().map(str::to_owned))
        .collect::<Vec<_>>();
    if let Some(index) = process {
        let detail = format!(
            "{}; read without {}",
            rejection
                .as_deref()
                .unwrap_or("the program may reject an argument"),
            words.join(" ")
        );
        builder.extend_effect_evidence(
            index,
            [("argument_rejection".to_string(), AttrValue::String(detail))],
        );
    }
    builder.record_reading_without(current, ctx.argv.to_vec(), removed);
}

/// What one reading of a model stated about the words it rejects: its
/// gaps, the details of its rejections, and the positions it rejects.
struct Evidence {
    boundaries: Vec<Boundary>,
    details: Vec<String>,
    positions: Vec<u32>,
}

impl Evidence {
    fn since(
        builder: &PlanBuilder,
        model_node: ProvenanceRef,
        boundaries_from: usize,
        rejections_from: usize,
        positions_from: usize,
    ) -> Self {
        let boundaries = (boundaries_from..builder.boundaries_len())
            .filter_map(|index| builder.boundary_at(index))
            .filter(|boundary| boundary.provenance.contains(&model_node))
            .cloned()
            .collect::<Vec<_>>();
        let details = boundaries
            .iter()
            .filter(|boundary| boundary.reason == BoundaryReason::UNRECOGNIZED_ARGUMENTS)
            .filter_map(|boundary| boundary.detail.clone())
            .chain(
                builder
                    .argument_rejections_from(rejections_from)
                    .iter()
                    .cloned(),
            )
            .collect();
        Self {
            boundaries,
            details,
            positions: builder.rejected_arguments_from(positions_from, model_node),
        }
    }

    /// Whether the reading stated no rejection of any word.
    fn is_empty(&self) -> bool {
        self.details.is_empty() && self.positions.is_empty()
    }

    /// The first position of `argv` the evidence rejects that holds one
    /// option a reading may go without: a long option, with or without an
    /// attached value, or a one-letter short option, after the program and
    /// before a literal `--`. A cluster or an attached short value also holds
    /// letters the program knows. Only the first: a model that cannot place
    /// one word may reject the words after it too, and the reading without
    /// the first places them.
    fn first_listed(&self, argv: &[Word]) -> Option<usize> {
        let end = argv
            .iter()
            .position(|word| word.as_literal() == Some("--"))
            .unwrap_or(argv.len());
        self.positions
            .iter()
            .map(|position| *position as usize)
            .filter(|position| (1..end).contains(position))
            .find(|position| {
                argv[*position].as_literal().is_some_and(|text| {
                    text.starts_with("--") && text.len() > 2
                        || text.len() == 2 && text.starts_with('-')
                })
            })
    }
}

/// Whether `argv` holds a literal option word after the program: the only
/// words a reading may go without.
pub(super) fn has_option_word(argv: &[Word]) -> bool {
    argv.iter()
        .skip(1)
        .filter_map(Word::as_literal)
        .any(|text| text.len() > 1 && text.starts_with('-'))
}

/// A stage's argv `words` without the words the models of its effects in
/// `effects` were also read without, with the written position of each
/// word it keeps; None when no such reading was made. A model's argv is
/// placed in the stage's words where they agree after its program: a
/// wrapper's words come before it, and words an `xargs` adds after them.
pub(crate) fn stage_reading_without(
    builder: &PlanBuilder,
    words: &[Word],
    effects: std::ops::Range<u32>,
) -> Option<(Vec<Word>, Vec<u32>)> {
    let mut executions = effects
        .filter_map(|effect| builder.effect_execution(effect as usize))
        .collect::<Vec<_>>();
    executions.sort_unstable();
    executions.dedup();
    let mut removed = Vec::new();
    for (argv, positions) in builder.readings_without(executions) {
        let Some(offset) = (0..words.len()).find(|offset| {
            let overlap = (words.len() - offset).min(argv.len());
            positions.iter().all(|position| *position < overlap)
                && (1..overlap).all(|index| words[offset + index] == argv[index])
        }) else {
            continue;
        };
        removed.extend(positions.iter().map(|position| offset + position));
    }
    if removed.is_empty() {
        return None;
    }
    let (positions, reading): (Vec<u32>, Vec<Word>) = words
        .iter()
        .enumerate()
        .filter(|(index, _)| !removed.contains(index))
        .map(|(index, word)| (index as u32, word.clone()))
        .unzip();
    Some((reading, positions))
}
