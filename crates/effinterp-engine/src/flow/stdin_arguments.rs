use effinterp_proto::{CausalAssurance, Port};

use crate::builder::PlanBuilder;

use super::command_bindings::declarative_model_bindings;
use super::descriptor_redirections::{
    Descriptor, DescriptorDestination, resolve_descriptor_redirections,
};
use super::{BindEnd, StageSpec};

/// Settle the operands xargs fills from stdin in each shell stage that does
/// not read the enclosing shell's stdin. An exact resource selection the
/// writer prints to the pipe reaches them, as an unquoted `$(…)` would; a
/// pipe, file or inline input of an inner command means an enclosing
/// pipeline's selection never does.
pub(crate) fn settle_stdin_arguments(builder: &mut PlanBuilder, stages: &[StageSpec]) {
    let n = stages.len();
    for (i, stage) in stages.iter().enumerate() {
        let table = resolve_descriptor_redirections(i, n, &stage.inherited_redirs, &stage.redirs);
        let stdin = table.get(&Descriptor::Number(0));
        if stdin == Some(&DescriptorDestination::External(Descriptor::Number(0)))
            && !stage.stdin_value
        {
            continue;
        }
        // A channel's writer runs as a deferred process, analyzed after
        // this stage; its selection settles the operands then.
        if let Some(DescriptorDestination::Channel {
            stage: channel,
            read: true,
            ..
        }) = stdin
            && !stage.stdin_value
        {
            builder.defer_channel_arguments(*channel, stage.effect_start..stage.effect_end);
            continue;
        }
        let writer = &stages[i.saturating_sub(1)];
        let source = (stdin == Some(&DescriptorDestination::PipePrev)
            && resolve_descriptor_redirections(i - 1, n, &writer.inherited_redirs, &writer.redirs)
                .get(&Descriptor::Number(1))
                == Some(&DescriptorDestination::PipeNext))
        .then(|| stdout_selection(builder, writer))
        .flatten();
        builder.settle_stdin_arguments(source, stage.effect_start..stage.effect_end);
    }
}

/// The one effect whose resource selection `writer` prints exactly on stdout.
fn stdout_selection(builder: &PlanBuilder, writer: &StageSpec) -> Option<u32> {
    let mut sources = declarative_model_bindings(
        builder,
        writer.effect_start,
        writer.effect_end,
        &writer.stdout_selections,
    )
    .into_iter()
    .filter_map(
        |binding| match (binding.assurance, binding.from, binding.to) {
            (CausalAssurance::Exact, BindEnd::Effect(effect), BindEnd::Port(Port::Stdout)) => {
                Some(effect)
            }
            _ => None,
        },
    )
    .collect::<std::collections::BTreeSet<_>>()
    .into_iter();
    match (sources.next(), sources.next()) {
        (Some(source), None) => Some(source),
        _ => None,
    }
}

/// Every channel a stage of this pipeline can write, each with the exact
/// selection that stage prints there: only a stdout carries one. `captured`
/// is the channel this shell's own stdout feeds, when a deferred process's
/// output is that channel.
pub(crate) fn channel_writers(
    builder: &PlanBuilder,
    stages: &[StageSpec],
    captured: Option<u32>,
) -> Vec<(u32, Option<u32>)> {
    let n = stages.len();
    let mut writers = Vec::new();
    for (i, stage) in stages.iter().enumerate() {
        for (descriptor, dest) in
            resolve_descriptor_redirections(i, n, &stage.inherited_redirs, &stage.redirs)
        {
            let channel = match dest {
                DescriptorDestination::Channel {
                    stage, write: true, ..
                } => stage,
                DescriptorDestination::External(Descriptor::Number(1)) => match captured {
                    Some(channel) => channel,
                    None => continue,
                },
                _ => continue,
            };
            let source = (descriptor == Descriptor::Number(1))
                .then(|| stdout_selection(builder, stage))
                .flatten();
            writers.push((channel, source));
        }
    }
    writers
}
