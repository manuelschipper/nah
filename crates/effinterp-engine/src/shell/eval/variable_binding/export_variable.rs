//! An `export` operand's binding and environment write effect.

use effinterp_proto::{
    CoverageLevel, Domain, Effect, Modality, Operation, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::shell::shell_env::ShellEnv;
use crate::shell::{CapturedName, Converted, Shell};
use crate::value::unresolved_resource;

use super::super::word_expansion::field_splitting::printed_segment_or_nothing;
use super::scalar_assignment::{bind_printed_name_identity, join_scalar_words, prior_scalar_word};
use super::transparent_writes::record_transparent_write;
use super::{bind_scalar_variable, captured_literal};
use crate::shell::saturation_memos::variable_saturation_key;
use crate::word::WordPart;

impl Shell<'_> {
    /// An export assignment uses the word expanded at command entry and
    /// updates the current shell only when the command persists there.
    pub(in crate::shell::eval) fn export_variable(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        target: &Converted,
        persist: bool,
        conditional: bool,
        guarded: bool,
    ) {
        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
        let node = self.span_node(builder, target.span);
        let assignment = target.word.split_assignment();
        if persist && let Some((name, value)) = &assignment {
            // `export X=$(echo rm)` binds through the same concealment path as a
            // plain assignment. The value word is the one already expanded for
            // this command (so `export A=rm B=$A` keeps B's snapshot of A), and
            // `captured_literal` recovers a transparent substitution's output
            // that `as_literal` alone leaves as an opaque captured value.
            let resolved = env.reference_target(name);
            let prior_capture = resolved
                .as_ref()
                .and_then(|name| env.vars.get(name))
                .map_or(CapturedName::Visible, |entry| entry.captured_name);
            let prior_transparent = resolved
                .as_ref()
                .and_then(|name| env.vars.get(name))
                .map(|entry| entry.transparent_writes.clone())
                .unwrap_or_default();
            let write_literal = captured_literal(value);
            let write_condition = builder.current_condition();
            let joined = matches!(value.parts.as_slice(), [WordPart::Union(_)]).then(|| {
                let name = resolved.as_deref().unwrap_or(name);
                let previous = (conditional || guarded || env.readonly_unsure.contains(name))
                    .then(|| prior_scalar_word(builder, env, name));
                join_scalar_words(
                    builder,
                    previous,
                    value.clone(),
                    self.nest.limits.max_value_cardinality,
                )
            });
            bind_scalar_variable(
                builder,
                env,
                name.to_string(),
                captured_literal(value),
                conditional,
                guarded,
                target.span,
                target.assign_nodes.clone(),
                target.producers.clone(),
            );
            if let Some(name) = resolved
                && !env.readonly.contains(&name)
                && let Some(entry) = env.vars.get_mut(&name)
            {
                entry.captured_name = target
                    .captured_name
                    .after_assignment(prior_capture, conditional || guarded);
                if entry.value.is_none() {
                    // A write that certainly ran replaces what the name may hold.
                    if !conditional && !guarded {
                        entry.may.clear();
                    }
                    if let Some(word) = joined {
                        entry.word = Some(word);
                        entry.saturation_key = variable_saturation_key(
                            None,
                            &entry.may,
                            entry.word.as_ref(),
                            entry.script_may_set,
                            entry.unresolved_default_override,
                        );
                    } else {
                        entry.may.extend(target.alts.iter().cloned());
                    }
                }
                // A printed segment with literal text beside it keeps its
                // shape and this export's own identity, as a plain
                // assignment's does.
                if !conditional
                    && !guarded
                    && value
                        .parts
                        .iter()
                        .filter(|part| !matches!(part, WordPart::Literal(_)))
                        .map(|part| {
                            matches!(part, WordPart::Value(value) if printed_segment_or_nothing(value))
                        })
                        .eq([true])
                {
                    let mut word = value.clone();
                    bind_printed_name_identity(builder, &mut word);
                    entry.word = Some(word);
                }
                entry.transparent_writes = prior_transparent;
                record_transparent_write(
                    entry,
                    conditional,
                    guarded,
                    target.captured_name != CapturedName::Visible,
                    write_literal,
                    write_condition,
                );
            }
        }
        let resource = match assignment.map(|(name, _)| name.to_string()).or_else(|| {
            target
                .word
                .as_literal()
                .and_then(|name| env.reference_target(name))
        }) {
            Some(name) => ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name },
            },
            None => unresolved_resource("environment"),
        };
        let mut provenance = vec![node];
        provenance.extend(&target.assign_nodes);
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("environment.write"),
            resource,
            attributes: Default::default(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
    }
}
