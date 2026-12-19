//! Conditional source writes keep each earlier file version in its own
//! analysis branch, with that version’s arguments and source evidence.

use effinterp_proto::{Condition, ProvenanceRef, ResourceExpr, Subject};

use super::{Nest, Transition, subject_cwd};
use crate::builder::PlanBuilder;
use crate::nest::{selected_source_input::set_predicted_source, source_refusal_reason};
use crate::{SourcePurpose, SourceRefusal};

impl Nest<'_> {
    /// Analyze earlier file versions first and return the latest version’s conditions.
    pub(super) fn conditional_source_alternatives(
        &self,
        builder: &mut PlanBuilder,
        transition: &Transition,
        provenance: &[ProvenanceRef],
        depth: u64,
    ) -> Option<(Condition, Condition)> {
        let path = transition.origin.as_ref()?;
        let aliased = builder.created_alias_path(path);
        let source_path = match &aliased {
            None => path.as_str(),
            Some((Some(target), _)) => target.as_str(),
            Some((None, _)) => return None,
        };
        let crate::builder::WrittenSource::Conditional { condition, .. } = builder
            .written_source(source_path, |resource, path| {
                self.source_mutation_may_alias(resource, path)
            })
        else {
            return None;
        };
        let versions = builder.earlier_written_sources(source_path, |resource, path| {
            self.source_mutation_may_alias(resource, path)
        });
        // Repeated reads by one caller can select different file versions.
        let selection = builder.effects_len() as u32;
        let choice = |arm| {
            let mut choice = effinterp_proto::Condition::from_source(
                path,
                effinterp_proto::ByteSpan {
                    start: 0,
                    end: path.len() as u32,
                },
                effinterp_proto::ConditionKind::Branch,
                arm,
                versions.len() as u32 + 2,
                true,
                false,
            );
            if let effinterp_proto::Condition::Atom { atom } = &mut choice {
                atom.origin.ordinal = selection;
            }
            choice
        };
        let input = self.selected_source_inputs.borrow().get(path).cloned();
        let arguments = self.shell_arguments.borrow().clone();
        for (index, (bytes, subject_spans, assumptions)) in versions.iter().enumerate() {
            let limit = if bytes.len() as u64 > self.limits.max_source_bytes {
                Some("max_source_bytes")
            } else if !self.budget.try_charge_bytes(bytes.len() as u64) {
                Some("max_analysis_bytes")
            } else {
                None
            };
            if let Some(limit) = limit {
                self.record_source_boundary(
                    builder,
                    path,
                    SourcePurpose::InvocationInput,
                    effinterp_proto::ExecutionContent::Unobserved {
                        reason: source_refusal_reason(SourceRefusal::Limit { limit }),
                    },
                    &builder.current_execution_component(),
                );
                break;
            }
            let source = String::from_utf8(bytes.clone()).expect("written source is UTF-8");
            let mut alternative = transition.clone();
            if let Some(shell_text) = transition.executable_source {
                let Some((subject, _, interpreter)) = crate::exec::executable_subject(
                    &source,
                    subject_cwd(&transition.subject),
                    shell_text,
                ) else {
                    continue;
                };
                alternative.subject = subject;
                if let Some(argument) = alternative.argv.first_mut() {
                    *argument = ResourceExpr::Literal { value: interpreter };
                }
            } else {
                match &mut alternative.subject {
                    Subject::Shell { source: text, .. } | Subject::Source { source: text, .. } => {
                        *text = source
                    }
                    _ => continue,
                }
            }
            if let Some(mut input) = input.clone() {
                input.authorship =
                    set_predicted_source(&mut input.input, bytes, subject_spans.clone());
                self.selected_source_inputs
                    .borrow_mut()
                    .insert(path.clone(), input);
            }
            let previous = builder.enter_source_read_conditions(std::slice::from_ref(assumptions));
            *self.shell_arguments.borrow_mut() = arguments.clone();
            builder.push_condition(choice(index as u32 + 1));
            self.nest(builder, alternative, provenance, depth);
            builder.pop_condition();
            builder.leave_source_read_conditions(previous);
        }
        *self.shell_arguments.borrow_mut() = arguments;
        if let Some(input) = input {
            self.selected_source_inputs
                .borrow_mut()
                .insert(path.clone(), input);
        }
        Some((condition, choice(0)))
    }
}
