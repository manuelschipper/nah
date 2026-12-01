//! Causal port and effect bindings declared by a command model.

use effinterp_model_schema::{BindingEndDeclaration, EffectSourceDeclaration};

use crate::models::{ModelBindingEnd, ModelCausalBinding};
use crate::word::{Word, WordPart};

use super::DeclarativeCommandModel;

/// Stdout value bindings keep declared assurance only for one unambiguous literal reading.
pub(super) fn declarative_stdout_value_bindings(
    model: &DeclarativeCommandModel,
    argv: &[Word],
) -> Vec<ModelCausalBinding> {
    let parsed = model.parsed(argv, false);
    let behaviors = model.behaviors(&parsed);
    let unambiguous = behaviors.len() == 1;
    behaviors
        .into_iter()
        .flat_map(|(behavior, parsed, _)| {
            let exact_arguments = unambiguous
                && parsed.unknown_flags.is_empty()
                && (!parsed.permissive || parsed.flags.is_empty())
                && parsed
                    .flags
                    .iter()
                    .all(|flag| flag.value.is_some() || !flag.takes_value)
                && argv.iter().all(|word| word.as_literal().is_some());
            behavior
                .bindings
                .iter()
                .filter(move |binding| {
                    binding.stdout_value && parsed.matches_rule_condition(&binding.when)
                })
                .map(move |binding| ModelCausalBinding {
                    assurance: if exact_arguments {
                        binding
                            .assurance
                            .unwrap_or(effinterp_proto::CausalAssurance::Conservative)
                    } else {
                        effinterp_proto::CausalAssurance::Conservative
                    },
                    from: compile_binding_end(&binding.from),
                    to: compile_binding_end(&binding.to),
                })
        })
        .collect()
}

/// Causal bindings can keep exact file-to-stdout routing when a symbolic operand still names a file.
pub(super) fn declarative_causal_bindings(
    model: &DeclarativeCommandModel,
    argv: &[Word],
) -> Vec<ModelCausalBinding> {
    let parsed = model.parsed(argv, false);
    let mut bindings = Vec::new();
    let behaviors = model.behaviors(&parsed);
    let unambiguous = behaviors.len() == 1;
    for (behavior, parsed, _) in behaviors {
        for binding in &behavior.bindings {
            if parsed.matches_rule_condition(&binding.when) {
                bindings.push(ModelCausalBinding {
                    assurance: if unambiguous
                        && parsed.unknown_flags.is_empty()
                        && (!parsed.permissive || parsed.flags.is_empty())
                        && parsed
                            .flags
                            .iter()
                            .all(|flag| flag.value.is_some() || !flag.takes_value)
                        && argv.iter().enumerate().all(|(index, word)| {
                            word.as_literal().is_some()
                                || matches!(
                                    &binding.from,
                                    BindingEndDeclaration::Effect { operation, .. }
                                        if operation == "filesystem.read"
                                ) && matches!(
                                    &binding.to,
                                    BindingEndDeclaration::Port {
                                        port: effinterp_proto::Port::Stdout
                                    }
                                ) && reviewed_read_operand(word, index as u32, parsed.dashdash)
                                    && behavior.effects.iter().any(|rule| {
                                        matches!(
                                            rule.source,
                                            EffectSourceDeclaration::Operands { .. }
                                                | EffectSourceDeclaration::Positional { .. }
                                        ) && parsed.matches_rule_condition(&rule.when)
                                            && rule
                                                .emit
                                                .iter()
                                                .any(|effect| effect.operation == "filesystem.read")
                                            && parsed
                                                .select_effect_sources(&rule.source)
                                                .iter()
                                                .any(|(source, _)| *source == index as u32)
                                    })
                        }) {
                        binding
                            .assurance
                            .unwrap_or(effinterp_proto::CausalAssurance::Conservative)
                    } else {
                        effinterp_proto::CausalAssurance::Conservative
                    },
                    from: compile_binding_end(&binding.from),
                    to: compile_binding_end(&binding.to),
                });
            }
        }
    }
    bindings
}

/// A symbolic filename does not obscure its byte route when option parsing
/// cannot reinterpret it. Control words and option-shaped expansions stay unknown.
pub(in crate::models) fn reviewed_read_operand(
    word: &Word,
    index: u32,
    dashdash: Option<u32>,
) -> bool {
    word.as_literal().is_some()
        || dashdash.is_some_and(|separator| index > separator)
        || matches!(word.parts.as_slice(), [WordPart::Glob(pattern)] if {
            let prefix = pattern.split(['*', '?', '[']).next().unwrap_or_default();
            !prefix.is_empty() && !prefix.starts_with('-')
        })
}

fn compile_binding_end(end: &BindingEndDeclaration) -> ModelBindingEnd {
    match end {
        BindingEndDeclaration::Port { port } => ModelBindingEnd::Port(port.clone()),
        BindingEndDeclaration::Effect {
            operation,
            selection,
        } => ModelBindingEnd::Effect {
            operation: operation.clone(),
            selection: *selection,
        },
    }
}
