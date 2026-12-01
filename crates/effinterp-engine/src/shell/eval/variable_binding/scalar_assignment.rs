//! What a scalar assignment retains from the expanded word and earlier writes.

use effinterp_proto::{BoundaryClass, BoundaryReason};

use crate::builder::PlanBuilder;
use crate::shell::lex::Seg;
use crate::shell::saturation_memos::variable_saturation_key;
use crate::shell::shell_env::ShellEnv;
use crate::shell::{CapturedName, Converted, Shell, literal_word_text, parse};
use crate::word::{ShellFile, Word, WordPart};

use super::super::word_expansion::field_splitting::printed_segment_or_nothing;
use super::super::word_expansion::parameter_expansion::shell_sets_initial_value;
use super::super::word_expansion::variable_expansion::variable_provenance_node;
use super::transparent_writes::record_transparent_write;
use super::{bind_scalar_variable, captured_literal};

impl Shell<'_> {
    /// A retained short-circuit condition preserves the assigned word for
    /// uses that can only run after the scalar assignment.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn bind_scalar_assignment(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        assign: &parse::ShellAssignment,
        mut converted: Converted,
        conditional: bool,
        guarded: bool,
        word_condition: Option<effinterp_proto::Condition>,
        rejected_declaration: bool,
    ) {
        let Some(target) = env.reference_target(&assign.name) else {
            self.opaque_boundary(
                builder,
                BoundaryReason::UNRESOLVED_SOURCE,
                BoundaryClass::Unresolved,
                "cyclic or unresolved nameref assignment",
                assign.span,
            );
            return;
        };
        let mut resolved = assign.clone();
        resolved.name = target;
        let assign = &resolved;
        self.apply_pending_assigns(builder, env, &mut converted, conditional, guarded);
        if env.readonly.contains(&assign.name) {
            return;
        }
        // A plain assignment copies the scalar before field splitting or
        // pathname expansion. Its next use selects from the original binding.
        if !assign.append
            && matches!(
                converted.word.shell_file.as_deref(),
                Some(ShellFile::Expansion { .. })
            )
            && !env.value_attributes.contains_key(&assign.name)
            && let [Seg::Env { name, .. }] = assign.value.segs.as_slice()
            && let Some(source) = env.reference_target(name)
            && let Some(word) = env
                .vars
                .get(&source)
                .and_then(|entry| entry.observed_word(builder, &env.chain_held))
            && word.parts == converted.word.parts
            && matches!(word.shell_file.as_deref(), Some(ShellFile::Binding { .. }))
        {
            converted.word.shell_file = word.shell_file.clone();
        }
        let mut literal = converted.word.as_literal().map(str::to_string);
        if !assign.append && converted.captured_name == CapturedName::ObservedFile {
            literal = captured_literal(&converted.word);
        }
        if assign.append {
            literal = match (
                env.vars.get(&assign.name).and_then(|entry| {
                    entry
                        .literal_in_condition(builder, &env.chain_held)
                        .map(str::to_string)
                }),
                literal,
            ) {
                (Some(prev), Some(next)) => Some(prev + &next),
                _ => None,
            };
        }
        let mut antecedents = converted.assign_nodes;
        if conditional && let Some(previous) = env.vars.get_mut(&assign.name) {
            antecedents.push(variable_provenance_node(
                builder,
                self.scope,
                previous,
                &env.chain_held,
            ));
        }
        let prior_is_empty = conditional
            && !assign.append
            && self.nest.limits.max_value_cardinality >= 2
            && !env.unread_source
            && !env.startup_may_set.contains(&assign.name)
            && !env.arrays.contains_key(&assign.name)
            && !shell_sets_initial_value(&assign.name)
            && self
                .nest
                .injected_environment_node_for(&assign.name)
                .is_none()
            && env
                .vars
                .get(&assign.name)
                .is_some_and(|entry| !entry.script_may_set && entry.value.as_deref() == Some(""));
        let previous_word = env
            .vars
            .get(&assign.name)
            .map(|entry| {
                entry
                    .word_in_condition(builder)
                    .cloned()
                    .unwrap_or_else(|| match &entry.value {
                        Some(value) => Word::literal(value.clone()),
                        // No definite value, but earlier conditional writes
                        // left literal candidates. They are alternatives of
                        // this name just as the unknown path is, so the union
                        // this assignment extends must carry them; collapsing
                        // them to `Unknown` drops every earlier branch.
                        None => Word::new(vec![WordPart::Union(
                            std::iter::once(Word::new(vec![WordPart::Unknown]))
                                .chain(entry.may.iter().cloned().map(Word::literal))
                                .collect(),
                        )]),
                    })
            })
            .unwrap_or_else(|| Word::new(vec![WordPart::Unknown]));
        // A conditional or guarded write may not run, so a prior concealed
        // capture can still reach a later head; a definite write replaces it.
        let prior_capture = env
            .vars
            .get(&assign.name)
            .map_or(CapturedName::Visible, |entry| entry.captured_name);
        let prior_transparent = env
            .vars
            .get(&assign.name)
            .map(|entry| entry.transparent_writes.clone())
            .unwrap_or_default();
        let preserves_lookup = conditional
            && !guarded
            && !assign.append
            && prior_capture == CapturedName::ObservedPathLookup
            && converted.word.as_literal().is_some()
            && literal_word_text(&assign.value).is_some();
        // An append rewrites the value, so it does not extend a same-literal
        // coverage proof; only a plain source literal does.
        let write_literal = (!assign.append)
            .then(|| captured_literal(&converted.word))
            .flatten();
        let write_condition = builder.current_condition();
        if !bind_scalar_variable(
            builder,
            env,
            assign.name.clone(),
            literal,
            conditional,
            guarded,
            assign.span,
            antecedents,
            converted.producers.clone(),
        ) {
            return;
        }
        let capture =
            if assign.append && converted.captured_name == CapturedName::ObservedPathLookup {
                CapturedName::Hidden
            } else {
                converted.captured_name
            };
        if let Some(entry) = env.vars.get_mut(&assign.name) {
            entry.captured_name = if preserves_lookup {
                CapturedName::ObservedPathLookup
            } else {
                capture.after_assignment(prior_capture, conditional || guarded)
            };
            entry.transparent_writes = prior_transparent;
            record_transparent_write(
                entry,
                conditional,
                guarded,
                capture != CapturedName::Visible,
                write_literal,
                write_condition,
            );
        }
        if let Some(entry) = env.vars.get_mut(&assign.name)
            && entry.value.is_none()
        {
            // A write that certainly ran replaces what the name may hold: only
            // the candidates this value supplies remain.
            if !conditional && !guarded && !assign.append {
                entry.may.clear();
            }
            entry.may.extend(converted.alts);
            entry.unresolved_default_override |= converted.unresolved_default_override;
            // Keep captured resources and symbolic executable paths through assignments.
            if !guarded
                && (!conditional
                    || converted
                        .word
                        .parts
                        .iter()
                        .any(|part| matches!(part, WordPart::Value(_))))
                && !assign.append
                && (converted
                    .word
                    .parts
                    .iter()
                    .any(|part| matches!(part, WordPart::Value(_)))
                    || matches!(converted.word.parts.last(), Some(WordPart::Literal(tail))
                    if tail.rsplit_once('/').is_some_and(|(_, name)| !name.is_empty())))
            {
                entry.word = Some(converted.word.clone());
                if conditional {
                    entry.word_condition = builder.current_condition();
                    if entry.word_condition.is_none() {
                        entry.word = None;
                    }
                }
            }
            if !assign.append
                && (self.nest.resolver.is_some()
                    || rejected_declaration && converted.word.as_literal().is_some())
                && !converted
                    .word
                    .parts
                    .iter()
                    .any(|part| matches!(part, WordPart::Value(_)))
                && (converted.word.as_literal().is_none() || conditional)
            {
                let mut words = Vec::new();
                if conditional {
                    let previous = previous_word;
                    if let [WordPart::Union(alternatives)] = previous.parts.as_slice() {
                        words.extend(alternatives.clone());
                    } else {
                        words.push(previous);
                    }
                }
                if !words.contains(&converted.word) {
                    words.push(converted.word.clone());
                }
                if words.len() as u64 > self.nest.limits.max_value_cardinality {
                    words = vec![Word::new(vec![WordPart::Unknown])];
                    builder.note_saturated("max_value_cardinality");
                }
                entry.word = Some(if words.len() == 1 {
                    words.remove(0)
                } else {
                    Word::new(vec![WordPart::Union(words)])
                });
                entry.word_condition = None;
            }
            let definite = !conditional && !guarded && !assign.append;
            if definite
                && one_capture_with_text(&assign.value.segs, &converted.word.parts, |part| {
                    matches!(part, WordPart::Unknown)
                })
            {
                entry.word = Some(builder.unread_shell_scalar());
            } else if definite
                && one_capture_with_text(
                    &assign.value.segs,
                    &converted.word.parts,
                    |part| matches!(part, WordPart::Value(value) if printed_segment_or_nothing(value)),
                )
                && let Some(word) = &mut entry.word
            {
                bind_printed_name_identity(builder, word);
            }
            // These recorded arms reach their ends and overwrite the incoming
            // value, so it is no longer an alternative of their literals.
            if let Some(effinterp_proto::Condition::Atom { atom }) =
                entry.branches.first().map(|branch| &branch.condition)
                && entry.branches.len() == atom.arms as usize
                && entry.branches.len() as u64 <= self.nest.limits.max_value_cardinality
            {
                entry.word = Some(Word::new(vec![WordPart::Union(
                    entry
                        .branches
                        .iter()
                        .map(|branch| Word::literal(&branch.value))
                        .collect(),
                )]));
                entry.word_condition = None;
            }
            // A skip reads the observed empty inherited value. Keep that
            // alternative through expansion: adjacent text can make it a path.
            if prior_is_empty
                && converted.word.as_literal() != Some("")
                && converted
                    .word
                    .parts
                    .iter()
                    .all(|part| matches!(part, WordPart::Literal(_) | WordPart::Value(_)))
            {
                entry.word = Some(Word::new(vec![WordPart::Union(vec![
                    converted.word.clone(),
                    Word::literal(""),
                ])]));
                entry.word_condition = None;
            }
            entry.saturation_key = variable_saturation_key(
                entry.value.as_deref(),
                &entry.may,
                entry.word.as_ref(),
                entry.script_may_set,
                entry.unresolved_default_override,
            );
            if let Some(condition) = &entry.word_condition {
                let mut hash = blake3::Hasher::new();
                hash.update(entry.saturation_key.as_bytes());
                hash.update(condition.identity_key().as_bytes());
                entry.saturation_key = hash.finalize();
            }
            // The join serves uses that can bypass this write. Where the
            // write necessarily ran, keep its actual symbolic word.
            if let Some(condition) = word_condition
                && !assign.append
                && converted.word.as_literal().is_none()
                && !matches!(converted.word.parts.as_slice(), [WordPart::Unknown])
            {
                entry.conditional_word = Some(Box::new((condition, converted.word, capture)));
            }
        }
        if env.exported.contains(&assign.name) {
            env.unexported.remove(&assign.name);
            env.unexported_nodes.remove(&assign.name);
        }
    }
}

/// Give a variable's value that holds a printed segment this assignment's
/// own identity: each use names the one file the assignment's printed name
/// selects, as an unread capture's uses do.
pub(super) fn bind_printed_name_identity(builder: &mut PlanBuilder, word: &mut Word) {
    let single_field = word.parts.iter().all(|part| {
        !matches!(part, WordPart::Literal(text)
        if text.contains(|character: char| {
            character.is_whitespace() || "*?[".contains(character)
        }))
    });
    word.shell_file = Some(Box::new(ShellFile::Binding {
        name: builder.shell_scalar_binding(),
        single_field,
    }));
}

/// Whether an assigned value is one command substitution with literal text
/// on either side (`$(...)`, `$(...).sh`, `v$(...)`), whose expanded word
/// holds a part `captured` accepts where the substitution stood.
fn one_capture_with_text(
    segs: &[Seg],
    parts: &[WordPart],
    captured: impl Fn(&WordPart) -> bool,
) -> bool {
    match (segs, parts) {
        ([Seg::CommandSub { .. }], [part])
        | ([Seg::CommandSub { .. }, Seg::Literal { .. }], [part, WordPart::Literal(_)])
        | ([Seg::Literal { .. }, Seg::CommandSub { .. }], [WordPart::Literal(_), part])
        | (
            [
                Seg::Literal { .. },
                Seg::CommandSub { .. },
                Seg::Literal { .. },
            ],
            [WordPart::Literal(_), part, WordPart::Literal(_)],
        ) => captured(part),
        _ => false,
    }
}
