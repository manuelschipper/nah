//! Shell array assignment and the element lists an array literal expands to.

use crate::builder::PlanBuilder;
use crate::shell::lex::{Seg, ShellSpan, Tok, WordTok};
use crate::shell::parse::ShellAssignment;
use crate::shell::shell_env::{ArrayValue, ShellEnv};
use crate::shell::{Converted, Shell, WordExpansion, lex};

use super::{MAX_ARRAY_VALUES, captured_literal};

impl Shell<'_> {
    pub(super) fn bind_array_element(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        assign: &ShellAssignment,
        mut element: Converted,
        conditional: bool,
        guarded: bool,
    ) {
        let mut subscript = self.convert_word(
            builder,
            env,
            assign.subscript.as_ref().expect("indexed assignment"),
            false,
            true,
        );
        self.apply_pending_assigns(builder, env, &mut subscript, conditional, guarded);
        self.apply_pending_assigns(builder, env, &mut element, conditional, guarded);
        let Some(name) = env.reference_target(&assign.name) else {
            return;
        };
        if env.readonly.contains(&name) {
            return;
        }
        env.unset.remove(&name);
        let index = captured_literal(&subscript.word)
            .and_then(|text| self.known_array_index(builder, env, &name, &text));
        let previous = env.arrays.get(&name);
        if let Some(index) = index
            && !assign.append
            && !env.attributed.get(&name).is_some_and(|a| a.contains(&'A'))
            && let Some(elements) = previous.and_then(ArrayValue::definite)
            && index <= elements.len()
        {
            let mut elements = elements.to_vec();
            if let Some(old) = elements.get_mut(index) {
                *old = element;
            } else {
                elements.push(element);
            }
            bind_array_variable(
                builder,
                env,
                name,
                vec![elements],
                false,
                conditional,
                self.nest.limits.max_shell_words,
            );
            return;
        }
        // The dense element list cannot represent a sparse write. An
        // unknown index may replace any element, so forget their values too.
        let mut read = element.producers;
        if let Some(previous) = previous {
            read.extend(previous.producers());
        }
        if let Some(previous) = env.vars.remove(&name) {
            read.extend(previous.producers_in_condition(builder, &env.chain_held));
        }
        read.sort();
        read.dedup();
        env.arrays.insert(
            name,
            ArrayValue::Unknown {
                read,
                file_lines: false,
                precmd_tail: Vec::new(),
            },
        );
    }

    /// Candidate element lists of a `(...)` array literal: the inner text is
    /// re-lexed into words and expanded (splices included). Inner spans are
    /// offset into the outer source so each element keeps exact provenance.
    pub(super) fn expand_array_literal(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        source: &str,
        span: ShellSpan,
    ) -> WordExpansion {
        let lexed = lex::lex(source);
        if lexed.error.is_some() {
            return WordExpansion {
                variants: Vec::new(),
                overflowed: false,
                first_retained_token: None,
            };
        }
        let mut toks = Vec::new();
        for tok in lexed.toks {
            if let Tok::Word(mut word) = tok {
                if !self.charge(builder, 1, 0, span) {
                    return WordExpansion {
                        variants: Vec::new(),
                        overflowed: false,
                        first_retained_token: None,
                    };
                }
                respan(&mut word, span);
                toks.push(word);
            }
        }
        self.expand_words(builder, env, &toks, true, false)
    }
}

/// Record an array assignment. Mirrors `bind_scalar_variable`: an unconditional write
/// replaces the possible values, a conditional write unions them; `append`
/// extends every list the array may already hold. Empty or too many
/// candidates leave the array statically unknown, as does a conditional
/// write of unknown candidates over known ones, or of any candidates over
/// an unknown array, which keeps its `file_lines` mark: the write may be
/// skipped.
pub(super) fn bind_array_variable(
    builder: &mut PlanBuilder,
    env: &mut ShellEnv,
    name: String,
    mut candidates: Vec<Vec<Converted>>,
    append: bool,
    conditional: bool,
    max_shell_words: u64,
) {
    if crate::shell::RUNTIME_HOME_SELECTORS.contains(&name.as_str()) {
        env.runtime_homes_unknown = true;
    }
    // A definite array assignment replaces any scalar of the same name, so a
    // later bare `$name` names the array's first element, not the old scalar.
    if !conditional && !append {
        env.vars.remove(&name);
    } else if let Some(entry) = env.vars.get_mut(&name) {
        // The array may have replaced the scalar's first element.
        entry.conditional_word = None;
    }
    let mut previous = env.arrays.remove(&name);
    // Where the result is left unknown, its elements may still hold the bytes
    // the assigned words carry, and those of the lists it may already hold.
    let mut carried = candidates
        .iter()
        .flatten()
        .flat_map(|element| element.producers.iter().cloned())
        .collect::<Vec<_>>();
    if (append || conditional)
        && let Some(previous) = &previous
    {
        carried.extend(previous.producers());
    }
    carried.sort();
    carried.dedup();
    let kept_unknown = (append || conditional)
        .then_some(previous.as_ref())
        .flatten()
        .and_then(|previous| match previous {
            ArrayValue::Unknown { file_lines, .. } => Some(*file_lines),
            _ => None,
        });
    let file_lines = kept_unknown == Some(true);
    let mut precmd_tail = Vec::new();
    if name == "precmd_functions"
        && append
        && !conditional
        && matches!(
            builder.script_interpreter(),
            crate::builder::ScriptInterpreter::Program("zsh")
        )
        && !matches!(previous, Some(ArrayValue::Definite(_)))
        && let [added] = candidates.as_slice()
    {
        if let Some(ArrayValue::Unknown {
            precmd_tail: prior, ..
        }) = &mut previous
        {
            precmd_tail = std::mem::take(prior);
        }
        if precmd_tail.len().saturating_add(added.len()) as u64 <= max_shell_words {
            precmd_tail.extend_from_slice(added);
        } else {
            precmd_tail.clear();
            builder.note_saturated("max_shell_words");
        }
    }
    if append {
        candidates = match previous {
            Some(ArrayValue::Definite(mut base)) if !conditional && candidates.len() == 1 => {
                base.extend(candidates.pop().unwrap());
                vec![base]
            }
            Some(previous) => {
                let bases = previous.into_candidates();
                if bases.is_empty() || candidates.is_empty() {
                    Vec::new()
                } else {
                    let mut appended = Vec::with_capacity(bases.len() * candidates.len());
                    for base in &bases {
                        for candidate in &candidates {
                            let mut list = base.clone();
                            list.extend(candidate.iter().cloned());
                            appended.push(list);
                        }
                    }
                    if conditional {
                        let mut alternatives = bases;
                        alternatives.extend(appended);
                        alternatives
                    } else {
                        appended
                    }
                }
            }
            None => Vec::new(),
        };
    } else if kept_unknown.is_some() {
        candidates = Vec::new();
    } else if conditional && !candidates.is_empty() {
        let mut alternatives = previous
            .map(ArrayValue::into_candidates)
            .unwrap_or_default();
        alternatives.extend(candidates);
        candidates = alternatives;
    }
    let max_shell_words = usize::try_from(max_shell_words).unwrap_or(usize::MAX);
    let value = if candidates
        .iter()
        .any(|candidate| candidate.len() > max_shell_words)
    {
        builder.note_saturated("max_shell_words");
        ArrayValue::Unknown {
            read: carried,
            file_lines,
            precmd_tail: Vec::new(),
        }
    } else if candidates.is_empty() || candidates.len() > MAX_ARRAY_VALUES {
        ArrayValue::Unknown {
            read: carried,
            file_lines,
            precmd_tail,
        }
    } else if !conditional && candidates.len() == 1 {
        ArrayValue::Definite(candidates.pop().unwrap())
    } else {
        ArrayValue::Alternatives(candidates)
    };
    env.arrays.insert(name, value);
}

/// Offset a re-lexed array-element word and its nested segments into the
/// array literal's position in the outer source.
fn respan(w: &mut WordTok, outer_span: ShellSpan) {
    let offset = outer_span.start;
    w.span.start += offset;
    w.span.end += offset;
    for seg in &mut w.segs {
        match seg {
            Seg::CommandSub { span, .. }
            | Seg::Arith { span }
            | Seg::ProcSub { span }
            | Seg::ArrayLit { span, .. } => {
                span.start += offset;
                span.end += offset;
            }
            _ => {}
        }
    }
}
