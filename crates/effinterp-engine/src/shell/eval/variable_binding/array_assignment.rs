//! Shell array assignment and the element lists an array literal expands to.

use effinterp_proto::ProvenanceRef;

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::flow::FlowRef;
use crate::shell::lex::{Seg, ShellSpan, Tok, WordTok};
use crate::shell::parse::ShellAssignment;
use crate::shell::shell_env::{ArrayValue, KeyedElement, ShellEnv};
use crate::shell::{CapturedName, Converted, Shell, WordExpansion, lex};
use crate::word::{Word, WordPart};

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
        let conditional = conditional || env.readonly_unsure.contains(&name);
        env.unset.remove(&name);
        if self.add_keyed_array_entry(
            env,
            &name,
            super::keyed_array_assignment::written_subscript_key(
                builder,
                assign.subscript.as_ref().expect("indexed assignment"),
            ),
            &element,
            assign.append,
            conditional,
        ) {
            return;
        }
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
        match self.array_literal_words(builder, source, span) {
            Some(toks) => self.expand_words(builder, env, &toks, true, false),
            None => WordExpansion {
                variants: Vec::new(),
                overflowed: false,
                first_retained_token: None,
            },
        }
    }

    /// The element words of a `(...)` array literal's inner text, placed in
    /// the outer source; `None` when the text does not lex or the walk's
    /// budget runs out.
    pub(super) fn array_literal_words(
        &self,
        builder: &mut PlanBuilder,
        source: &str,
        span: ShellSpan,
    ) -> Option<Vec<WordTok>> {
        let lexed = lex::lex(source);
        if lexed.error.is_some() {
            return None;
        }
        let mut toks = Vec::new();
        for tok in lexed.toks {
            if let Tok::Word(mut word) = tok {
                if !self.charge(builder, 1, 0, span) {
                    return None;
                }
                respan(&mut word, span);
                toks.push(word);
            }
        }
        Some(toks)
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
    // The shell refuses to assign a readonly array, wholly or by element
    // (`readonly variable`), and the array keeps its elements.
    if env.readonly.contains(&name) {
        return;
    }
    let conditional = conditional || env.readonly_unsure.contains(&name);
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
    // A scalar is element 0 of the array an assignment that may not run
    // would replace.
    if conditional
        && !append
        && previous.is_none()
        && let Some(element) = held_scalar_element(env, &name)
    {
        previous = Some(ArrayValue::Definite(vec![element]));
    }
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

/// A scalar assignment to a name that holds an array. bash stores it as
/// element 0 (key `0` of an associative array) and keeps the others; zsh
/// makes the name a scalar, so a known zsh drops the array. Where the shell
/// may be either, the array keeps bash's reading and an element read adds
/// zsh's (`array_expansion.rs`). The element is the literal the write
/// stored, or an unknown word carrying its producers. A write that may not
/// have run keeps the lists it would replace as alternatives.
#[allow(clippy::too_many_arguments)]
pub(super) fn assign_scalar_over_array(
    builder: &PlanBuilder,
    env: &mut ShellEnv,
    name: &str,
    literal: Option<&str>,
    conditional: bool,
    span: ShellSpan,
    antecedents: &[ProvenanceRef],
    producers: &[FlowRef],
) {
    let Some(array) = env.arrays.remove(name) else {
        return;
    };
    if builder.script_interpreter() == ScriptInterpreter::Program("zsh") {
        return;
    }
    let element = scalar_element(literal, span, antecedents, producers);
    let unknown = |array: &ArrayValue| ArrayValue::Unknown {
        read: array
            .producers()
            .into_iter()
            .chain(producers.iter().cloned())
            .collect(),
        file_lines: false,
        precmd_tail: Vec::new(),
    };
    let value = match &array {
        ArrayValue::Definite(_) | ArrayValue::Alternatives(_) => {
            let before = array.candidates().to_vec();
            let after = before
                .iter()
                .map(|list| {
                    let mut list = list.clone();
                    match list.first_mut() {
                        Some(first) => *first = element.clone(),
                        None => list.push(element.clone()),
                    }
                    list
                })
                .collect();
            let lists = written_lists(conditional, before, after);
            match lists.len() {
                1 => ArrayValue::Definite(lists.into_iter().next().unwrap_or_default()),
                count if count <= MAX_ARRAY_VALUES => ArrayValue::Alternatives(lists),
                _ => unknown(&array),
            }
        }
        ArrayValue::Keyed { lists, associative } => {
            let entry = KeyedElement {
                key: associative.then(|| "0".to_owned()),
                value: element,
            };
            let after = lists
                .iter()
                .map(|list| {
                    let mut list = list.clone();
                    list.push(entry.clone());
                    list
                })
                .collect();
            let lists = written_lists(conditional, lists.clone(), after);
            if lists.len() <= MAX_ARRAY_VALUES {
                ArrayValue::Keyed {
                    lists,
                    associative: *associative,
                }
            } else {
                unknown(&array)
            }
        }
        ArrayValue::Unknown { .. } => unknown(&array),
    };
    env.arrays.insert(name.to_owned(), value);
}

/// The lists an array holds after a write turned `before` into `after`:
/// `after` alone, or both where the write may not have run.
fn written_lists<T>(conditional: bool, before: Vec<T>, after: Vec<T>) -> Vec<T> {
    let mut lists = if conditional { before } else { Vec::new() };
    lists.extend(after);
    lists
}

/// The scalar `name` holds, as the element 0 an array assignment to the
/// name keeps where the assignment may not run.
pub(super) fn held_scalar_element(env: &ShellEnv, name: &str) -> Option<Converted> {
    let entry = env.vars.get(name)?;
    Some(scalar_element(
        entry.value.as_deref(),
        entry.span,
        &entry.antecedents,
        &entry.producers,
    ))
}

/// A scalar as an array element: its literal, or an unknown word carrying
/// its producers.
fn scalar_element(
    literal: Option<&str>,
    span: ShellSpan,
    antecedents: &[ProvenanceRef],
    producers: &[FlowRef],
) -> Converted {
    Converted {
        pending_assigns: Vec::new(),
        word: literal.map_or_else(|| Word::new(vec![WordPart::Unknown]), Word::literal),
        raw: literal.unwrap_or_default().to_owned(),
        span,
        assign_nodes: antecedents.to_vec(),
        alts: Vec::new(),
        unresolved_default_override: false,
        producers: producers.to_vec(),
        unquoted_substitution: false,
        captured_name: CapturedName::Visible,
        quoted_substitution: false,
        expanded_writes: None,
    }
}
