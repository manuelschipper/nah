//! Keyed array assignment: a `([k]=v ...)` literal, an associative array's
//! `(k v ...)` pairs, and a `NAME[k]=v` write to an array the walk knows by
//! value (`ArrayValue::Keyed`). Element reads are in
//! `word_expansion/array_expansion.rs`.

use crate::builder::PlanBuilder;
use crate::builder::ScriptInterpreter;
use crate::flow::FlowRef;
use crate::shell::lex::{Seg, ShellSpan, WordTok};
use crate::shell::shell_env::{ArrayValue, KeyedElement, ShellEnv};
use crate::shell::{Converted, Shell, parse};

use super::array_assignment::held_scalar_element;
use super::variable_declaration::{CaseAttribute, convert_declared_case};
use super::{MAX_ARRAY_VALUES, captured_literal};

/// What a `(...)` literal of keyed elements binds.
pub(super) enum KeyedArrayLiteral {
    /// The entry lists it may bind, one per alternative expansion, to an
    /// associative array or not.
    Lists {
        lists: Vec<Vec<KeyedElement>>,
        associative: bool,
    },
    /// Entries the walk cannot list, as when `[k]=v` and plain elements mix;
    /// these producers may supply their bytes.
    Unknown(Vec<FlowRef>),
}

/// Whether a `declare -A` made `name` associative. bash refuses the
/// attribute to an indexed array, so an array of a name that holds it is
/// associative, whatever the walk knows of its entries.
pub(super) fn declared_associative(env: &ShellEnv, name: &str) -> bool {
    env.value_attributes
        .get(name)
        .is_some_and(|attributes| attributes.associative)
}

/// The key a subscript spells in literal text alone. A key an expansion
/// computes stays unnamed, even where the walk reads a value for it from
/// the host's environment, which the shell running the command may not
/// share: an entry under an unnamed key may be read by any key.
fn spelled_array_key(subscript: &WordTok) -> Option<String> {
    crate::shell::literal_word_text(subscript)
}

/// The key a written `[k]=` or `NAME[k]=` subscript spells. zsh parses a
/// subscript as if double-quoted, so the quotes of a quoted subscript may
/// stay in its key: where the shell may be zsh such a key stays unnamed, as
/// does one bash may tilde-expand.
fn spelled_subscript_key(subscript: &WordTok, may_be_zsh: bool) -> Option<String> {
    let quoted = subscript
        .segs
        .iter()
        .any(|seg| matches!(seg, Seg::Literal { quoted: true, .. }));
    spelled_array_key(subscript).filter(|key| !(key.contains('~') || may_be_zsh && quoted))
}

/// The key a `NAME[k]=` write names in an associative array, as
/// `spelled_subscript_key` reads it under the walk's shell.
pub(super) fn written_subscript_key(builder: &PlanBuilder, subscript: &WordTok) -> Option<String> {
    spelled_subscript_key(subscript, keyed_write_may_be_zsh(builder))
}

/// Whether the shell running a keyed write may be zsh.
fn keyed_write_may_be_zsh(builder: &PlanBuilder) -> bool {
    matches!(
        builder.script_interpreter(),
        ScriptInterpreter::Program("zsh") | ScriptInterpreter::Unresolved
    )
}

impl Shell<'_> {
    /// The keyed entries of the `(...)` literal `source`, or `None` for a
    /// literal of plain elements bound to an indexed array, which bind by
    /// position (`expand_array_literal`). In an associative array a
    /// subscript is a key and plain elements pair up as key and value (bash
    /// 5.1 and zsh). An indexed array's subscripts are arithmetic and may
    /// leave gaps, so its entries keep no key. Values take the case `case`
    /// converts them to.
    pub(super) fn expand_keyed_array_literal(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        source: &str,
        span: ShellSpan,
        associative: bool,
        case: CaseAttribute,
    ) -> Option<KeyedArrayLiteral> {
        let words = self.array_literal_words(builder, source, span)?;
        let elements = words
            .iter()
            .map(parse::split_subscripted_array_element)
            .collect::<Vec<_>>();
        if elements.iter().all(Option::is_none) {
            return associative.then(|| self.paired_array_literal(builder, env, &words, case));
        }
        let mut producers = Vec::new();
        let mut entries = Vec::new();
        let mut listed = true;
        for (word, element) in words.iter().zip(elements) {
            let Some(element) = element else {
                // bash gives a plain element beside keyed ones the next
                // index of an indexed array and refuses it in an associative
                // one, whose pairs form reads `[k]=v` as text.
                producers.extend(self.convert_word(builder, env, word, false, true).producers);
                listed = false;
                continue;
            };
            // The subscript expands even where it names no key: its command
            // substitutions run.
            self.convert_word(builder, env, &element.subscript, false, true);
            let mut value = self.convert_word(builder, env, &element.value, false, true);
            convert_declared_case(&mut value.word, case);
            producers.extend(value.producers.iter().cloned());
            // `[k]+=v` extends the value an earlier entry gave the key.
            listed &= !element.append;
            entries.push(KeyedElement {
                key: associative
                    .then(|| {
                        spelled_subscript_key(&element.subscript, keyed_write_may_be_zsh(builder))
                    })
                    .flatten(),
                value,
            });
        }
        Some(if listed {
            KeyedArrayLiteral::Lists {
                lists: vec![entries],
                associative,
            }
        } else {
            KeyedArrayLiteral::Unknown(producers)
        })
    }

    /// An associative literal of plain elements: each pair of words is a
    /// key and its value. bash 5.1 gives an odd last key an empty value and
    /// zsh refuses the assignment, so an odd count lists nothing. Pairs are
    /// listed only when each word expands to one word, and a key is named
    /// only when spelled in literal text.
    fn paired_array_literal(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        words: &[WordTok],
        case: CaseAttribute,
    ) -> KeyedArrayLiteral {
        let expansion = self.expand_words(builder, env, words, true, false);
        let producers = expansion
            .variants
            .iter()
            .flatten()
            .flat_map(|word| word.producers.iter().cloned())
            .collect::<Vec<_>>();
        let [variant] = expansion.variants.as_slice() else {
            return KeyedArrayLiteral::Unknown(producers);
        };
        if expansion.overflowed || variant.len() != words.len() || !words.len().is_multiple_of(2) {
            return KeyedArrayLiteral::Unknown(producers);
        }
        let list = words
            .chunks_exact(2)
            .zip(variant.chunks_exact(2))
            .map(|(spelled, expanded)| {
                let mut value = expanded[1].clone();
                convert_declared_case(&mut value.word, case);
                // A spelled key a glob or tilde changed is not the key.
                let key = spelled_array_key(&spelled[0])
                    .filter(|key| captured_literal(&expanded[0].word).as_ref() == Some(key));
                KeyedElement { key, value }
            })
            .collect();
        KeyedArrayLiteral::Lists {
            lists: vec![list],
            associative: true,
        }
    }

    /// `NAME[k]=v` on an array known by value adds the entry to each list
    /// it may hold; `false` when the write is not one this can follow (an
    /// append to the element's value, a conditional write, a list at the
    /// word cap), which the caller leaves unknown.
    pub(super) fn add_keyed_array_entry(
        &self,
        env: &mut ShellEnv,
        name: &str,
        written_key: Option<String>,
        value: &Converted,
        append: bool,
        conditional: bool,
    ) -> bool {
        let max_shell_words =
            usize::try_from(self.nest.limits.max_shell_words).unwrap_or(usize::MAX);
        let Some(ArrayValue::Keyed { lists, associative }) = env.arrays.get_mut(name) else {
            return false;
        };
        let key = written_key.filter(|_| *associative);
        if append || conditional || lists.iter().any(|list| list.len() >= max_shell_words) {
            return false;
        }
        for list in lists {
            list.push(KeyedElement {
                key: key.clone(),
                value: value.clone(),
            });
        }
        env.vars.remove(name);
        true
    }
}

/// Record a keyed array assignment, as `bind_array_variable` records a
/// positional one: an unconditional write replaces the lists, a conditional
/// one adds its lists to those the array held (or to the empty array an
/// unset name reads as), and an append extends each list. Anything else, and
/// more lists or entries than the caps, leaves the array unknown.
pub(super) fn bind_keyed_array_variable(
    builder: &mut PlanBuilder,
    env: &mut ShellEnv,
    name: String,
    literal: KeyedArrayLiteral,
    append: bool,
    conditional: bool,
    max_shell_words: u64,
) {
    // A readonly array keeps its entries (`bind_array_variable`).
    if env.readonly.contains(&name) {
        return;
    }
    let conditional = conditional || env.readonly_unsure.contains(&name);
    if crate::shell::RUNTIME_HOME_SELECTORS.contains(&name.as_str()) {
        env.runtime_homes_unknown = true;
    }
    if !conditional && !append {
        env.vars.remove(&name);
    } else if let Some(entry) = env.vars.get_mut(&name) {
        entry.conditional_word = None;
    }
    let mut previous = env.arrays.remove(&name);
    // A scalar is element 0 (key `0` of an associative array) of the array
    // an assignment that may not run would replace, as for an indexed
    // literal (`bind_array_variable`).
    if conditional
        && !append
        && previous.is_none()
        && let Some(element) = held_scalar_element(env, &name)
    {
        let associative = matches!(
            literal,
            KeyedArrayLiteral::Lists {
                associative: true,
                ..
            }
        );
        previous = Some(ArrayValue::Keyed {
            lists: vec![vec![KeyedElement {
                key: associative.then(|| "0".to_owned()),
                value: element,
            }]],
            associative,
        });
    }
    let mut read = match &literal {
        KeyedArrayLiteral::Lists { lists, .. } => lists
            .iter()
            .flatten()
            .flat_map(|entry| entry.value.producers.iter().cloned())
            .collect(),
        KeyedArrayLiteral::Unknown(producers) => producers.clone(),
    };
    let mut file_lines = false;
    if (append || conditional)
        && let Some(previous) = &previous
    {
        read.extend(previous.producers());
        file_lines = matches!(
            previous,
            ArrayValue::Unknown {
                file_lines: true,
                ..
            }
        );
    }
    read.sort();
    read.dedup();
    let KeyedArrayLiteral::Lists { lists, associative } = literal else {
        env.arrays.insert(
            name,
            ArrayValue::Unknown {
                read,
                file_lines,
                precmd_tail: Vec::new(),
            },
        );
        return;
    };
    // Lists of the other kind of array are not this array's alternatives.
    let previous = previous.filter(|previous| {
        !matches!(previous, ArrayValue::Keyed { associative: held, .. } if *held != associative)
    });
    let lists = match previous {
        _ if !append && !conditional => Some(lists),
        Some(ArrayValue::Keyed { lists: bases, .. }) if append => {
            let mut appended = Vec::with_capacity(bases.len() * lists.len());
            for base in &bases {
                for list in &lists {
                    let mut extended = base.clone();
                    extended.extend(list.iter().cloned());
                    appended.push(extended);
                }
            }
            if conditional {
                let mut alternatives = bases;
                alternatives.extend(appended);
                Some(alternatives)
            } else {
                Some(appended)
            }
        }
        Some(ArrayValue::Keyed {
            lists: mut bases, ..
        }) if !append => {
            bases.extend(lists);
            Some(bases)
        }
        None if !append => {
            let mut alternatives = vec![Vec::new()];
            alternatives.extend(lists);
            Some(alternatives)
        }
        _ => None,
    };
    let max_shell_words = usize::try_from(max_shell_words).unwrap_or(usize::MAX);
    let value = match lists {
        Some(lists) if lists.iter().any(|list| list.len() > max_shell_words) => {
            builder.note_saturated("max_shell_words");
            None
        }
        Some(lists) if !lists.is_empty() && lists.len() <= MAX_ARRAY_VALUES => {
            Some(ArrayValue::Keyed { lists, associative })
        }
        _ => None,
    };
    env.arrays.insert(
        name,
        value.unwrap_or(ArrayValue::Unknown {
            read,
            file_lines,
            precmd_tail: Vec::new(),
        }),
    );
}
