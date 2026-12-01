//! Which shell array indexing rules the walk can establish.

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::shell::shell_env::{ArrayValue, ShellEnv};
use crate::shell::{Converted, Shell};
use crate::word::{Word, WordPart};

use super::super::redirection::descriptor_word;
use super::{MAX_ARGV_VARIANTS, WordConversion};

/// Whether this walk's shell may be zsh, whose arrays differ from bash's: by
/// default `${a[1]}` is the first element and a bare `$a` all of them, and
/// options its startup files may set (`KSH_ARRAYS`) restore bash's reading.
/// Bare array expansion remains unresolved where zsh's rules may apply.
///
/// The exception is the descriptor array bash's `coproc` binds, in a runtime
/// shell Nah cannot name. Only bash binds it: zsh's coprocess is reached
/// through `>&p` and leaves the name unset, and a shell without `coproc`
/// fails the command. Either way the expansion names no descriptor and its
/// redirection fails before the command runs, so bash's reading is the one
/// under which anything runs.
pub(super) fn array_indexing_may_be_zsh(builder: &PlanBuilder, env: &ShellEnv, name: &str) -> bool {
    match builder.script_interpreter() {
        ScriptInterpreter::Program("zsh") => true,
        ScriptInterpreter::Unresolved => !coprocess_array(env, name),
        _ => false,
    }
}

/// Whether `name` holds the descriptors a `coproc` bound, as it bound them.
fn coprocess_array(env: &ShellEnv, name: &str) -> bool {
    let Some(elements) = env.arrays.get(name).and_then(ArrayValue::definite) else {
        return false;
    };
    !elements.is_empty()
        && elements.iter().all(|element| {
            env.coprocess_fds
                .iter()
                .any(|descriptor| element.word == descriptor_word(*descriptor))
        })
}

impl Shell<'_> {
    /// A whole-word array splice supplies one argv candidate per binding,
    /// provided the product with the existing variants fits the argv cap.
    pub(super) fn array_splice_candidates(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        name: &str,
        variant_count: usize,
    ) -> Option<Vec<Vec<Converted>>> {
        let mut candidates = env
            .arrays
            .get(name)
            .map(|value| value.candidates().to_vec())
            .unwrap_or_default();
        if candidates.is_empty()
            || variant_count.saturating_mul(candidates.len()) > MAX_ARGV_VARIANTS
        {
            return None;
        }
        for converted in candidates.iter_mut().flatten() {
            converted
                .assign_nodes
                .push(self.span_node(builder, converted.span));
        }
        Some(candidates)
    }

    /// In a mixed word, join definite array elements with spaces.
    /// Whole-word array splices are expanded by the argv entry point.
    pub(super) fn expand_array_elements(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        name: &str,
        conversion: &mut WordConversion,
    ) {
        let WordConversion {
            parts,
            assign_nodes,
            producers,
            ..
        } = conversion;
        crate::shell::observed_producers::record_loop_read(
            env.loop_reads.as_ref(),
            name,
            &env.arrays
                .get(name)
                .map_or(Vec::new(), ArrayValue::producers),
        );
        match env.arrays.get(name).and_then(ArrayValue::definite) {
            Some(elems) => {
                for (i, el) in elems.iter().enumerate() {
                    if i > 0 {
                        parts.push(WordPart::Literal(" ".to_string()));
                    }
                    assign_nodes.push(self.span_node(builder, el.span));
                    assign_nodes.extend(&el.assign_nodes);
                    producers.extend(el.producers.iter().cloned());
                    parts.extend(el.word.parts.iter().cloned());
                }
            }
            None => {
                if let Some(array) = env.arrays.get(name) {
                    producers.extend(array.producers());
                }
                parts.push(WordPart::Unknown);
            }
        }
    }

    /// An array element keeps the producers of its binding. When its index
    /// cannot be established, retain the array's possible producers.
    pub(super) fn expand_array_element(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        name: &str,
        subscript: &str,
        conversion: &mut WordConversion,
    ) {
        let WordConversion {
            parts,
            assign_nodes,
            producers,
            ..
        } = conversion;
        crate::shell::observed_producers::record_loop_read(
            env.loop_reads.as_ref(),
            name,
            &env.arrays
                .get(name)
                .map_or(Vec::new(), ArrayValue::producers),
        );
        let index = self.known_array_index(builder, env, name, subscript);
        if let (Some(ArrayValue::Alternatives(candidates)), Some(index)) =
            (env.arrays.get(name), index)
        {
            let mut words = Vec::new();
            for candidate in candidates {
                let word = if let Some(element) = candidate.get(index) {
                    assign_nodes.push(self.span_node(builder, element.span));
                    assign_nodes.extend(&element.assign_nodes);
                    producers.extend(element.producers.iter().cloned());
                    element.word.clone()
                } else {
                    Word::literal("")
                };
                if !words.contains(&word) {
                    words.push(word);
                }
            }
            if words.len() as u64 > self.nest.limits.max_value_cardinality {
                builder.note_saturated("max_value_cardinality");
                parts.push(WordPart::Unknown);
            } else if words.len() == 1 {
                parts.extend(words.pop().unwrap().parts);
            } else {
                parts.push(WordPart::Union(words));
            }
            return;
        }
        match env
            .arrays
            .get(name)
            .and_then(ArrayValue::definite)
            .zip(index)
            .and_then(|(elems, index)| elems.get(index))
        {
            Some(element) => {
                assign_nodes.push(self.span_node(builder, element.span));
                assign_nodes.extend(&element.assign_nodes);
                producers.extend(element.producers.iter().cloned());
                parts.extend(element.word.parts.iter().cloned());
            }
            None => {
                if let Some(array) = env.arrays.get(name) {
                    producers.extend(array.producers());
                }
                parts.push(WordPart::Unknown);
            }
        }
    }

    pub(in crate::shell::eval) fn known_array_index(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        name: &str,
        subscript: &str,
    ) -> Option<usize> {
        // An associative array's subscript is a key, not
        // arithmetic, unless it is a plain number.
        let associative = env
            .attributed
            .get(name)
            .is_some_and(|attributes| attributes.contains(&'A'));
        if builder.script_interpreter() == ScriptInterpreter::Program("zsh") {
            if associative {
                None
            } else {
                let value = if subscript.starts_with(crate::shell::lex::is_name_start)
                    && subscript.chars().all(crate::shell::lex::is_name_char)
                {
                    self.parameter_literal(env, subscript, None)
                } else {
                    Some(subscript.to_owned())
                };
                value
                    .filter(|value| {
                        !value.starts_with('0') && value.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .and_then(|value| value.parse::<usize>().ok()?.checked_sub(1))
            }
        } else if array_indexing_may_be_zsh(builder, env, name) {
            None
        } else if subscript.chars().all(|ch| ch.is_ascii_digit())
            // An indexed subscript is arithmetic, where a
            // leading 0 makes `010` octal 8.
            && (associative || subscript.len() == 1 || !subscript.starts_with('0'))
        {
            subscript.parse::<usize>().ok()
        } else if associative {
            None
        } else {
            self.known_arithmetic(env, subscript)
                .and_then(|index| usize::try_from(index).ok())
        }
    }
}
