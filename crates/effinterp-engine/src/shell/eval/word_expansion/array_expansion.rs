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

    /// An array element keeps the producers of its binding. A subscript the
    /// walk cannot pin to one element reads the choice of every element it
    /// may name, or the empty word an unset element expands to; past
    /// `max_value_cardinality`, and for a subscript that is not one element,
    /// the element stays unknown with the array's possible producers.
    /// `quoted` says the expansion stands inside double quotes, which
    /// changes how bash reads quotes in an associative subscript.
    pub(super) fn expand_array_element(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        name: &str,
        subscript: &str,
        quoted: bool,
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
        let Some(array) = env.arrays.get(name) else {
            parts.push(WordPart::Unknown);
            return;
        };
        let reading = self.array_element_reading(builder, env, name, array, subscript, quoted);
        let Some(elements) = array_element_choices(array, &reading) else {
            producers.extend(array.producers());
            parts.push(WordPart::Unknown);
            return;
        };
        let mut words = Vec::new();
        for element in elements {
            let word = if let Some(element) = element {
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
        // A scalar assigned over the array is element 0 to bash, which the
        // array holds (`assign_scalar_over_array`); to zsh the name is that
        // scalar, whose subscript reads characters the walk does not take.
        if env.vars.contains_key(name) && array_indexing_may_be_zsh(builder, env, name) {
            let unknown = Word::new(vec![WordPart::Unknown]);
            if !words.contains(&unknown) {
                words.push(unknown);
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
    }

    /// Which elements of `array` the subscript `subscript` may name.
    fn array_element_reading(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        name: &str,
        array: &ArrayValue,
        subscript: &str,
        quoted: bool,
    ) -> ArrayElementReading {
        let zsh = builder.script_interpreter() == ScriptInterpreter::Program("zsh");
        let may_be_zsh = zsh || array_indexing_may_be_zsh(builder, env, name);
        // zsh reads `a[1,2]` as a range and `a[(i)x]` or `a[(r)pat]` through
        // subscript flags: neither is one element.
        if may_be_zsh && (subscript.trim_start().starts_with('(') || subscript.contains(',')) {
            return ArrayElementReading::NotOneElement;
        }
        match array {
            ArrayValue::Keyed {
                associative: true, ..
            } => self
                .associative_keys(env, subscript, quoted, zsh, may_be_zsh)
                .map_or(ArrayElementReading::AnyElement, ArrayElementReading::Keys),
            ArrayValue::Keyed { .. } => ArrayElementReading::AnyElement,
            _ if zsh && subscript_is_associative(env, name) => ArrayElementReading::AnyElement,
            _ if zsh => self.zsh_array_readings(env, subscript).map_or(
                ArrayElementReading::AnyElement,
                ArrayElementReading::Positions,
            ),
            _ if !may_be_zsh => self
                .bash_array_index(env, name, subscript)
                .map_or(ArrayElementReading::AnyElement, |index| {
                    ArrayElementReading::Positions(vec![Some(index)])
                }),
            // The shell may be bash, counting from 0, or zsh, counting from
            // 1 unless its startup files set `KSH_ARRAYS`, which counts as
            // bash does.
            _ => self
                .bash_array_index(env, name, subscript)
                .zip(self.zsh_array_readings(env, subscript))
                .map_or(ArrayElementReading::AnyElement, |(bash, mut zsh)| {
                    zsh.insert(0, Some(bash));
                    ArrayElementReading::Positions(zsh)
                }),
        }
    }

    /// The keys an associative subscript may name, one per reading a shell
    /// the walk cannot rule out gives it; `None` where some reading names
    /// a key the walk cannot tell, and the read takes any element.
    ///
    /// bash removes the quotes of a subscript, except that inside a
    /// double-quoted expansion its single quotes may stay (`"${d['k']}"`
    /// reads `k` or `'k'`), and it may tilde-expand `~`. zsh parses a
    /// subscript as if double-quoted: its quotes stay in the key and only a
    /// lone `$NAME` or `${NAME}` is a key the walk reads.
    fn associative_keys(
        &self,
        env: &ShellEnv,
        subscript: &str,
        quoted: bool,
        zsh: bool,
        may_be_zsh: bool,
    ) -> Option<Vec<String>> {
        let mut keys = Vec::new();
        if !zsh {
            if subscript.contains('~') {
                return None;
            }
            if quoted && subscript.contains('\'') {
                if subscript.contains('$') {
                    return None;
                }
                keys.push(subscript.to_owned());
            }
            keys.push(self.bash_associative_key(env, subscript)?);
        }
        if may_be_zsh {
            if subscript.contains(|ch: char| ch.is_whitespace() || ch == '\\' || ch == '`') {
                return None;
            }
            let key = match self.variable_key(env, subscript) {
                Some(value) => value?,
                None if subscript.contains('$') => return None,
                None => subscript.to_owned(),
            };
            keys.push(key);
        }
        keys.sort();
        keys.dedup();
        Some(keys)
    }

    /// The key bash reads a subscript as once its quotes are removed: its
    /// literal text, or the value the script gave a lone `$NAME` or
    /// `${NAME}`, bare or double-quoted; `None` for any other expansion.
    fn bash_associative_key(&self, env: &ShellEnv, subscript: &str) -> Option<String> {
        if let Some(text) = subscript
            .strip_prefix('\'')
            .and_then(|rest| rest.strip_suffix('\''))
            .filter(|text| !text.contains('\''))
        {
            return Some(text.to_owned());
        }
        let unquoted = subscript
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap_or(subscript);
        if unquoted.contains(['"', '\'']) {
            return None;
        }
        match self.variable_key(env, unquoted) {
            Some(value) => value,
            None => (!unquoted.contains('$')).then(|| unquoted.to_owned()),
        }
    }

    /// For a subscript that is a lone `$NAME` or `${NAME}`, the value the
    /// script gave the variable, `Some(None)` where it gave none the walk
    /// knows; `None` for any other subscript. A value only the host's
    /// environment shows stays unknown: the shell running the command may
    /// not share it.
    fn variable_key(&self, env: &ShellEnv, subscript: &str) -> Option<Option<String>> {
        let variable = subscript
            .strip_prefix("${")
            .and_then(|rest| rest.strip_suffix('}'))
            .or_else(|| subscript.strip_prefix('$'))
            .filter(|name| {
                name.starts_with(crate::shell::lex::is_name_start)
                    && name.chars().all(crate::shell::lex::is_name_char)
            })?;
        Some(
            env.reference_target(variable)
                .and_then(|target| env.vars.get(&target))
                .filter(|entry| entry.script_set)
                .and_then(|entry| entry.value.clone()),
        )
    }

    /// The one element index a subscript names under the walk's shell,
    /// as an assignment needs it; `None` when the shell may read it either
    /// way or it is not established.
    pub(in crate::shell::eval) fn known_array_index(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        name: &str,
        subscript: &str,
    ) -> Option<usize> {
        if builder.script_interpreter() == ScriptInterpreter::Program("zsh") {
            if subscript_is_associative(env, name) {
                None
            } else {
                self.zsh_array_index(env, subscript)
            }
        } else if array_indexing_may_be_zsh(builder, env, name) {
            None
        } else {
            self.bash_array_index(env, name, subscript)
        }
    }

    /// The 0-based index zsh assigns from a literal or `NAME` subscript,
    /// counting from 1; `None` for a subscript of 0 or any other form.
    fn zsh_array_index(&self, env: &ShellEnv, subscript: &str) -> Option<usize> {
        self.zsh_subscript_number(env, subscript)?.checked_sub(1)
    }

    /// The indexes a zsh read may take from a literal or `NAME` subscript,
    /// `None` within standing for no element: n names element n - 1, and 0
    /// names none, or the first element where `KSH_ZERO_SUBSCRIPT` or
    /// `KSH_ARRAYS` is set. `None` for any other form.
    fn zsh_array_readings(&self, env: &ShellEnv, subscript: &str) -> Option<Vec<Option<usize>>> {
        Some(match self.zsh_subscript_number(env, subscript)? {
            0 => vec![Some(0), None],
            number => vec![Some(number - 1)],
        })
    }

    /// The number a literal or `NAME` zsh subscript spells in decimal.
    fn zsh_subscript_number(&self, env: &ShellEnv, subscript: &str) -> Option<usize> {
        let value = if subscript.starts_with(crate::shell::lex::is_name_start)
            && subscript.chars().all(crate::shell::lex::is_name_char)
        {
            self.parameter_literal(env, subscript, None)
        } else {
            Some(subscript.to_owned())
        };
        value
            .filter(|value| {
                (value == "0" || !value.starts_with('0'))
                    && value.bytes().all(|byte| byte.is_ascii_digit())
            })
            .and_then(|value| value.parse::<usize>().ok())
    }

    /// The index bash reads from a subscript, evaluated as arithmetic.
    fn bash_array_index(&self, env: &ShellEnv, name: &str, subscript: &str) -> Option<usize> {
        // An associative array's subscript is a key, not
        // arithmetic, unless it is a plain number.
        let associative = subscript_is_associative(env, name);
        if subscript.chars().all(|ch| ch.is_ascii_digit())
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

/// Which elements an array subscript may name.
enum ArrayElementReading {
    /// One index per reading the shell may give the subscript, `None` for
    /// a reading that names no element.
    Positions(Vec<Option<usize>>),
    /// The keys of an associative array it may name, one per shell reading.
    Keys(Vec<String>),
    /// One element the walk cannot name, or none.
    AnyElement,
    /// Not one element: a zsh range or subscript flag.
    NotOneElement,
}

/// The elements a reading may expand to across the array's lists, `None`
/// standing for an unset element's empty word; `None` overall when the
/// walk cannot list them.
fn array_element_choices<'a>(
    array: &'a ArrayValue,
    reading: &ArrayElementReading,
) -> Option<Vec<Option<&'a Converted>>> {
    let mut choices = Vec::new();
    match (array, reading) {
        (ArrayValue::Unknown { .. }, _) | (_, ArrayElementReading::NotOneElement) => return None,
        (ArrayValue::Keyed { lists, .. }, ArrayElementReading::Keys(keys)) => {
            for (list, key) in lists
                .iter()
                .flat_map(|list| keys.iter().map(move |key| (list, key)))
            {
                // A later entry under the key replaces an earlier one; an
                // entry whose key is unnamed may be it.
                let mut named = false;
                let mut values = Vec::new();
                for entry in list {
                    match &entry.key {
                        Some(entry_key) if entry_key == key => {
                            named = true;
                            values.clear();
                            values.push(Some(&entry.value));
                        }
                        Some(_) => {}
                        None => values.push(Some(&entry.value)),
                    }
                }
                if !named {
                    choices.push(None);
                }
                choices.extend(values);
            }
        }
        (array, ArrayElementReading::AnyElement) => {
            choices.extend(array.element_values().map(Some));
            choices.push(None);
        }
        (array, ArrayElementReading::Positions(positions)) => {
            for list in array.candidates() {
                choices.extend(
                    positions
                        .iter()
                        .map(|position| position.and_then(|position| list.get(position))),
                );
            }
        }
        // A key reading only arises for an associative array.
        (_, ArrayElementReading::Keys(_)) => return None,
    }
    Some(choices)
}

/// Whether a declaration made `name` associative, so a plain number
/// subscript is a key.
fn subscript_is_associative(env: &ShellEnv, name: &str) -> bool {
    env.attributed
        .get(name)
        .is_some_and(|attributes| attributes.contains(&'A'))
}
