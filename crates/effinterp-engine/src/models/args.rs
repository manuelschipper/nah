//! Flag-aware argv scanning for models whose commands take value-consuming
//! flags. Misparsing a value flag would shift operands and misattribute
//! effect targets, so unknown dashed tokens are surfaced explicitly and the
//! model decides whether they warrant a boundary.

use std::borrow::Cow;

use crate::word::{Word, WordPart};

pub(super) struct FlagSpec<'a> {
    /// Accept an unambiguous long-option prefix. Exact names take precedence.
    pub allow_abbreviation: bool,
    /// Flags that consume a value, attached (`--file=x`, `-dx`) or detached
    /// (`--file x`, `-d x`). Single-char flags may also close a cluster
    /// (`-zxf archive`).
    pub value_flags: &'a [&'a str],
    /// Flags known to take no value. Single-char entries may cluster.
    pub known_flags: &'a [&'a str],
}

impl FlagSpec<'_> {
    pub(super) fn with_gnu_prefixes(mut self, dialect: effinterp_proto::OsDialect) -> Self {
        self.allow_abbreviation = dialect != effinterp_proto::OsDialect::Macos;
        self
    }
}

#[derive(PartialEq)]
pub(super) struct Flag<'a> {
    /// Canonical spelling from the spec that matched.
    pub name: &'a str,
    pub value: Option<Word>,
    /// Position of the flag token itself.
    pub index: u32,
    /// Position supplying the value; attached values use the flag position.
    pub value_index: Option<u32>,
}

#[derive(PartialEq)]
pub(super) struct Scanned<'a> {
    /// Index of the literal separator that ends option scanning.
    pub dashdash: Option<u32>,
    pub flags: Vec<Flag<'a>>,
    pub operands: Vec<(u32, &'a Word)>,
    /// Dashed tokens matching nothing in the spec. Any of these may consume
    /// the following token in the real tool, so operand attribution after
    /// the first unknown flag is unreliable.
    pub unknown_flags: Vec<(u32, String)>,
    value_indices: bool,
}

impl Scanned<'_> {
    pub(super) fn pflag_informational(&self) -> bool {
        self.pflag_enabled(&["--help", "-h"]) || self.pflag_enabled(&["--version", "-v"])
    }

    pub(super) fn pflag_enabled(&self, names: &[&str]) -> bool {
        self.flags
            .iter()
            .rfind(|flag| names.contains(&flag.name))
            .is_some_and(|flag| pflag_bool(flag.value.as_ref()) == Some(true))
    }

    pub(super) fn pflag_rejections(&self, boolean_flags: &[&str]) -> Vec<(u32, String)> {
        self.flags
            .iter()
            .filter(|flag| boolean_flags.contains(&flag.name))
            .filter(|flag| {
                flag.value
                    .as_ref()
                    .and_then(Word::as_literal)
                    .is_some_and(|value| parse_go_cli_bool(value).is_none())
            })
            .map(|flag| (flag.index, flag.name.to_string()))
            .collect()
    }

    /// Separate proved rejections from options whose grammar the model lacks,
    /// each with its argv position. A scanned value or operand never
    /// participates in this check.
    pub(super) fn take_rejected_long_options(
        &mut self,
        argv: &[Word],
        may_match: impl Fn(&str) -> bool,
    ) -> Vec<(u32, String)> {
        let mut rejected = Vec::new();
        let mut possible_value = None;
        self.unknown_flags.retain(|(index, name)| {
            let word = argv[*index as usize].as_literal();
            if possible_value != Some(*index)
                && name.starts_with("--")
                && let Some(word) = word
                && !may_match(name)
            {
                rejected.push((*index, word.to_owned()));
                false
            } else {
                // An unmodeled option may consume the next token.
                possible_value = word
                    .is_none_or(|word| !word.contains('='))
                    .then_some(*index + 1);
                true
            }
        });
        rejected
    }

    pub(super) fn has(&self, names: &[&str]) -> bool {
        self.flags.iter().any(|f| names.contains(&f.name))
    }

    /// An exact standalone switch in a scan whose option positions are known.
    pub(super) fn proves_literal_switch(&self, argv: &[Word], names: &[&str]) -> bool {
        self.unknown_flags.is_empty()
            && self
                .operands
                .iter()
                .all(|(_, word)| word.as_literal().is_some())
            && self.flags.iter().any(|flag| {
                names.contains(&flag.name)
                    && argv[flag.index as usize].as_literal().is_some_and(|word| {
                        word == flag.name
                            || word.strip_prefix('/') == Some(flag.name.trim_start_matches('-'))
                    })
            })
    }

    /// The previous argument may be an unknown option taking a separate value.
    pub(super) fn may_be_unknown_option_value(&self, argv: &[Word], index: u32) -> bool {
        self.unknown_flags.iter().any(|(unknown, _)| {
            *unknown + 1 == index
                && argv[*unknown as usize]
                    .as_literal()
                    .is_none_or(|word| !word.contains('='))
        })
    }

    pub(super) fn informational(&self, argv: &[Word]) -> bool {
        self.flags.iter().any(|flag| {
            matches!(flag.name, "--help" | "--version")
                && argv[flag.index as usize]
                    .as_literal()
                    .is_some_and(|word| !word.contains('='))
        })
    }

    fn pflag_setting(&self, argv: &[Word], names: &[&str]) -> Option<(u32, Option<bool>)> {
        let flag = self
            .flags
            .iter()
            .rev()
            .find(|flag| names.contains(&flag.name))?;
        let value = if argv[flag.index as usize].as_literal().is_some()
            && !self
                .unknown_flags
                .iter()
                .any(|(index, _)| *index == flag.index)
        {
            pflag_bool(flag.value.as_ref())
        } else {
            None
        };
        Some((flag.index, value))
    }

    /// Read a selected switch when modeling the effects it may request.
    pub(super) fn pflag_value(&self, argv: &[Word], names: &[&str]) -> Option<bool> {
        self.pflag_setting(argv, names).and_then(|(_, value)| value)
    }

    /// Prove a pflag boolean is enabled. A later symbolic option can
    /// change it until `--` closes the option list.
    pub(super) fn pflag_proven_enabled(
        &self,
        argv: &[Word],
        names: &[&str],
        initial: bool,
    ) -> bool {
        let (after, enabled) = self
            .pflag_setting(argv, names)
            .map_or((0, initial), |(index, value)| (index, value == Some(true)));
        let could_set_flag = |word: &Word| {
            word.as_literal().is_none()
                && match literal_head(word).split_once('=') {
                    Some((name, _)) => names.contains(&name),
                    None => names
                        .iter()
                        .any(|name| name.starts_with(literal_head(word))),
                }
        };
        enabled
            && !self
                .unknown_flags
                .iter()
                .any(|(index, _)| *index > after && could_set_flag(&argv[*index as usize]))
            && !self.operands.iter().any(|(index, word)| {
                *index > after
                    && self.dashdash.is_none_or(|stop| *index < stop)
                    && could_set_flag(word)
            })
    }

    /// Last value among the given flag spellings, GNU last-wins style.
    pub(super) fn value_of(&self, names: &[&str]) -> Option<&Word> {
        self.flags
            .iter()
            .rev()
            .find(|f| names.contains(&f.name) && f.value.is_some())
            .and_then(|f| f.value.as_ref())
    }

    pub(super) fn values_of(&self, names: &[&str]) -> Vec<(u32, &Word)> {
        self.flags
            .iter()
            .filter(|f| names.contains(&f.name))
            .filter_map(|f| {
                let value = f.value.as_ref()?;
                let index = if self.value_indices {
                    f.value_index?
                } else {
                    f.index
                };
                Some((index, value))
            })
            .collect()
    }
}

/// A word minus its first `prefix_len` literal bytes (for attached values).
pub(super) fn strip_literal_prefix(word: &Word, prefix_len: usize) -> Word {
    let mut parts = word.parts.clone();
    if let Some(WordPart::Literal(first)) = parts.first_mut() {
        *first = first[prefix_len..].to_string();
        if first.is_empty() {
            parts.remove(0);
        }
    }
    Word::new(parts)
}

/// The leading literal text of a word (empty if the word starts symbolic).
fn literal_head(word: &Word) -> &str {
    match word.parts.first() {
        Some(WordPart::Literal(text)) => text,
        _ => "",
    }
}

pub(super) fn scan<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    scan_with_value_indices(argv, spec, false)
}

pub(super) fn scan_with_value_indices<'a>(
    argv: &'a [Word],
    spec: &FlagSpec<'a>,
    value_indices: bool,
) -> Scanned<'a> {
    scan_with_case(argv, spec, false, value_indices, ScanSyntax::Attached, true)
}

/// Scan getopt-style options without permuting options past the first operand.
pub(super) fn scan_options_first<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    scan_getopt(argv, spec, false, None, true)
}

/// Use the selected implementation's table for long options, including exact
/// names. Unmodeled entries still participate in resolving prefixes.
pub(super) fn scan_with_prefix_table<'a>(
    argv: &'a [Word],
    spec: &FlagSpec<'a>,
    value_indices: bool,
    names: &'a [&'a str],
) -> Scanned<'a> {
    scan_with_long_options(
        argv,
        spec,
        value_indices,
        LongOptions {
            names,
            synonyms: &[],
        },
    )
}

#[derive(Clone, Copy)]
pub(super) struct LongOptions<'a> {
    pub names: &'a [&'a str],
    /// Spellings whose entries have the same argument kind and action.
    pub synonyms: &'a [(&'a str, &'a str)],
}

impl<'a> LongOptions<'a> {
    pub(super) fn resolve(&self, name: &str) -> Option<&'a str> {
        resolve_long_option_by(name, self.names.iter().copied(), |option| {
            self.synonyms
                .iter()
                .find(|(alias, _)| *alias == option)
                .map_or(option, |(_, canonical)| *canonical)
        })
    }
}

pub(super) fn scan_with_long_options<'a>(
    argv: &'a [Word],
    spec: &FlagSpec<'a>,
    value_indices: bool,
    options: LongOptions<'a>,
) -> Scanned<'a> {
    scan_getopt(argv, spec, value_indices, Some(options), false)
}

pub(super) fn scan_getopt<'a>(
    argv: &'a [Word],
    spec: &FlagSpec<'a>,
    value_indices: bool,
    options: Option<LongOptions<'a>>,
    options_first: bool,
) -> Scanned<'a> {
    scan_with_options(
        argv,
        spec,
        false,
        value_indices,
        if options_first {
            ScanSyntax::OptionsFirst
        } else {
            ScanSyntax::Attached
        },
        true,
        &[],
        false,
        options,
    )
}

#[cfg(test)]
pub fn scan_case_insensitive<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    scan_with_case(argv, spec, true, false, ScanSyntax::Attached, true)
}

// Some models only recognize wholly literal options; a literal prefix of a
// symbolic word is not evidence that the complete word names that option.
#[derive(Clone, Copy, PartialEq)]
enum ScanSyntax {
    Attached,
    SlashOptions,
    Clap,
    OptionsFirst,
    Literal,
    Detached,
    OperandFlags,
    Leading,
    Pflag,
    LeadingPflag,
}

/// Read Mono.Options slash aliases alongside dashed options. Slash aliases
/// accept a detached value or one attached with `:` or `=`.
pub(super) fn scan_with_slash_options<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    scan_with_case(argv, spec, false, false, ScanSyntax::SlashOptions, true)
}

fn slash_option<'a>(
    argv: &[Word],
    index: usize,
    head: &str,
    spec: &FlagSpec<'a>,
    parsed: &mut Scanned<'a>,
) -> Option<usize> {
    let body = head.strip_prefix('/')?;
    let name_end = body.find([':', '=']).unwrap_or(body.len());
    let name = &body[..name_end];
    if name.is_empty() || name.contains(['/', '\\']) {
        return None;
    }
    let attached = name_end < body.len();
    let matches_name = |flag: &&str| flag.trim_start_matches('-') == name;
    let (flag, value, value_index) =
        if let Some(flag) = spec.value_flags.iter().copied().find(matches_name) {
            if attached {
                (
                    flag,
                    Some(strip_literal_prefix(&argv[index], name_end + 2)),
                    Some(index),
                )
            } else {
                let next = argv.get(index + 1);
                (flag, next.cloned(), next.map(|_| index + 1))
            }
        } else if let Some(flag) = spec.known_flags.iter().copied().find(matches_name)
            && argv[index].as_literal().is_some()
        {
            (flag, None, None)
        } else {
            parsed
                .unknown_flags
                .push((index as u32, format!("/{name}")));
            return Some(1);
        };
    parsed.flags.push(Flag {
        name: flag,
        value,
        index: index as u32,
        value_index: value_index.map(|index| index as u32),
    });
    Some(1 + usize::from(value_index == Some(index + 1)))
}

/// Clap separates a missing option value from the next option.
pub(super) fn scan_clap<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    scan_with_case(argv, spec, false, true, ScanSyntax::Clap, true)
}

/// pflag's switches have an optional attached value, and a shorthand
/// cluster assigns that value only to its last flag.
pub(super) fn scan_pflag<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    scan_with_options(
        argv,
        spec,
        false,
        true,
        ScanSyntax::Pflag,
        true,
        &[],
        true,
        None,
    )
}

pub(super) fn pflag_bool(value: Option<&Word>) -> Option<bool> {
    value.map_or(Some(true), |value| {
        value.as_literal().and_then(parse_go_cli_bool)
    })
}

/// strconv.ParseBool, which pflag uses for an explicit boolean assignment.
pub(in crate::models) fn parse_go_cli_bool(text: &str) -> Option<bool> {
    match text {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// Scan a wrapper's options up to its first operand. A symbolic word may
/// begin the child argv unless a literal long option and `=` name its value.
pub(super) fn scan_leading_options<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    scan_with_case(argv, spec, false, false, ScanSyntax::Leading, true)
}

/// Stop at the first operand when scanning a pflag root command.
pub(super) fn scan_leading_pflag<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    scan_with_options(
        argv,
        spec,
        false,
        true,
        ScanSyntax::LeadingPflag,
        true,
        &[],
        true,
        None,
    )
}

pub(crate) fn scan_literal<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    scan_literal_options(argv, spec, true)
}

pub(crate) fn scan_literal_options<'a>(
    argv: &'a [Word],
    spec: &FlagSpec<'a>,
    separator: bool,
) -> Scanned<'a> {
    scan_with_case(argv, spec, false, true, ScanSyntax::Literal, separator)
}

/// Operand-only models inspect literal boolean flags, including characters in
/// otherwise unknown short clusters; they do not consume option values.
pub(crate) fn scan_operand_flags<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    scan_with_case(argv, spec, false, false, ScanSyntax::OperandFlags, true)
}

/// Scan exact detached value flags, without interpreting attached values or clusters.
pub(crate) fn scan_detached<'a>(
    argv: &'a [Word],
    spec: &FlagSpec<'a>,
    separator: bool,
) -> Scanned<'a> {
    scan_with_case(argv, spec, false, true, ScanSyntax::Detached, separator)
}

fn matching_flag<'a>(flags: &'a [&'a str], name: &str, case_insensitive: bool) -> Option<&'a str> {
    flags
        .iter()
        .copied()
        .find(|flag| *flag == name || case_insensitive && flag.eq_ignore_ascii_case(name))
}

/// Resolve a long name against the entire option table before reading its
/// value. An exact spelling wins even if it is a prefix of another name.
pub(super) fn resolve_long_option<'a>(
    name: &str,
    names: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    resolve_long_option_by(name, names, |option| option)
}

fn resolve_long_option_by<'a>(
    name: &str,
    names: impl IntoIterator<Item = &'a str>,
    identity: impl Fn(&'a str) -> &'a str,
) -> Option<&'a str> {
    if !name.starts_with("--") || name.len() <= 2 {
        return None;
    }
    let mut prefix = None;
    let mut ambiguous = false;
    for option in names {
        if option == name {
            return Some(identity(option));
        }
        if option.starts_with(name) {
            let action = identity(option);
            ambiguous |= prefix.is_some_and(|other| other != action);
            prefix = Some(action);
        }
    }
    if ambiguous { None } else { prefix }
}

/// Canonicalize the option word at a parser's current argv position. The
/// suffix is left verbatim, including an explicitly empty attached value.
pub(super) fn canonical_long_option<'a>(word: &'a str, names: &[&str]) -> Cow<'a, str> {
    let (name, suffix) = word.split_at(word.find('=').unwrap_or(word.len()));
    match resolve_long_option(name, names.iter().copied()) {
        Some(option) if option != name => Cow::Owned(format!("{option}{suffix}")),
        _ => Cow::Borrowed(word),
    }
}

fn scan_with_case<'a>(
    argv: &'a [Word],
    spec: &FlagSpec<'a>,
    case_insensitive: bool,
    value_indices: bool,
    syntax: ScanSyntax,
    separator: bool,
) -> Scanned<'a> {
    scan_with_options(
        argv,
        spec,
        case_insensitive,
        value_indices,
        syntax,
        separator,
        &[],
        false,
        None,
    )
}

/// `go_shorthand_value` selects Go's flag syntax, where `-X=value` gives a
/// shorthand the value after the `=`.
pub(super) fn scan_with_named_values<'a>(
    argv: &'a [Word],
    spec: &FlagSpec<'a>,
    case_insensitive: bool,
    value_indices: bool,
    named_values: &[String],
    go_shorthand_value: bool,
) -> Scanned<'a> {
    scan_with_options(
        argv,
        spec,
        case_insensitive,
        value_indices,
        ScanSyntax::Attached,
        true,
        named_values,
        go_shorthand_value,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_with_options<'a>(
    argv: &'a [Word],
    spec: &FlagSpec<'a>,
    case_insensitive: bool,
    value_indices: bool,
    syntax: ScanSyntax,
    separator: bool,
    named_values: &[String],
    go_shorthand_value: bool,
    prefix_table: Option<LongOptions<'a>>,
) -> Scanned<'a> {
    let mut result = Scanned {
        dashdash: None,
        flags: Vec::new(),
        operands: Vec::new(),
        unknown_flags: Vec::new(),
        value_indices,
    };
    let mut flags_done = false;
    let leading = matches!(syntax, ScanSyntax::Leading | ScanSyntax::LeadingPflag);
    let pflag = matches!(syntax, ScanSyntax::Pflag | ScanSyntax::LeadingPflag);
    let mut i = 1;
    while i < argv.len() {
        let word = &argv[i];
        let index = i as u32;
        let head = literal_head(word);
        if !flags_done
            && syntax == ScanSyntax::SlashOptions
            && let Some(width) = slash_option(argv, i, head, spec, &mut result)
        {
            i += width;
            continue;
        }
        let fully_literal = word.as_literal().is_some();
        let option_spelling_known = fully_literal
            || matches!(
                syntax,
                ScanSyntax::Attached
                    | ScanSyntax::SlashOptions
                    | ScanSyntax::OptionsFirst
                    | ScanSyntax::Pflag
            )
            || leading && head.starts_with("--") && head.contains('=');

        if flags_done
            || !option_spelling_known
            || !head.starts_with('-')
            || head == "-"
            || (separator && head == "--" && fully_literal)
        {
            if separator && head == "--" && fully_literal && !flags_done {
                flags_done = true;
                result.dashdash = Some(index);
            } else {
                result.operands.push((index, word));
                if leading {
                    break;
                }
                if syntax == ScanSyntax::OptionsFirst {
                    flags_done = true;
                }
            }
            i += 1;
            continue;
        }

        if syntax == ScanSyntax::OperandFlags {
            for name in spec.known_flags.iter().copied().filter(|name| {
                head == *name
                    || (!head.starts_with("--")
                        && name.len() == 2
                        && head[1..].contains(&name[1..]))
            }) {
                result.flags.push(Flag {
                    name,
                    value: None,
                    index,
                    value_index: None,
                });
            }
            i += 1;
            continue;
        }

        if syntax == ScanSyntax::Detached {
            if let Some(name) = spec.value_flags.iter().copied().find(|name| *name == head) {
                let value = argv.get(i + 1).cloned();
                let value_index = value.as_ref().map(|_| index + 1);
                i += usize::from(value.is_some());
                result.flags.push(Flag {
                    name,
                    value,
                    index,
                    value_index,
                });
            } else if let Some(name) = spec.known_flags.iter().copied().find(|name| *name == head) {
                result.flags.push(Flag {
                    name,
                    value: None,
                    index,
                    value_index: None,
                });
            } else {
                result.unknown_flags.push((index, head.to_string()));
            }
            i += 1;
            continue;
        }

        let next_value = |index: usize| {
            argv.get(index + 1).filter(|word| {
                syntax != ScanSyntax::Clap
                    || word.as_literal().is_none_or(|value| {
                        !value.starts_with('-') || value == "-" || value.parse::<i64>().is_ok()
                    })
            })
        };
        if head.starts_with("--") {
            let name_end = head.find('=').unwrap_or(head.len());
            let name = &head[..name_end];
            let canonical = match &prefix_table {
                Some(table) if fully_literal || name_end < head.len() => table.resolve(name),
                Some(table) => table.names.iter().copied().find(|option| *option == name),
                None if spec.allow_abbreviation && (fully_literal || name_end < head.len()) => {
                    resolve_long_option(
                        name,
                        spec.value_flags.iter().chain(spec.known_flags).copied(),
                    )
                }
                None => Some(name),
            };
            if let Some(canonical) =
                canonical.and_then(|name| matching_flag(spec.value_flags, name, case_insensitive))
            {
                let (mut value, mut value_index) = if name_end < head.len() || !fully_literal {
                    (
                        Some(strip_literal_prefix(
                            word,
                            name_end + usize::from(name_end < head.len()),
                        )),
                        Some(index),
                    )
                } else if let Some(next) = next_value(i) {
                    i += 1;
                    (Some(next.clone()), Some(i as u32))
                } else {
                    (None, None)
                };
                if named_values.iter().any(|name| name == canonical) {
                    i += 1;
                    value = argv.get(i).cloned();
                    value_index = value.as_ref().map(|_| i as u32);
                }
                result.flags.push(Flag {
                    name: canonical,
                    value,
                    index,
                    value_index,
                });
            } else if (fully_literal || pflag && name_end < head.len())
                && let Some(canonical) = canonical
                    .and_then(|name| matching_flag(spec.known_flags, name, case_insensitive))
            {
                let attached = pflag && name_end < head.len();
                result.flags.push(Flag {
                    name: canonical,
                    value: attached.then(|| strip_literal_prefix(word, name_end + 1)),
                    index,
                    value_index: attached.then_some(index),
                });
            } else {
                result.unknown_flags.push((index, name.to_string()));
            }
            i += 1;
            continue;
        }

        // Exact multi-char single-dash flags (PowerShell's
        // -ExecutionPolicy, wget's -np) beat cluster interpretation.
        if fully_literal && head.len() > 2 {
            if let Some(canonical) = matching_flag(spec.value_flags, head, case_insensitive) {
                let (value, value_index) = match argv.get(i + 1) {
                    Some(value) => (Some(value.clone()), Some((i + 1) as u32)),
                    None => (None, None),
                };
                result.flags.push(Flag {
                    name: canonical,
                    value,
                    index,
                    value_index,
                });
                i += 1 + usize::from(i + 1 < argv.len());
                continue;
            }
            if let Some(canonical) = matching_flag(spec.known_flags, head, case_insensitive) {
                result.flags.push(Flag {
                    name: canonical,
                    value: None,
                    index,
                    value_index: None,
                });
                i += 1;
                continue;
            }
        }

        // Go-style single-dash value flags also accept an equals value.
        if let Some((name, _)) = head.split_once('=')
            && name.len() > 2
            && let Some(canonical) = matching_flag(spec.value_flags, name, case_insensitive)
        {
            result.flags.push(Flag {
                name: canonical,
                value: Some(strip_literal_prefix(word, name.len() + 1)),
                index,
                value_index: Some(index),
            });
            i += 1;
            continue;
        }

        if syntax == ScanSyntax::Literal
            && head.len() > 2
            && !spec
                .value_flags
                .iter()
                .any(|name| name.len() == 2 && head.starts_with(name))
        {
            result.unknown_flags.push((index, head.to_string()));
            i += 1;
            continue;
        }

        // Single-dash token: walk it as a cluster. A value flag inside the
        // cluster takes the rest of the token as its value, or the next
        // argument when it closes the token.
        let mut pos = 1;
        let mut consumed_next = false;
        let mut ok = true;
        let chars: Vec<char> = head.chars().collect();
        while pos < chars.len() {
            let short = format!("-{}", chars[pos]);
            if let Some(canonical) = matching_flag(spec.value_flags, &short, case_insensitive) {
                let rest_is_empty = pos + 1 >= chars.len();
                // pflag drops one `=` before a nonempty shorthand value.
                let equals = usize::from(
                    chars.get(pos + 1) == Some(&'=')
                        && (syntax == ScanSyntax::Clap
                            || go_shorthand_value && (pos + 2 < chars.len() || !fully_literal)),
                );
                let (value, value_index) = if !rest_is_empty || !fully_literal {
                    (
                        Some(strip_literal_prefix(word, pos + 1 + equals)),
                        Some(index),
                    )
                } else if let Some(next) = next_value(i) {
                    consumed_next = true;
                    (Some(next.clone()), Some((i + 1) as u32))
                } else {
                    (None, None)
                };
                result.flags.push(Flag {
                    name: canonical,
                    value,
                    index,
                    value_index,
                });
                pos = chars.len();
            } else if let Some(canonical) =
                matching_flag(spec.known_flags, &short, case_insensitive)
            {
                let attached = pflag && chars.get(pos + 1) == Some(&'=');
                result.flags.push(Flag {
                    name: canonical,
                    value: attached.then(|| strip_literal_prefix(word, pos + 2)),
                    index,
                    value_index: attached.then_some(index),
                });
                pos = if attached { chars.len() } else { pos + 1 };
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            result.unknown_flags.push((index, head.to_string()));
        }
        i += 1 + usize::from(consumed_next && ok);
    }
    result
}

/// argparse's `^-\d+$|^-\d*\.\d+$`: a negative number stays a value.
pub(super) fn argparse_negative_number(value: &str) -> bool {
    let Some(number) = value.strip_prefix('-') else {
        return false;
    };
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match number.split_once('.') {
        Some((whole, fraction)) => (whole.is_empty() || digits(whole)) && digits(fraction),
        None => digits(number),
    }
}

/// Whether argparse reads a dashed word that names none of the parser's
/// options as a positional: a negative number, or any word with a space. It
/// holds for a parser with no option that looks like a negative number.
pub(super) fn argparse_dashed_positional(word: &str) -> bool {
    argparse_negative_number(word) || word.contains(' ')
}

pub(crate) fn attached_value(word: &Word, prefix: &str) -> Option<Word> {
    let WordPart::Literal(first) = word.parts.first()? else {
        return None;
    };
    let value = first.strip_prefix(prefix)?;
    let mut parts = vec![WordPart::Literal(value.to_string())];
    parts.extend_from_slice(&word.parts[1..]);
    Some(Word::new(parts))
}

pub(crate) fn assignment(word: &Word) -> Option<(&str, Word)> {
    let (name, value) = word.split_assignment()?;
    (!name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_'))
    .then_some((name, value))
}

pub(crate) fn basename(path: &str) -> &str {
    path.rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or(path)
}

pub(crate) fn dirname(path: &str) -> &str {
    path.rsplit_once('/').map_or(".", |(parent, _)| parent)
}

pub(crate) const DOCKER_RUN: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "--add-host",
        "-a",
        "--attach",
        "--annotation",
        "--blkio-weight",
        "--blkio-weight-device",
        "--cap-add",
        "--cap-drop",
        "--cgroup-parent",
        "--cgroupns",
        "--cidfile",
        "--cpu-period",
        "--cpu-quota",
        "--cpu-rt-period",
        "--cpu-rt-runtime",
        "-c",
        "--cpu-shares",
        "--label",
        "--cpus",
        "--cpuset-cpus",
        "--cpuset-mems",
        "--detach-keys",
        "--device",
        "--device-cgroup-rule",
        "--device-read-bps",
        "--device-read-iops",
        "--device-write-bps",
        "--device-write-iops",
        "--dns",
        "--dns-option",
        "--dns-search",
        "--domainname",
        "--entrypoint",
        "-e",
        "--env",
        "--env-file",
        "--expose",
        "--gpus",
        "--group-add",
        "--health-cmd",
        "--health-interval",
        "--health-retries",
        "--health-start-period",
        "--health-start-interval",
        "--health-timeout",
        "-h",
        "--hostname",
        "--ip",
        "--ip6",
        "--ipc",
        "--isolation",
        "--kernel-memory",
        "-l",
        "--label-file",
        "--link",
        "--link-local-ip",
        "--log-driver",
        "--log-opt",
        "--mac-address",
        "-m",
        "--memory",
        "--memory-reservation",
        "--memory-swap",
        "--memory-swappiness",
        "--mount",
        "--name",
        "--network",
        "--net",
        "--network-alias",
        "--net-alias",
        "--oom-score-adj",
        "--pid",
        "--pids-limit",
        "--platform",
        "-p",
        "--publish",
        "--pull",
        "--restart",
        "--runtime",
        "--security-opt",
        "--shm-size",
        "--stop-signal",
        "--stop-timeout",
        "--storage-opt",
        "--sysctl",
        "--tmpfs",
        "--ulimit",
        "-u",
        "--user",
        "--userns",
        "--uts",
        "-v",
        "--volume",
        "--volume-driver",
        "--volumes-from",
        "-w",
        "--workdir",
        "--arch",
        "--authfile",
        "--cgroup-conf",
        "--cgroups",
        "--chrootdirs",
        "--conmon-pidfile",
        "--env-merge",
        "--gidmap",
        "--group-entry",
        "--hostuser",
        "--image-volume",
        "--init-path",
        "--init-ctr",
        "--os",
        "--passwd-entry",
        "--personality",
        "--pidfile",
        "--pod",
        "--pod-id-file",
        "--preserve-fds",
        "--requires",
        "--sdnotify",
        "--seccomp-policy",
        "--secret",
        "--shm-size-systemd",
        "--subgidname",
        "--subuidname",
        "--timeout",
        "--tls-verify",
        "--tz",
        "--uidmap",
        "--umask",
        "--unsetenv",
        "--variant",
    ],
    known_flags: &[
        "-d",
        "--detach",
        "--disable-content-trust",
        "--help",
        "--init",
        "-i",
        "--interactive",
        "--no-healthcheck",
        "--oom-kill-disable",
        "--privileged",
        "-P",
        "--publish-all",
        "-q",
        "--quiet",
        "--read-only",
        "--rm",
        "--sig-proxy",
        "-t",
        "--tty",
        "--use-api-socket",
        "--env-host",
        "--http-proxy",
        "--no-hosts",
        "--passwd",
        "--read-only-tmpfs",
        "--replace",
        "--rmi",
        "--rootfs",
        "--systemd",
        "--unsetenv-all",
    ],
};

const fn extend_flags<const N: usize>(
    base: &[&'static str],
    additional: &[&'static str],
) -> [&'static str; N] {
    let mut flags = [""; N];
    let mut i = 0;
    while i < base.len() {
        flags[i] = base[i];
        i += 1;
    }
    let mut j = 0;
    while j < additional.len() {
        flags[i + j] = additional[j];
        j += 1;
    }
    flags
}

pub(crate) const DOCKER_COMPOSE_RUN: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &extend_flags::<{ DOCKER_RUN.value_flags.len() + 1 }>(
        DOCKER_RUN.value_flags,
        &["--env-from-file"],
    ),
    known_flags: &extend_flags::<{ DOCKER_RUN.known_flags.len() + 9 }>(
        DOCKER_RUN.known_flags,
        &[
            "--build",
            "--no-deps",
            "--quiet-pull",
            "--quiet-build",
            "--remove-orphans",
            "--service-ports",
            "--use-aliases",
            "-T",
            "--no-TTY",
        ],
    ),
};

pub(crate) const DOCKER_EXEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "--detach-keys",
        "-e",
        "--env",
        "--env-file",
        "-u",
        "--user",
        "-w",
        "--workdir",
    ],
    known_flags: &[
        "-d",
        "--detach",
        "-i",
        "--interactive",
        "--privileged",
        "-t",
        "--tty",
        "--latest",
        "-l",
        "--preserve-fd",
        "--preserve-fds",
    ],
};

pub(crate) const DOCKER_COMPOSE_EXEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "--detach-keys",
        "-e",
        "--env",
        "--env-file",
        "-u",
        "--user",
        "-w",
        "--workdir",
        "--index",
        "--env-from-file",
    ],
    known_flags: &[
        "-d",
        "--detach",
        "-i",
        "--interactive",
        "--privileged",
        "-t",
        "--tty",
        "--preserve-fd",
        "--preserve-fds",
        "-T",
        "--no-TTY",
    ],
};

pub(crate) const DOCKER_BUILD: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "--add-host",
        "--annotation",
        "--attest",
        "--build-arg",
        "--build-context",
        "--cache-from",
        "--cache-to",
        "--cgroup-parent",
        "-f",
        "--file",
        "--iidfile",
        "--isolation",
        "--label",
        "--network",
        "-o",
        "--output",
        "--platform",
        "--progress",
        "--provenance",
        "--sbom",
        "--secret",
        "--shm-size",
        "--ssh",
        "-t",
        "--tag",
        "--target",
        "--ulimit",
    ],
    known_flags: &[
        "--check",
        "--compress",
        "--force-rm",
        "--load",
        "--no-cache",
        "--pull",
        "--push",
        "-q",
        "--quiet",
        "--rm",
        "--squash",
    ],
};

/// Locate the first command operand after a wrapper's options and assignments.
/// Returned indices remain relative to the original argv.
pub(crate) fn inner_start(
    argv: &[Word],
    start: usize,
    value_flags: &[&str],
    allow_assignments: bool,
) -> (usize, Vec<(u32, String)>) {
    let offset = start.saturating_sub(1).min(argv.len());
    let scanned = scan_detached(
        &argv[offset..],
        &FlagSpec {
            value_flags,
            known_flags: &[],
            allow_abbreviation: false,
        },
        true,
    );
    let operand = scanned
        .operands
        .iter()
        .find(|(_, word)| !allow_assignments || assignment(word).is_none())
        .map_or(argv.len(), |(index, _)| offset + *index as usize);
    let start = scanned
        .dashdash
        .map_or(operand, |index| operand.min(offset + index as usize + 1));
    let unknown = scanned
        .unknown_flags
        .into_iter()
        .filter(|(index, flag)| {
            offset + (*index as usize) < start
                && !value_flags.iter().any(|name| flag.starts_with(name))
        })
        .map(|(index, flag)| (offset as u32 + index, flag))
        .collect();
    (start, unknown)
}

/// Match Git-style long-option prefixes within the candidate option set.
pub(crate) fn matches_long_option(word: &str, names: &[&str]) -> bool {
    if !word.starts_with("--") {
        return names.contains(&word);
    }
    let argv = [Word::literal(""), Word::literal(word)];
    scan(
        &argv,
        &FlagSpec {
            value_flags: &[],
            known_flags: names,
            allow_abbreviation: true,
        },
    )
    .has(names)
}

/// Query exact, detached option spellings independently, including flag-shaped values.
/// These models inspect flags anywhere in argv; this projection has no operands.
pub(crate) fn scan_literal_flags<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    let mut result = scan_with_value_indices(&argv[..argv.len().min(1)], spec, true);
    for (index, word) in argv.iter().enumerate().skip(1) {
        if !word.as_literal().is_some_and(|name| {
            spec.value_flags.contains(&name) || spec.known_flags.contains(&name)
        }) {
            continue;
        }
        let scanned = scan(&argv[index - 1..(index + 2).min(argv.len())], spec);
        if let Some(mut flag) = scanned.flags.into_iter().find(|flag| flag.index == 1) {
            flag.index = index as u32;
            flag.value_index = flag.value_index.map(|value| value + index as u32 - 1);
            result.flags.push(flag);
        }
    }
    result
}

/// Inspect each literal option independently, even following a separator or another value.
pub(crate) fn scan_flag_occurrences<'a>(argv: &'a [Word], spec: &FlagSpec<'a>) -> Scanned<'a> {
    let mut result = scan(&argv[..argv.len().min(1)], spec);
    for (index, word) in argv.iter().enumerate().skip(1) {
        let Some(text) = word.as_literal() else {
            continue;
        };
        if !text.starts_with("--") && !spec.known_flags.contains(&text) {
            continue;
        }
        let scanned = scan(&argv[index - 1..index + 1], spec);
        for mut flag in scanned.flags {
            flag.index = index as u32;
            result.flags.push(flag);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: FlagSpec<'static> = FlagSpec {
        allow_abbreviation: false,
        value_flags: &["-o", "--output", "-d", "--data"],
        known_flags: &["-s", "-S", "-f", "--silent"],
    };

    fn words(argv: &[&str]) -> Vec<Word> {
        argv.iter().map(|s| Word::literal(*s)).collect()
    }

    #[test]
    fn pflag_root_switches_read_values_and_keep_argument_roles() {
        let switches = &["--help", "-h", "--version", "-v", "-D"];
        let spec = FlagSpec {
            allow_abbreviation: false,
            value_flags: &["--config"],
            known_flags: switches,
        };
        for flag in ["--help", "-h", "--version", "-v"] {
            for (value, expected) in [
                ("false", false),
                ("False", false),
                ("FALSE", false),
                ("0", false),
                ("f", false),
                ("F", false),
                ("true", true),
                ("True", true),
                ("TRUE", true),
                ("1", true),
                ("t", true),
                ("T", true),
            ] {
                let assigned = format!("{flag}={value}");
                let argv = words(&["client", &assigned, "action"]);
                let parsed = scan_pflag(&argv, &spec);
                assert_eq!(parsed.pflag_informational(), expected, "{assigned}");
                assert!(parsed.pflag_rejections(switches).is_empty());
                assert!(parsed.unknown_flags.is_empty());
                assert_eq!(parsed.operands[0], (2, &argv[2]));
            }
        }
        for (argv, informational, invalid) in [
            (&["client", "--help", "action"][..], true, false),
            (&["client", "--help", "-h=0", "action"], false, false),
            (&["client", "-h=0", "--help", "action"], true, false),
            (&["client", "-Dh=F", "action"], false, false),
            (&["client", "-hD=false", "action"], true, false),
            (&["client", "-v=bad", "action"], false, true),
            (&["client", "--help=", "action"], false, true),
            (&["client", "--config", "--help", "action"], false, false),
            (&["client", "--", "--help"], false, false),
        ] {
            let argv = words(argv);
            let parsed = scan_pflag(&argv, &spec);
            assert_eq!(parsed.pflag_informational(), informational, "{argv:?}");
            assert_eq!(
                !parsed.pflag_rejections(switches).is_empty(),
                invalid,
                "{argv:?}"
            );
            assert!(parsed.unknown_flags.is_empty(), "{argv:?}");
        }
    }

    #[test]
    fn detached_attached_and_equals_values() {
        assert_eq!(
            attached_value(&Word::literal("--output="), "--output=")
                .unwrap()
                .as_literal(),
            Some("")
        );
        let abbreviated = words(&["curl", "--out=result", "--si"]);
        let scanned = scan(
            &abbreviated,
            &FlagSpec {
                allow_abbreviation: true,
                ..SPEC
            },
        );
        assert_eq!(
            scanned.value_of(&["--output"]).unwrap().as_literal(),
            Some("result")
        );
        assert!(scanned.has(&["--silent"]));
        assert_eq!(scan(&abbreviated, &SPEC).unknown_flags.len(), 2);
        let ambiguous = words(&["cmd", "--out"]);
        assert_eq!(
            scan(
                &ambiguous,
                &FlagSpec {
                    allow_abbreviation: true,
                    value_flags: &["--output", "--outcome"],
                    known_flags: &[],
                }
            )
            .unknown_flags
            .len(),
            1
        );
        assert_eq!(
            scan(
                &ambiguous,
                &FlagSpec {
                    allow_abbreviation: true,
                    value_flags: &["--output"],
                    known_flags: &["--outcome"],
                }
            )
            .unknown_flags
            .len(),
            1
        );
        let argv = words(&[
            "curl",
            "-o",
            "out.txt",
            "-dfoo",
            "--data=bar",
            "-d=baz",
            "url",
        ]);
        let scanned = scan_with_value_indices(&argv, &SPEC, true);
        assert_eq!(
            scanned.value_of(&["-o"]).unwrap().as_literal(),
            Some("out.txt")
        );
        let data: Vec<&str> = scanned
            .values_of(&["-d", "--data"])
            .iter()
            .map(|(_, w)| w.as_literal().unwrap())
            .collect();
        assert_eq!(data, vec!["foo", "bar", "=baz"]);
        assert_eq!(scanned.values_of(&["-o"])[0].0, 2);
        assert_eq!(scanned.values_of(&["-d", "--data"])[0].0, 3);
        assert_eq!(scan(&argv, &SPEC).values_of(&["-o"])[0].0, 1);
        assert_eq!(scanned.operands.len(), 1);
        assert_eq!(scanned.operands[0].1.as_literal(), Some("url"));
    }

    #[test]
    fn cluster_with_trailing_value_flag() {
        let argv = words(&["curl", "-sSo", "out.txt", "url"]);
        let scanned = scan(&argv, &SPEC);
        assert!(scanned.has(&["-s"]) && scanned.has(&["-S"]));
        assert_eq!(
            scanned.value_of(&["-o"]).unwrap().as_literal(),
            Some("out.txt")
        );
        assert_eq!(scanned.operands[0].1.as_literal(), Some("url"));
    }

    #[test]
    fn exact_multi_character_value_flag_consumes_the_next_argument() {
        let argv = words(&["pwsh", "-ExecutionPolicy", "Bypass", "-s"]);
        let scanned = scan(
            &argv,
            &FlagSpec {
                allow_abbreviation: false,
                value_flags: &["-ExecutionPolicy"],
                known_flags: &["-s"],
            },
        );
        assert_eq!(
            scanned
                .value_of(&["-ExecutionPolicy"])
                .unwrap()
                .as_literal(),
            Some("Bypass")
        );
        assert!(scanned.has(&["-s"]));
        assert!(scanned.operands.is_empty());
        assert!(scanned.unknown_flags.is_empty());
    }

    #[test]
    fn case_insensitive_flags_keep_their_canonical_names() {
        let argv = words(&["pwsh", "-inputformat", "Text", "-COMMAND", "-"]);
        let scanned = scan_case_insensitive(
            &argv,
            &FlagSpec {
                allow_abbreviation: false,
                value_flags: &["-InputFormat"],
                known_flags: &["-Command"],
            },
        );
        assert_eq!(
            scanned.value_of(&["-InputFormat"]).unwrap().as_literal(),
            Some("Text")
        );
        assert!(scanned.has(&["-Command"]));
        assert_eq!(scanned.operands[0].1.as_literal(), Some("-"));
        assert!(scanned.unknown_flags.is_empty());
    }

    #[test]
    fn unknown_flags_are_reported_not_dropped() {
        let argv = words(&["curl", "--weird", "value", "url"]);
        let scanned = scan(&argv, &SPEC);
        assert_eq!(scanned.unknown_flags.len(), 1);
        assert_eq!(scanned.unknown_flags[0].1, "--weird");
        // "value" cannot be attributed reliably but is kept as an operand.
        assert_eq!(scanned.operands.len(), 2);
    }

    #[test]
    fn double_dash_ends_flags() {
        let argv = words(&["rm", "--", "-o"]);
        let scanned = scan(&argv, &SPEC);
        assert!(scanned.flags.is_empty());
        assert_eq!(scanned.operands[0].1.as_literal(), Some("-o"));
    }
}
