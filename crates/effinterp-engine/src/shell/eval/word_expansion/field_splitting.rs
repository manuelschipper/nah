//! How IFS field splitting keeps the bytes and quoting that belong to each field.

use effinterp_proto::{BoundaryClass, BoundaryReason, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;

use crate::shell::lex::{Seg, ShellSpan, WordTok};
use crate::shell::shell_env::ShellEnv;
use crate::shell::{CapturedName, Converted, Shell, parse};
use crate::word::{Word, WordPart};

use super::super::printed_pattern::{contains_printed_pattern, split_printed_pattern_fields};
use super::super::simple_command::captured_program_name;
use super::MAX_ARGV_VARIANTS;
use super::pathname_expansion::{expand_unquoted_globs, has_pathname_pattern_syntax};

/// Whether captured output used unquoted stays one known word. The output
/// splits into fields and expands as a pattern, so only text that does neither
/// under the default IFS stays one word, and empty text only beside literal
/// text, as `re$(printf set)$(printf '')` is `reset`. A printed segment
/// holds neither, so a program that prints one or nothing stays one word
/// beside literal text.
pub(super) fn unquoted_output_stays_one_word(
    value: &ResourceExpr,
    tok: &WordTok,
    default_ifs: bool,
) -> bool {
    let literal_field = tok
        .segs
        .iter()
        .any(|seg| matches!(seg, Seg::Literal { text, quoted } if *quoted || !text.is_empty()));
    let stays_one_word = |value: &ResourceExpr| {
        value.background_launch().is_some()
            || value.captured_file_path().is_some()
            || value.is_printed_segment()
            || matches!(value, ResourceExpr::Literal { value: text }
                | ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: text },
                }
            if (literal_field || !text.is_empty())
                && !text.contains(|character: char| {
                    character.is_whitespace() || "*?[".contains(character)
                }))
    };
    default_ifs
        && match value {
            ResourceExpr::Union { alternatives } if printed_segment_or_nothing(value) => {
                alternatives.iter().all(stays_one_word)
            }
            value => stays_one_word(value),
        }
}

/// Whether a captured value is a printed segment, or one or nothing
/// ([`crate::models::PrintedShape`]).
pub(in crate::shell) fn printed_segment_or_nothing(value: &ResourceExpr) -> bool {
    match value {
        ResourceExpr::Union { alternatives } => alternatives
            .iter()
            .any(ResourceExpr::is_printed_segment)
            && alternatives.iter().all(|alternative| {
                alternative.is_printed_segment()
                    || matches!(alternative, ResourceExpr::Literal { value } if value.is_empty())
            }),
        value => value.is_printed_segment(),
    }
}

/// Whether `word` is a lone unquoted capture of a listing's entry names
/// (`ResourceExpr::printed_entry_names`), and whether they may start with `.`.
fn listing_entry_names(word: &Word, tok: &WordTok) -> Option<bool> {
    match (tok.segs.as_slice(), word.parts.as_slice()) {
        ([Seg::CommandSub { quoted: false, .. }], [WordPart::Value(value)]) => {
            value.printed_entry_names_hidden()
        }
        _ => None,
    }
}

pub(in crate::shell) fn pid_stays_one_word(env: &ShellEnv) -> bool {
    effective_ifs(env).is_some_and(|ifs| !ifs.bytes().any(|byte| byte.is_ascii_digit()))
}

/// Compare the known IFS to the shell default. An unknown IFS does not qualify.
pub(in crate::shell::eval) fn uses_default_ifs(env: &ShellEnv) -> bool {
    effective_ifs(env).as_deref() == Some(" \t\n")
}

/// Only a lone unquoted expansion uses the general field splitting path here.
pub(super) fn field_split_expansion(token: &WordTok, command_head: bool) -> bool {
    matches!(
        token.segs.as_slice(),
        [Seg::Env { quoted: false, .. }]
            | [Seg::Positional { quoted: false, .. }]
            | [Seg::Param {
                default: Some(_),
                quoted: false,
                ..
            }]
    ) || command_head
        && matches!(
            token.segs.as_slice(),
            [Seg::Param {
                transform: Some(_),
                quoted: false,
                ..
            }]
        )
}

/// The fields of a word that joins unquoted literal text with an unquoted
/// `$IFS`, as `rm${IFS}-rf${IFS}/` does, split on the effective IFS. Under a
/// custom IFS the same word (`IFS=,; rm${IFS}-rf${IFS}/`) still splits, since
/// each expansion contributes the delimiter it names.
pub(in crate::shell::eval) fn ifs_joined_fields(tok: &WordTok, ifs: &str) -> Option<Vec<String>> {
    if parse::split_shell_assignment(tok).is_some() {
        return None;
    }
    // Only characters an expansion produced are subject to field splitting;
    // literal characters (a literal `/` in `rm${IFS}-rf${IFS}/`) stay in their
    // field even when they are IFS characters.
    let mut pieces = Vec::new();
    let mut joined = false;
    for seg in &tok.segs {
        match seg {
            // Tilde expansion precedes field splitting, so a split field
            // would not expand one.
            Seg::Literal {
                text,
                quoted: false,
            } if !text.contains('~') => pieces.push(WordPiece {
                text,
                splits: false,
                quoted: false,
            }),
            Seg::Env {
                name,
                quoted: false,
            } if name == "IFS" => {
                joined = true;
                pieces.push(WordPiece {
                    text: ifs,
                    splits: true,
                    quoted: false,
                });
            }
            _ => return None,
        }
    }
    if !joined {
        return None;
    }
    let fields = split_expanded_fields(&pieces, ifs)
        .0
        .into_iter()
        .map(|runs| runs.into_iter().map(|(text, _)| text).collect())
        .collect::<Vec<String>>();
    (fields.len() > 1).then_some(fields)
}

/// Split a list word whose variable values are known. Only unquoted
/// expansions delimit fields, and only unquoted text is pattern syntax.
pub(in crate::shell) fn known_list_fields(
    tok: &WordTok,
    ifs: &str,
    glob_parameters: bool,
    mut value: impl FnMut(&str) -> Option<String>,
) -> Option<Vec<Word>> {
    let texts = tok
        .segs
        .iter()
        .map(|seg| match seg {
            Seg::Literal { text, quoted } if *quoted || !text.contains('~') => {
                Some((text.clone(), false, *quoted))
            }
            Seg::Env { name, quoted } => Some((value(name)?, !quoted, *quoted || !glob_parameters)),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    let pieces = texts
        .iter()
        .map(|(text, splits, quoted)| WordPiece {
            text,
            splits: *splits,
            quoted: *quoted,
        })
        .collect::<Vec<_>>();
    let (fields, split) = split_expanded_fields(&pieces, ifs);
    // Bash versions differ for an empty quoted run next to a split.
    if split
        && fields
            .iter()
            .any(|runs| !runs.is_empty() && runs.iter().all(|(text, _)| text.is_empty()))
    {
        return None;
    }
    Some(
        fields
            .iter()
            .map(|runs| word_from_split_field(runs))
            .collect(),
    )
}

/// A word joining literal text with an unquoted command substitution, whose
/// known output field splitting can read. A variable in it must hold a
/// definite value that reads as literal text: unquoted, one that neither
/// splits nor expands as a pattern. A pattern or tilde in unquoted literal
/// text, or an assignment-shaped word, keeps the conservative reading.
pub(in crate::shell::eval) fn splits_substitution_output(tok: &WordTok, env: &ShellEnv) -> bool {
    let ifs = effective_ifs(env).unwrap_or_default();
    parse::split_shell_assignment(tok).is_none()
        && tok
            .segs
            .iter()
            .any(|seg| matches!(seg, Seg::CommandSub { quoted: false, .. }))
        && tok.segs.iter().all(|seg| match seg {
            Seg::CommandSub { .. } | Seg::Literal { quoted: true, .. } => true,
            Seg::Literal {
                text,
                quoted: false,
            } => !text.contains('~') && !has_pathname_pattern_syntax(text),
            Seg::Env { name, quoted } => definite_value(env, name).is_some_and(|value| {
                *quoted
                    || !value.is_empty()
                        && !value.contains(|character: char| {
                            ifs.contains(character) || "*?[".contains(character)
                        })
            }),
            _ => false,
        })
}

/// The value a script variable holds on every path here.
fn definite_value(env: &ShellEnv, name: &str) -> Option<String> {
    env.reference_target(name)
        .and_then(|name| env.vars.get(&name))
        .and_then(|entry| entry.value.clone())
}

/// The fields of a word `splits_substitution_output` accepts, once its
/// substitutions are converted: every substitution's output must be known
/// text. Unquoted output splits on the IFS; literal text, variables and
/// quoted output do not. Each field keeps which of its text was quoted.
///
/// Returns one reading, or two where Bash versions disagree: where a
/// delimiter split the word, Bash 3.2 drops a field holding only empty quoted
/// text (`""$(printf ' reset')` is `reset`) and Bash 5 keeps it (`"" reset`).
/// Either can be the destructive one (`git -C $(printf ' ')"" reset --hard`
/// resets in Bash 5), so both are analysed.
fn substitution_output_fields(
    word: &Word,
    tok: &WordTok,
    env: &ShellEnv,
    ifs: &str,
) -> Option<Vec<Vec<FieldRuns>>> {
    // Literal text and variable values join into literal parts; the other
    // parts are the substitutions' outputs, in order.
    let mut outputs = word
        .parts
        .iter()
        .filter(|part| !matches!(part, WordPart::Literal(_)));
    let mut texts = Vec::new();
    for seg in &tok.segs {
        texts.push(match seg {
            Seg::Literal { text, quoted } => (text.clone(), false, *quoted),
            Seg::Env { name, quoted } => (definite_value(env, name)?, false, *quoted),
            Seg::CommandSub { quoted, .. } => match outputs.next()? {
                WordPart::Value(ResourceExpr::Literal { value }) => {
                    (value.clone(), !quoted, *quoted)
                }
                _ => return None,
            },
            _ => return None,
        });
    }
    if outputs.next().is_some() {
        return None;
    }
    let pieces = texts
        .iter()
        .map(|(text, splits, quoted)| WordPiece {
            text,
            splits: *splits,
            quoted: *quoted,
        })
        .collect::<Vec<_>>();
    let (fields, split) = split_expanded_fields(&pieces, ifs);
    // A field a delimiter made empty has no runs; it is no quoted null.
    let dropped = fields
        .iter()
        .filter(|runs| runs.is_empty() || runs.iter().any(|(text, _)| !text.is_empty()))
        .cloned()
        .collect::<Vec<_>>();
    Some(if split && dropped != fields {
        vec![fields, dropped]
    } else {
        vec![fields]
    })
}

/// The word one split field makes. Only unquoted text is pattern syntax: a
/// field with an unquoted `*`, `?` or bracket expression is a pattern in which
/// quoted text is escaped, so `$(printf '[')"!"$(printf 'w]')` lists `!` and
/// `w`. An unquoted `[` that no `]` closes is literal text. A field whose
/// bracket expression quotes part of a `[:class:]`, `[=c=]` or `[.c.]` is
/// unknown.
///
/// An unquoted backslash from output is unknown wherever the field may be a
/// pattern: beside quoted text Bash 3.2 and 5 read it differently, and it can
/// make the field a pattern when no other pattern character is unquoted.
pub(in crate::shell::eval) fn word_from_split_field(runs: &[(String, bool)]) -> Word {
    let chars = runs
        .iter()
        .flat_map(|(text, quoted)| text.chars().map(move |character| (character, *quoted)))
        .collect::<Vec<_>>();
    if chars.contains(&('\\', false))
        && chars
            .iter()
            .any(|&(character, quoted)| quoted || matches!(character, '*' | '?' | '['))
    {
        return Word::new(vec![WordPart::Unknown]);
    }
    let escape = |pattern: &mut String, character: char| {
        if matches!(character, '*' | '?' | '[' | ']' | '\\') {
            pattern.push('\\');
        }
        pattern.push(character);
    };
    let mut pattern = String::new();
    let mut wildcard = false;
    let mut index = 0;
    while let Some(&(character, quoted)) = chars.get(index) {
        index += 1;
        match character {
            _ if quoted => escape(&mut pattern, character),
            '*' | '?' => {
                wildcard = true;
                pattern.push(character);
            }
            '[' => match bracket_expression(&chars[index - 1..]) {
                Some(Some((length, text))) => {
                    wildcard = true;
                    pattern.push_str(&text);
                    index += length - 1;
                }
                Some(None) => return Word::new(vec![WordPart::Unknown]),
                None => escape(&mut pattern, character),
            },
            _ => escape(&mut pattern, character),
        }
    }
    if wildcard {
        Word::new(vec![WordPart::Glob(pattern)])
    } else {
        Word::literal(
            chars
                .iter()
                .map(|(character, _)| character)
                .collect::<String>(),
        )
    }
}

/// The bracket expression an unquoted `[` opens at the start of `chars`, as
/// its length and pattern text: `None` when no `]` closes it, so the `[` is
/// literal, and `Some(None)` when a class, equivalence class or collating
/// symbol in it quotes part of its syntax. Quoted members are escaped, so a
/// quoted `!` does not negate and a quoted `-` makes no range. A class's own
/// `]` does not close the expression.
#[allow(clippy::option_option)]
fn bracket_expression(chars: &[(char, bool)]) -> Option<Option<(usize, String)>> {
    let mut text = String::from("[");
    let mut index = 1;
    if let Some(&(negation @ ('!' | '^'), false)) = chars.get(index) {
        text.push(negation);
        index += 1;
    }
    // A `]` first in the expression is one of its members.
    let mut first = true;
    loop {
        let &(character, quoted) = chars.get(index)?;
        if character == ']' && !quoted && !first {
            text.push(']');
            return Some(Some((index + 1, text)));
        }
        first = false;
        if quoted {
            text.push('\\');
            text.push(character);
            index += 1;
            continue;
        }
        if character == '['
            && let Some(&(delimiter @ (':' | '=' | '.'), _)) = chars.get(index + 1)
            && let Some(end) = (index + 2..chars.len().saturating_sub(1))
                .find(|&end| chars[end].0 == delimiter && chars[end + 1].0 == ']')
        {
            if chars[index..=end + 1].iter().any(|&(_, quoted)| quoted) {
                return Some(None);
            }
            text.extend(
                chars[index..=end + 1]
                    .iter()
                    .map(|&(character, _)| character),
            );
            index = end + 2;
            continue;
        }
        text.push(character);
        index += 1;
    }
}

/// One split field's text in runs, each marked quoted or not.
type FieldRuns = Vec<(String, bool)>;

/// One stretch of a word's text before field splitting: whether field
/// splitting reads it (unquoted expansion output) and whether it is quoted,
/// which keeps it out of pattern syntax.
struct WordPiece<'a> {
    text: &'a str,
    splits: bool,
    quoted: bool,
}

/// Field splitting of one word's pieces. Only text from a splitting piece
/// delimits; any other piece makes a field even when it is empty. A word with
/// no such piece whose expansions hold only delimiters yields no field. Each
/// field is its text in runs, each marked quoted or not. Also returns whether
/// a delimiter split the word.
fn split_expanded_fields(pieces: &[WordPiece], ifs: &str) -> (Vec<FieldRuns>, bool) {
    fn push(field: &mut FieldRuns, text: &str, quoted: bool) {
        match field.last_mut() {
            Some((run, run_quoted)) if *run_quoted == quoted => run.push_str(text),
            _ => field.push((text.to_string(), quoted)),
        }
    }
    let mut fields = Vec::new();
    let mut current = Vec::new();
    let mut have_field = false;
    // The non-whitespace delimiters in the run of delimiter characters being
    // read, or `None` outside a run. Runs of IFS whitespace are one separator;
    // each non-whitespace IFS character separates, so a run of N
    // non-whitespace delimiters leaves N-1 empty fields between them.
    let mut run: Option<usize> = None;
    let mut split = false;
    fn end_run(
        run: &mut Option<usize>,
        fields: &mut Vec<FieldRuns>,
        current: &mut FieldRuns,
        have_field: &mut bool,
    ) {
        let Some(non_whitespace) = run.take() else {
            return;
        };
        if *have_field || non_whitespace >= 1 {
            // A field a non-whitespace delimiter ends is a field even when
            // only empty quoted text precedes it.
            if non_whitespace >= 1 && current.iter().all(|(text, _)| text.is_empty()) {
                current.clear();
            }
            fields.push(std::mem::take(current));
            *have_field = false;
        }
        for _ in 1..non_whitespace {
            fields.push(Vec::new());
        }
    }
    for piece in pieces {
        if !piece.splits {
            end_run(&mut run, &mut fields, &mut current, &mut have_field);
            push(&mut current, piece.text, piece.quoted);
            have_field = true;
            continue;
        }
        for c in piece.text.chars() {
            if ifs.contains(c) {
                split = true;
                run = Some(run.unwrap_or(0) + usize::from(!c.is_ascii_whitespace()));
            } else {
                end_run(&mut run, &mut fields, &mut current, &mut have_field);
                push(&mut current, c.encode_utf8(&mut [0; 4]), piece.quoted);
                have_field = true;
            }
        }
    }
    end_run(&mut run, &mut fields, &mut current, &mut have_field);
    if have_field {
        fields.push(current);
    }
    (fields, split)
}

/// Use the default IFS when `IFS` is unset or unchanged by the script.
/// A changed, unknown value gives `None`.
pub(in crate::shell) fn effective_ifs(env: &ShellEnv) -> Option<String> {
    if env.unset.contains("IFS") {
        return Some(" \t\n".into());
    }
    match env.vars.get("IFS") {
        Some(entry) if entry.script_may_set => entry.value.clone(),
        _ => Some(" \t\n".into()),
    }
}

/// Split an entire expansion on a known IFS, keeping empty fields from non-whitespace delimiters.
pub(in crate::shell::eval) fn split_ifs_fields(value: &str, ifs: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    if ifs.is_empty() {
        return vec![value.to_string()];
    }
    let whitespace = |character: char| character.is_ascii_whitespace() && ifs.contains(character);
    let non_whitespace = |character: char| ifs.contains(character) && !whitespace(character);
    if !ifs.chars().any(non_whitespace) {
        return value
            .split(whitespace)
            .filter(|field| !field.is_empty())
            .map(str::to_string)
            .collect();
    }
    let segments = value.split(non_whitespace).collect::<Vec<_>>();
    let last = segments.len().saturating_sub(1);
    let mut fields = Vec::new();
    for (index, segment) in segments.into_iter().enumerate() {
        let split = segment
            .split(whitespace)
            .filter(|field| !field.is_empty())
            .map(str::to_string)
            .collect::<Vec<_>>();
        if split.is_empty() {
            if segment.is_empty() && index < last {
                fields.push(String::new());
            }
        } else {
            fields.extend(split);
        }
    }
    fields
}

impl Shell<'_> {
    /// Split an unquoted array or positional splice after joining it with
    /// the first IFS character, retaining each field's source element.
    pub(super) fn split_unquoted_splice_fields(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        span: ShellSpan,
        choices: &mut [Vec<Converted>],
    ) {
        // Bash joins the elements with the first IFS character and
        // splits that text, so `IFS=" :"` drops an empty element
        // that `IFS=": "` keeps; an empty IFS keeps the elements
        // apart and drops the empty ones. Elements that are not all
        // literal, or an IFS the script sets to an unknown value,
        // drop their empty literal elements only.
        let ifs = effective_ifs(env);
        for choice in choices.iter_mut() {
            let texts = choice
                .iter()
                .map(|converted| converted.word.as_literal())
                .collect::<Option<Vec<_>>>();
            let (Some(ifs), Some(texts)) = (ifs.as_deref(), texts) else {
                choice.retain(|converted| converted.word.as_literal() != Some(""));
                continue;
            };
            let Some(separator) = ifs.chars().next() else {
                choice.retain(|converted| converted.word.as_literal() != Some(""));
                continue;
            };
            let joined = texts.join(separator.encode_utf8(&mut [0; 4]));
            // Where each element starts in the joined text, so a
            // field keeps the provenance of the element it came from.
            let starts = texts
                .iter()
                .scan(0, |offset, text| {
                    let start = *offset;
                    *offset += text.len() + separator.len_utf8();
                    Some(start)
                })
                .collect::<Vec<_>>();
            let mut cursor = 0;
            *choice = split_ifs_fields(&joined, ifs)
                .into_iter()
                .map(|field| {
                    let start = joined[cursor..]
                        .find(field.as_str())
                        .map_or(cursor, |found| cursor + found);
                    cursor = start + field.len();
                    let element = starts.partition_point(|&element| element <= start) - 1;
                    Converted {
                        word: Word::literal(field.clone()),
                        raw: field,
                        ..choice[element].clone()
                    }
                })
                .collect();
        }
        for converted in choices.iter_mut().flatten() {
            if !uses_default_ifs(env)
                || converted.word.parts.iter().any(|part| {
                    matches!(part, WordPart::Literal(value)
                    if value.contains([' ', '\t', '\n']))
                })
            {
                self.opaque_boundary(
                    builder,
                    BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                    BoundaryClass::Unsupported,
                    "field splitting in an unquoted splice",
                    span,
                );
            }
            expand_unquoted_globs(&mut converted.word.parts, false, self.nest.path_platform);
        }
    }

    /// Split a lone unquoted expansion into argv fields. Keep finite value
    /// alternatives when splitting can make their field counts differ.
    pub(super) fn split_unquoted_argv_fields(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        tok: &WordTok,
        converted: Converted,
        ifs: &str,
    ) -> Vec<Vec<Converted>> {
        if matches!(
            converted.word.shell_file.as_deref(),
            Some(crate::word::ShellFile::Expansion {
                single_field: true,
                ..
            })
        ) {
            return vec![vec![converted]];
        }
        // Conditional assignments retain literal candidates in `may`;
        // loop values and parameter defaults retain them in the word union.
        let mut candidates = match tok.segs.as_slice() {
            [Seg::Env { name, .. }] => match converted.word.parts.as_slice() {
                [WordPart::Union(alternatives)] => alternatives.clone(),
                [WordPart::Unknown] => env
                    .vars
                    .get(name)
                    .map(|entry| entry.may.iter().cloned().map(Word::literal).collect())
                    .unwrap_or_default(),
                _ => Vec::new(),
            },
            [Seg::Param { .. }] => match converted.word.parts.as_slice() {
                [WordPart::Union(alternatives)] => alternatives.clone(),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        };
        if converted.unresolved_default_override && !candidates.is_empty() {
            candidates.push(Word::new(vec![WordPart::Unknown]));
        }
        let alternatives = if candidates.iter().any(|word| {
            word.as_literal().is_some_and(|text| {
                text.is_empty() || text.chars().any(|character| ifs.contains(character))
            }) || matches!(word.parts.as_slice(), [WordPart::Value(value)] if contains_printed_pattern(value))
        }) {
            candidates.as_slice()
        } else {
            std::slice::from_ref(&converted.word)
        };
        alternatives
            .iter()
            .map(
                |word| match word.as_literal().or_else(|| captured_program_name(word)) {
                    Some(text) => self
                        .split_default_tilde_fields(builder, env, tok, text, ifs)
                        .unwrap_or_else(|| {
                            split_ifs_fields(text, ifs)
                                .into_iter()
                                .map(|field| {
                                    let mut parts = vec![WordPart::Literal(field.clone())];
                                    expand_unquoted_globs(
                                        &mut parts,
                                        false,
                                        self.nest.path_platform,
                                    );
                                    (field, Word::new(parts))
                                })
                                .collect()
                        })
                        .into_iter()
                        .map(|(raw, word)| Converted {
                            pending_assigns: converted.pending_assigns.clone(),
                            word,
                            raw,
                            span: converted.span,
                            assign_nodes: converted.assign_nodes.clone(),
                            alts: Vec::new(),
                            unresolved_default_override: false,
                            producers: converted.producers.clone(),
                            unquoted_substitution: converted.unquoted_substitution,
                            captured_name: CapturedName::Visible,
                            quoted_substitution: converted.quoted_substitution,
                            expanded_writes: converted.expanded_writes,
                        })
                        .collect(),
                    None => {
                        if ifs == " \t\n"
                            && let [WordPart::Value(value)] = word.parts.as_slice()
                            && let Some(fields) =
                                split_printed_pattern_fields(value, env.cwd.as_deref())
                        {
                            return fields
                                .into_iter()
                                .map(|field| Converted {
                                    pending_assigns: converted.pending_assigns.clone(),
                                    raw: field.render_raw(),
                                    word: field,
                                    span: converted.span,
                                    assign_nodes: converted.assign_nodes.clone(),
                                    alts: Vec::new(),
                                    unresolved_default_override: false,
                                    producers: converted.producers.clone(),
                                    unquoted_substitution: converted.unquoted_substitution,
                                    captured_name: CapturedName::Visible,
                                    quoted_substitution: converted.quoted_substitution,
                                    expanded_writes: converted.expanded_writes,
                                })
                                .collect();
                        }
                        let mut alternative = converted.clone();
                        alternative.word = word.clone();
                        if alternatives.len() > 1 {
                            alternative.alts.clear();
                        }
                        expand_unquoted_globs(
                            &mut alternative.word.parts,
                            false,
                            self.nest.path_platform,
                        );
                        vec![alternative]
                    }
                },
            )
            .collect()
    }

    /// A selected parameter default with a leading tilde stays one field
    /// if its source contains neither a dollar sign nor an effective IFS delimiter.
    pub(super) fn tilde_default_stays_one_field(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        tok: &WordTok,
    ) -> bool {
        matches!(
            tok.segs.as_slice(),
            [Seg::Param { name, default: Some(default), quoted: false, .. }]
                if default.word.starts_with('~')
                    && !default.word.contains('$')
                    && effective_ifs(env).is_some_and(|ifs| {
                        !default.word.chars().any(|character| ifs.contains(character))
                    })
                    && self.default_parameter_is_set(builder, env, name, name.parse().ok(), default.colon)
                        == Some(default.alternate)
        )
    }

    /// Bash protects the text supplied by a leading tilde from splitting
    /// and globbing, even if the rest of the default word expands unquoted.
    fn split_default_tilde_fields(
        &self,
        builder: &PlanBuilder,
        env: &ShellEnv,
        token: &WordTok,
        text: &str,
        ifs: &str,
    ) -> Option<Vec<(String, Word)>> {
        let [
            Seg::Param {
                name,
                default: Some(default),
                quoted: false,
                ..
            },
        ] = token.segs.as_slice()
        else {
            return None;
        };
        if !default.word.starts_with("~/")
            || self.default_parameter_is_set(builder, env, name, name.parse().ok(), default.colon)
                != Some(default.alternate)
        {
            return None;
        }
        let home = env
            .vars
            .get("HOME")?
            .literal_in_condition(builder, &env.chain_held)?;
        let suffix = text.strip_prefix(home)?;
        let (fields, _) = split_expanded_fields(
            &[
                WordPiece {
                    text: home,
                    splits: false,
                    quoted: true,
                },
                WordPiece {
                    text: suffix,
                    splits: true,
                    quoted: false,
                },
            ],
            ifs,
        );
        Some(
            fields
                .iter()
                .map(|field| {
                    let raw = field.iter().map(|(text, _)| text.as_str()).collect();
                    (raw, word_from_split_field(field))
                })
                .collect(),
        )
    }
}

/// Split known command substitution output. Bash 3.2 and Bash 5 can
/// produce different fields, so retain both readings within the argv cap.
pub(super) fn split_substitution_argv_fields(
    mut converted: Converted,
    tok: &WordTok,
    env: &ShellEnv,
    ifs: &str,
    default_ifs: bool,
    variant_count: usize,
) -> Vec<Vec<Converted>> {
    match substitution_output_fields(&converted.word, tok, env, ifs) {
        // Two readings beyond the argv variant cap leave
        // the word unknown rather than choosing one.
        Some(readings) if variant_count.saturating_mul(readings.len()) > MAX_ARGV_VARIANTS => {
            converted.word = Word::new(vec![WordPart::Unknown]);
            vec![vec![converted]]
        }
        Some(readings) => readings
            .iter()
            .map(|fields| {
                fields
                    .iter()
                    .map(|runs| Converted {
                        word: word_from_split_field(runs),
                        raw: runs.iter().map(|(text, _)| text.as_str()).collect(),
                        ..converted.clone()
                    })
                    .collect()
            })
            .collect(),
        // A listing's entry names, alone and unquoted, split into one field
        // per name (the host listed none with a blank), each one entry of
        // the working directory or none there; the patterns that match those
        // entries stand for them: `*` and, where names may start with `.`,
        // `.[!.]*` and `..?*`.
        None if listing_entry_names(&converted.word, tok).is_some() => {
            let hidden = listing_entry_names(&converted.word, tok).unwrap_or_default();
            if !default_ifs {
                converted.word = Word::new(vec![WordPart::Unknown]);
                return vec![vec![converted]];
            }
            let globs: &[&str] = if hidden {
                &["*", ".[!.]*", "..?*"]
            } else {
                &["*"]
            };
            vec![
                globs
                    .iter()
                    .map(|glob| Converted {
                        word: Word::new(vec![WordPart::Glob((*glob).into())]),
                        raw: (*glob).into(),
                        ..converted.clone()
                    })
                    .collect(),
            ]
        }
        // A lone unquoted capture of `echo`/`printf` printing pathname-expansion
        // pattern(s) splits under the default IFS into those patterns/literals,
        // reaching what the direct globs reach. Non-default IFS fails closed.
        None if matches!(tok.segs.as_slice(), [Seg::CommandSub { quoted: false, .. }])
            && matches!(converted.word.parts.as_slice(), [WordPart::Value(value)] if contains_printed_pattern(value)) =>
        {
            if !default_ifs {
                converted.word = Word::new(vec![WordPart::Unknown]);
                return vec![vec![converted]];
            }
            let [WordPart::Value(value)] = converted.word.parts.as_slice() else {
                unreachable!()
            };
            match split_printed_pattern_fields(value, env.cwd.as_deref()) {
                Some(fields) => vec![
                    fields
                        .into_iter()
                        .map(|field| Converted {
                            raw: field.render_raw(),
                            word: field,
                            ..converted.clone()
                        })
                        .collect(),
                ],
                None => {
                    converted.word = Word::new(vec![WordPart::Unknown]);
                    vec![vec![converted]]
                }
            }
        }
        None => {
            // Unquoted output the split cannot read stays
            // unknown unless it is one word anyway.
            let mut outputs = converted
                .word
                .parts
                .iter_mut()
                .filter(|part| !matches!(part, WordPart::Literal(_)));
            let mut aligned = true;
            for seg in &tok.segs {
                let Seg::CommandSub { quoted, .. } = seg else {
                    continue;
                };
                match outputs.next() {
                    Some(part @ WordPart::Value(_)) if !quoted => {
                        if let WordPart::Value(value) = &*part
                            && !unquoted_output_stays_one_word(value, tok, default_ifs)
                        {
                            *part = WordPart::Unknown;
                        }
                    }
                    Some(_) => {}
                    None => aligned = false,
                }
            }
            if !aligned || outputs.next().is_some() {
                converted.word = Word::new(vec![WordPart::Unknown]);
            }
            vec![vec![converted]]
        }
    }
}
