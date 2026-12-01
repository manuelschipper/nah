//! Credential CLI arguments preserve symbolic words for target inference. Exact requests require a separate argument audit.

use crate::builder::PlanBuilder;
use crate::models::common::Attrs;
use crate::models::common::unrecognized_arguments_boundary;
use crate::word::{Word, WordPart};
use effinterp_proto::AttrValue;
use effinterp_proto::ProvenanceRef;
use std::borrow::Cow;
use std::collections::BTreeMap;

pub(in crate::models) use crate::models::args::parse_go_cli_bool;

// Value flags are removed before interpreting positional verbs and names. Keep
// words intact so symbolic names cannot accidentally become concrete secrets.
pub(super) struct CredentialArgs {
    pub(super) operands: Vec<Word>,
    pub(super) flags: BTreeMap<String, Word>,
}
impl CredentialArgs {
    pub(super) fn parse(argv: &[Word], value_flags: &[&str]) -> Self {
        let mut args = Self {
            operands: Vec::new(),
            flags: BTreeMap::new(),
        };
        let mut words = argv.iter().skip(1);
        while let Some(word) = words.next() {
            let Some(WordPart::Literal(first)) = word.parts.first() else {
                args.operands.push(word.clone());
                continue;
            };
            if first == "--" {
                args.operands.extend(words.cloned());
                break;
            }
            if first.starts_with('-') {
                if let Some((flag, value)) = first.split_once('=') {
                    let mut parts = vec![WordPart::Literal(value.into())];
                    parts.extend_from_slice(&word.parts[1..]);
                    args.flags.insert(flag.into(), Word::new(parts));
                } else if value_flags.contains(&first.as_str()) {
                    args.flags.insert(
                        first.clone(),
                        words
                            .next()
                            .cloned()
                            .unwrap_or_else(|| Word::new(vec![WordPart::Unknown])),
                    );
                } else {
                    args.flags.insert(first.clone(), Word::literal("true"));
                }
            } else {
                args.operands.push(word.clone());
            }
        }
        args
    }
    pub(super) fn verb(&self, index: usize) -> Option<&str> {
        self.operands.get(index).and_then(Word::as_literal)
    }
    pub(super) fn flag(&self, name: &str) -> Option<&Word> {
        self.flags.get(name)
    }
    pub(super) fn attr(&self, attrs: &mut Attrs, name: &str, flags: &[&str]) {
        if let Some(value) = flags
            .iter()
            .find_map(|flag| self.flag(flag))
            .and_then(Word::as_literal)
        {
            attrs.insert(name.into(), AttrValue::String(value.into()));
        }
    }
}

pub(super) fn strict_credential_args(argv: &[Word], values: &[&str], booleans: &[&str]) -> bool {
    strict_repeated_credential_args(argv, values, booleans, &[])
}

/// Audit the request the known options describe. An unlisted literal option
/// may consume a following word, so leave that word to the ordinary operand
/// and arity checks. Keep indirection and nonexecuting modes in the audit.
pub(super) fn stated_credential_args(
    builder: &mut PlanBuilder,
    model: ProvenanceRef,
    argv: &[Word],
    values: &[&str],
    booleans: &[&str],
) -> bool {
    let argv = credential_request_args(builder, model, argv, values, booleans);
    strict_credential_args(&argv, values, booleans)
}

pub(super) fn credential_request_args<'a>(
    builder: &mut PlanBuilder,
    model: ProvenanceRef,
    argv: &'a [Word],
    values: &[&str],
    booleans: &[&str],
) -> Cow<'a, [Word]> {
    let values = &[
        values,
        &["--flags-file", "--cli-input-json", "--cli-input-yaml"],
    ]
    .concat();
    credential_request_args_matching(builder, model, argv, values, booleans, |name| {
        !matches!(
            name,
            "-" | "--help"
                | "-h"
                | "-help"
                | "--version"
                | "-output-curl-string"
                | "-output-policy"
                | "--archive"
        )
    })
}

pub(super) fn credential_request_args_matching<'a>(
    builder: &mut PlanBuilder,
    model: ProvenanceRef,
    argv: &'a [Word],
    values: &[&str],
    booleans: &[&str],
    rejects: impl Fn(&str) -> bool,
) -> Cow<'a, [Word]> {
    let mut unknown = Vec::new();
    let mut words = argv.iter().enumerate().skip(1);
    while let Some((index, word)) = words.next() {
        let Some(text) = word.as_literal() else {
            continue;
        };
        if text == "--" {
            break;
        }
        let name = text.split_once('=').map_or(text, |(name, _)| name);
        if values.contains(&name) {
            if name == text {
                words.next();
            }
        } else if name.starts_with('-') && !booleans.contains(&name) && rejects(name) {
            unknown.push((index as u32, name.to_string()));
        }
    }
    if unknown.is_empty() {
        return Cow::Borrowed(argv);
    }
    unrecognized_arguments_boundary(
        builder,
        model,
        &["credential", "network", "process"],
        &unknown,
    );
    builder.argument_rejection(model, "the credential CLI may reject these options");
    Cow::Owned(
        argv.iter()
            .enumerate()
            .filter(|(index, _)| {
                unknown
                    .binary_search_by_key(&(*index as u32), |(index, _)| *index)
                    .is_err()
            })
            .map(|(_, word)| word.clone())
            .collect(),
    )
}
// `repeated` names value flags whose every occurrence adds to one list.
pub(super) fn strict_repeated_credential_args(
    argv: &[Word],
    values: &[&str],
    booleans: &[&str],
    repeated: &[&str],
) -> bool {
    strict_credential_args_with_symbolic(argv, values, booleans, repeated, |_, _| false)
}

// Some value slots only choose a credential's identity. The caller can admit
// an unknown word there once the flag or positional spelling is established.
pub(super) fn strict_credential_args_with_symbolic(
    argv: &[Word],
    values: &[&str],
    booleans: &[&str],
    repeated: &[&str],
    allow_symbolic: impl Fn(Option<&str>, &Word) -> bool,
) -> bool {
    let mut index = 1;
    let mut seen = std::collections::BTreeSet::new();
    while index < argv.len() {
        let word = &argv[index];
        let text = word.literal_prefix();
        let literal = word.as_literal().is_some();
        if text == "--" {
            return false;
        }
        if !text.starts_with('-') {
            if !literal && !allow_symbolic(None, word) {
                return false;
            }
            index += 1;
            continue;
        }
        let (key, attached) = text
            .split_once('=')
            .map_or((text, None), |(key, value)| (key, Some(value)));
        if !literal && attached.is_none() {
            return false;
        }
        if !seen.insert(key) && !repeated.contains(&key) {
            return false;
        }
        if booleans.contains(&key) {
            if attached.is_some() {
                return false;
            }
        } else if values.contains(&key) {
            let valid_literal = |value: &str| !value.is_empty() && !value.starts_with('-');
            let valid_value = if let Some(value) = attached {
                if literal {
                    valid_literal(value)
                } else {
                    !value.starts_with('-') && allow_symbolic(Some(key), word)
                }
            } else {
                index += 1;
                argv.get(index).is_some_and(|value| {
                    value.as_literal().map_or_else(
                        || {
                            !value.literal_prefix().starts_with('-')
                                && allow_symbolic(Some(key), value)
                        },
                        valid_literal,
                    )
                })
            };
            if !valid_value {
                return false;
            }
        } else {
            return false;
        }
        index += 1;
    }
    true
}
