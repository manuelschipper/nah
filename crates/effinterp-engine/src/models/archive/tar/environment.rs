use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::arg_effect;
use crate::word::Word;

/// A tar environment read is attributed to the command rather than an argv operand.
pub(super) fn tar_environment_read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    name: &str,
) {
    arg_effect(
        builder,
        ctx,
        model_node,
        0,
        "environment.read",
        ResourceExpr::Concrete {
            identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
        },
        Default::default(),
    );
}

/// GNU tar splits TAR_OPTIONS into words the way a shell would without
/// expansions: whitespace separates words and single or double quotes group
/// them. GNU also runs each word through its own backslash-escape decoder
/// (`wordsplit_string_unquote_copy`), whose byte semantics — uppercase `\X`
/// hex, octal byte truncation, UTF-8 reassembly, decoded NUL — this model does
/// not replicate. A value containing any backslash is therefore left
/// unrecoverable, so no option or concrete path is ever derived from a wrong
/// interpretation; only a backslash-free value is parsed. An unterminated
/// quote also leaves the options unknown.
pub(super) fn split_tar_options(value: &str) -> Option<Vec<Word>> {
    if value.contains('\\') {
        return None;
    }
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_ascii_whitespace() => words.extend(word.take().map(Word::literal)),
            '\'' => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => word.push(c),
                    }
                }
            }
            '"' => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next()? {
                        '"' => break,
                        c => word.push(c),
                    }
                }
            }
            c => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word.map(Word::literal));
    Some(words)
}

/// TAR_OPTIONS contributes each alternative only when every value can be split into words.
pub(super) fn tar_option_words(value: &ResourceExpr) -> Option<Vec<Word>> {
    match value {
        ResourceExpr::Literal { value } => split_tar_options(value),
        ResourceExpr::Union { alternatives } => {
            let mut words = Vec::new();
            for alternative in alternatives {
                words.extend(tar_option_words(alternative)?);
            }
            Some(words)
        }
        _ => None,
    }
}

/// Exact TAR_OPTIONS evidence requires every alternative to parse in full.
pub(super) fn tar_options_exact(value: Option<&ResourceExpr>) -> bool {
    match value {
        None => true,
        // A value `split_tar_options` fully parses is exact; a backslash
        // (unmodeled escape decoding) or an unterminated quote returns None.
        Some(ResourceExpr::Literal { value }) => split_tar_options(value).is_some(),
        Some(ResourceExpr::Union { alternatives }) => alternatives
            .iter()
            .all(|value| tar_options_exact(Some(value))),
        Some(_) => false,
    }
}
