//! AWS credential options shared by Secrets Manager, Parameter Store and CLI authentication.

use super::credential_cli_args::CredentialArgs;
use crate::word::Word;

pub(super) fn aws_credential_scope(args: &CredentialArgs) -> Option<Word> {
    let mut scope = Vec::new();
    for (role, flag) in [
        ("endpoint", "--endpoint-url"),
        ("profile", "--profile"),
        ("region", "--region"),
    ] {
        if let Some(word) = args.flag(flag) {
            let Some(value) = word.as_literal() else {
                return Some(word.clone());
            };
            // Quoting preserves the field boundaries even when a selector contains punctuation.
            scope.push(format!(
                "{role}={}",
                serde_json::Value::String(value.into())
            ));
        }
    }
    (!scope.is_empty()).then(|| Word::literal(scope.join(", ")))
}

/// How many words an AWS list option consumes: a list takes only the adjacent
/// words following its flag, so positional words elsewhere must not become
/// extra list items.
pub(super) fn aws_adjacent_list_len(argv: &[Word], flag: &str) -> usize {
    argv.iter()
        .position(|word| {
            word.as_literal()
                .is_some_and(|text| text == flag || text.starts_with(&format!("{flag}=")))
        })
        .map_or(0, |index| {
            usize::from(argv[index].as_literal().unwrap().contains('='))
                + argv[index + 1..]
                    .iter()
                    .take_while(|word| word.as_literal().is_some_and(|text| !text.starts_with('-')))
                    .count()
        })
}

// Global options that only shape how each cloud CLI prints its response. They
// never change which secret is requested; `credential_output_prints` decides whether the
// printed response still carries the value.
pub(super) const AWS_OUTPUT_VALUES: &[&str] = &["--query", "--output"];
// The connection and pagination options of an AWS listing, none of which
// changes what kind of data the response carries.
pub(super) const AWS_LISTING_VALUES: &[&str] = &[
    "--region",
    "--profile",
    "--endpoint-url",
    "--max-items",
    "--page-size",
    "--starting-token",
    "--max-results",
    "--next-token",
];
pub(super) const AWS_OUTPUT_SWITCHES: &[&str] = &["--no-cli-pager"];

// AWS output formats that print the response. `off` suppresses it.
pub(super) const AWS_PRINTING_FORMATS: &[&str] = &["json", "text", "table", "yaml", "yaml-stream"];
