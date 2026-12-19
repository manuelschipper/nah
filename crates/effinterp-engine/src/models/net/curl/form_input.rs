//! File selectors in curl's multipart parameter grammar.

use std::borrow::Cow;

use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::strip_literal_prefix;
use crate::models::common::{content_read_effect, program_input_attrs};
use crate::process_paths::names_stdin_descriptor;
use crate::word::{Word, WordPart};

use super::options::CurlFlag;
use super::{curl_file_is_stdin, option_boundary};

#[derive(Default)]
struct FormInputs<'a> {
    files: Vec<Cow<'a, str>>,
    headers: Vec<Cow<'a, str>>,
}

fn trim_blanks(input: &str) -> &str {
    input.trim_start_matches([' ', '\t'])
}

/// Curl recognizes quotes only at the start of a parameter word. It
/// unescapes quotes and backslashes and skips text after the closing quote.
fn parameter_word(input: &str, list: bool) -> (Cow<'_, str>, &str) {
    let input = trim_blanks(input);
    let delimiter = |ch| ch == ';' || list && ch == ',';
    if let Some(quoted) = input.strip_prefix('"') {
        let mut value = String::new();
        let mut chars = quoted.char_indices().peekable();
        while let Some((index, ch)) = chars.next() {
            match ch {
                '"' => {
                    let tail = &quoted[index + 1..];
                    return (
                        Cow::Owned(value),
                        &tail[tail.find(delimiter).unwrap_or(tail.len())..],
                    );
                }
                '\\' if matches!(chars.peek(), Some((_, '"' | '\\'))) => {
                    value.push(chars.next().unwrap().1);
                }
                _ => value.push(ch),
            }
        }
    }
    let end = input.find(delimiter).unwrap_or(input.len());
    (
        Cow::Borrowed(input[..end].trim_end_matches([' ', '\t'])),
        &input[end..],
    )
}

fn form_inputs(value: &str) -> FormInputs<'_> {
    let mut inputs = FormInputs::default();
    let Some((_, field)) = value.split_once('=') else {
        return inputs;
    };
    let list = field.starts_with('@');
    let file = field.starts_with(['@', '<']);
    let mut rest = if file { &field[1..] } else { field };
    loop {
        let (name, mut tail) = parameter_word(rest, list);
        if file {
            inputs.files.push(name);
        }
        while let Some(attribute) = tail.strip_prefix(';') {
            let attribute = trim_blanks(attribute);
            let (key, value) = attribute
                .find(['=', ';', ','])
                .filter(|&end| attribute.as_bytes()[end] == b'=')
                .map_or(("", attribute), |end| {
                    (&attribute[..end], &attribute[end + 1..])
                });
            if key.eq_ignore_ascii_case("headers") {
                if let Some(value) = value.strip_prefix(['@', '<']) {
                    let (path, next) = parameter_word(value, list);
                    inputs.headers.push(path);
                    tail = next;
                } else {
                    tail = parameter_word(value, list).1;
                }
            } else if ["filename", "encoder"]
                .iter()
                .any(|name| key.eq_ignore_ascii_case(name))
            {
                tail = parameter_word(value, list).1;
            } else {
                tail = parameter_word(attribute, list).1;
            }
        }
        let Some(next) = tail.strip_prefix(',') else {
            break;
        };
        rest = next;
    }
    inputs
}

/// Whether a literal `--form` value sends standard input as a part's file
/// (`@-`) or content (`<-`).
pub(super) fn form_uses_stdin(value: &str) -> bool {
    form_inputs(value)
        .files
        .iter()
        .any(|file| curl_file_is_stdin(file))
}

/// Whether a literal `--form` value reads a part's headers from standard
/// input. curl opens that file with `fopen`, so only a descriptor path
/// (`/dev/stdin`) reaches stdin; `-` names a file.
pub(super) fn form_headers_use_stdin(value: &str) -> bool {
    form_inputs(value)
        .headers
        .iter()
        .any(|path| names_stdin_descriptor(path, false))
}

pub(super) fn emit_form_reads(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    flag: &CurlFlag,
    transfer: bool,
) {
    let (Some(index), Some(value)) = (flag.value_index, flag.value.as_ref()) else {
        return;
    };
    let read = |builder: &mut PlanBuilder, path: &Word| {
        content_read_effect(builder, ctx, model_node, index, path, program_input_attrs());
    };
    if let Some(value) = value.as_literal() {
        let inputs = form_inputs(value);
        // Header files are opened while curl parses argv, before a display
        // option can end the invocation. The MIME file data is sent later.
        for path in inputs
            .headers
            .into_iter()
            .filter(|path| !path.is_empty() && !names_stdin_descriptor(path, false))
        {
            read(builder, &Word::literal(path));
        }
        if transfer {
            for path in inputs
                .files
                .into_iter()
                .filter(|path| !path.is_empty() && !curl_file_is_stdin(path))
            {
                read(builder, &Word::literal(path));
            }
        }
    } else {
        option_boundary(
            builder,
            ctx,
            model_node,
            index,
            flag.option,
            "the multipart value may select file data or part headers",
        );
        if transfer {
            for path in symbolic_files(value) {
                read(builder, &path);
            }
        }
    }
}

/// Retain the file selector established by a literal marker. A later
/// expansion can supply more selectors or attributes, so it still has a gap.
fn symbolic_files(value: &Word) -> Vec<Word> {
    let prefix = value.literal_prefix();
    let Some(equals) = prefix.find('=') else {
        return Vec::new();
    };
    let marker = equals + 1;
    let list = match prefix.as_bytes().get(marker) {
        Some(b'@') => true,
        Some(b'<') => false,
        _ => return Vec::new(),
    };
    let mut paths = vec![Vec::new()];
    let mut quoted = false;
    'parts: for part in strip_literal_prefix(value, marker + 1).parts {
        let WordPart::Literal(text) = part else {
            paths.last_mut().unwrap().push(part);
            continue;
        };
        let mut fragment = String::new();
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' if quoted && matches!(chars.peek(), Some('"' | '\\')) => {
                    fragment.push(chars.next().unwrap());
                }
                '"' if quoted => quoted = false,
                '"' if fragment.is_empty() && paths.last().unwrap().is_empty() => quoted = true,
                ',' if list && !quoted => {
                    paths
                        .last_mut()
                        .unwrap()
                        .push(WordPart::Literal(std::mem::take(&mut fragment)));
                    paths.push(Vec::new());
                }
                ';' if !quoted => {
                    paths.last_mut().unwrap().push(WordPart::Literal(fragment));
                    break 'parts;
                }
                _ => fragment.push(ch),
            }
        }
        paths.last_mut().unwrap().push(WordPart::Literal(fragment));
    }
    paths
        .into_iter()
        .map(Word::new)
        .filter(|word| {
            word.as_literal()
                .is_none_or(|path| !path.is_empty() && !curl_file_is_stdin(path))
        })
        .collect()
}
