//! Where a byte of a shell command's own text lies, named as a reader of the
//! command points to it: a command's name or argument, an assignment, a
//! redirection's file name, a here-string, a here-document or a comment.

use std::ops::Range;

use super::lex::{self, RedirKind, ShellSpan, WordTok};
use super::parse::{self, ShellItem, ShellRedirection, ShellSimpleCommand};

/// The syntactic place of one byte of a shell command's text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellSourcePlace {
    /// The name word of a simple command.
    CommandName,
    /// Word `position` after the name of the simple command whose name word
    /// spans the byte range `command`, counted from 1.
    Argument {
        command: Range<usize>,
        position: usize,
    },
    /// A `NAME=value` assignment, before a command or on its own.
    Assignment,
    /// The file name a `<`, `>`, `>>`, `<>` or `&>` redirection opens.
    RedirectedFile,
    /// The word of a `<<<` here-string.
    HereString,
    /// The body or delimiter of a here-document.
    HereDocument,
    /// A `#` comment.
    Comment,
    /// Anywhere else: a loop's word list, a case pattern, a construct the
    /// parser does not read word by word, or text past where lexing stopped.
    Unplaced,
}

/// The place of each byte offset in `offsets` within the shell text
/// `source`, in the order given, with the byte range of the part that holds
/// it: a word, an assignment, a comment, a here-document's body or its
/// operator and delimiter. A byte inside a command substitution is placed at
/// the outer word that holds it. An unplaced byte's range is empty, at the
/// byte itself.
pub fn shell_source_places(
    source: &str,
    offsets: &[usize],
) -> Vec<(Range<usize>, ShellSourcePlace)> {
    let lexed = lex::lex(source);
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let mut places = Vec::new();
    collect_item_places(&items, &mut places);
    places.extend(
        lexed
            .comments
            .iter()
            .map(|span| (range(*span), ShellSourcePlace::Comment)),
    );
    offsets
        .iter()
        .map(|&offset| {
            places
                .iter()
                .filter(|(span, _)| span.contains(&offset))
                .min_by_key(|(span, _)| span.len())
                .cloned()
                .unwrap_or((offset..offset, ShellSourcePlace::Unplaced))
        })
        .collect()
}

fn collect_item_places(items: &[ShellItem], places: &mut Vec<(Range<usize>, ShellSourcePlace)>) {
    for item in items {
        match item {
            ShellItem::Pipeline { cmds, .. } => {
                for command in cmds {
                    collect_command_places(command, places);
                }
            }
            ShellItem::Group { items, .. } | ShellItem::For { items, .. } => {
                collect_item_places(items, places);
            }
            ShellItem::Function { body, redirs, .. } => {
                collect_item_places(body, places);
                collect_redirection_places(redirs, places);
            }
            ShellItem::Alternatives { arms, .. } => {
                for arm in arms {
                    collect_item_places(arm, places);
                }
            }
            ShellItem::Unsupported { .. }
            | ShellItem::UnboundedSpawn { .. }
            | ShellItem::UnwalkedExpansion { .. }
            | ShellItem::ParseError { .. }
            | ShellItem::CaseMatch { .. } => {}
        }
    }
}

fn collect_command_places(
    command: &ShellSimpleCommand,
    places: &mut Vec<(Range<usize>, ShellSourcePlace)>,
) {
    places.extend(
        command
            .assignments
            .iter()
            .map(|assignment| (range(assignment.span), ShellSourcePlace::Assignment)),
    );
    if let Some((name, arguments)) = command.words.split_first() {
        places.push((range(name.span), ShellSourcePlace::CommandName));
        places.extend(arguments.iter().enumerate().map(|(index, word)| {
            (
                range(word.span),
                ShellSourcePlace::Argument {
                    command: range(name.span),
                    position: index + 1,
                },
            )
        }));
    }
    collect_redirection_places(&command.redirs, places);
}

fn collect_redirection_places(
    redirections: &[ShellRedirection],
    places: &mut Vec<(Range<usize>, ShellSourcePlace)>,
) {
    for redirection in redirections {
        if let Some(heredoc) = &redirection.heredoc {
            places.push((range(redirection.span), ShellSourcePlace::HereDocument));
            places.push((range(heredoc.body_span), ShellSourcePlace::HereDocument));
        }
        let place = match redirection.kind {
            RedirKind::In | RedirKind::Out | RedirKind::Append | RedirKind::ReadWrite => {
                ShellSourcePlace::RedirectedFile
            }
            RedirKind::HereString => ShellSourcePlace::HereString,
            RedirKind::HereDoc | RedirKind::Dup => continue,
        };
        if let Some(WordTok { span, .. }) = &redirection.target {
            places.push((range(*span), place));
        }
    }
}

fn range(span: ShellSpan) -> Range<usize> {
    span.start as usize..span.end as usize
}
