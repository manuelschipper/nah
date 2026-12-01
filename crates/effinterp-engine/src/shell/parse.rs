//! Shell parser: token stream to a tree of pipelines, command groups, and
//! typed unsupported regions. The command list dispatches to each construct.

mod arithmetic_command;
mod case_command;
mod command_list;
mod compound_pipeline;
mod double_bracket_condition;
mod function_body;
mod header_expansion;
#[cfg(test)]
mod heredoc_tests;
mod if_command;
mod loop_command;
mod nesting;
mod pipeline;
mod shell_items;
mod simple_command;
mod skipped_construct;
mod word_syntax;

use crate::shell::lex::{self, Op, Seg, ShellSpan, Tok};

use nesting::resume_skipped;
pub(crate) use shell_items::shell_items_span;
pub(super) use shell_items::{
    CaseLocalePattern, ShellAssignment, ShellGroupKind, ShellItem, ShellRedirection,
    ShellSimpleCommand,
};
pub(crate) use word_syntax::{command_name_text, split_shell_assignment, unquoted_literal_text};

/// The most literal patterns of one `case` arm walked one at a time with the
/// subject variable narrowed to each (`ShellItem::CaseMatch`).
const MAX_NARROWED_CASE_PATTERNS: usize = 8;

/// Bound on one parser stack. Deeper groups are parsed again from the top,
/// up to [`NEST_WALK_CAP`], instead of being skipped as if they were empty.
const MAX_NEST: u32 = 128;
/// Groups the walker can visit. Past this the remainder is a nesting-limit
/// refusal: the plan is incomplete and `--fail-closed` blocks, rather than
/// the unread interior being treated as absent. 140 nested subshells still
/// parse. A control-flow nest can still reach the walker's own frame bound;
/// that stop is the same refusal.
const NEST_WALK_CAP: u32 = 160;

/// A Bash syntax error in the first input unit, before it can run any of
/// the command text. The recovery parser's errors are broader evidence: it
/// accepts some malformed forms and rejects some forms Bash can parse.
pub fn bash_initial_syntax_error(source: &str) -> Option<u32> {
    // The recovery lexer does not recognize Bash's legacy arithmetic form.
    if source.contains('\0') || source.contains("$[") {
        return None;
    }
    let lexed = lex::lex(source);
    let first = lexed
        .toks
        .iter()
        .position(|tok| !matches!(tok, Tok::Op(Op::Newline, _)))
        .unwrap_or(lexed.toks.len());
    let mut tokens = &lexed.toks[first..];
    loop {
        let words = tokens
            .iter()
            .take_while(|tok| matches!(tok, Tok::Word(_)))
            .count();
        if !plain_bash_command_words(&tokens[..words]) {
            return None;
        }
        match tokens.get(words) {
            // A semicolon can separate simple commands within the first
            // input unit. A newline can let the preceding commands run.
            Some(Tok::Op(Op::Semi, _)) if words > 0 => tokens = &tokens[words + 1..],
            // At least one argument excludes a function definition; horizontal
            // whitespace excludes an extended glob or an array assignment.
            Some(Tok::Op(Op::LParen, span)) if words >= 2 => {
                let before = source.as_bytes().get(span.start as usize - 1)?;
                return matches!(before, b' ' | b'\t').then_some(span.start);
            }
            Some(Tok::Op(Op::RParen, span)) => return Some(span.start),
            None => {
                let (message, offset) = lexed.error?;
                let previous_end = lexed.toks.last().map_or(0, tok_end);
                return unclosed_literal_quote(source, previous_end, &message, offset)
                    .then_some(offset);
            }
            _ => return None,
        }
    }
}

fn plain_bash_command_words(words: &[Tok]) -> bool {
    let [Tok::Word(head), ..] = words else {
        return words.is_empty();
    };
    let Some(name) = command_name_text(head) else {
        return false;
    };
    name.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_./+-".contains(&byte))
        && !matches!(
            name.as_str(),
            "case"
                | "coproc"
                | "do"
                | "done"
                | "elif"
                | "else"
                | "esac"
                | "fi"
                | "for"
                | "function"
                | "if"
                | "in"
                | "select"
                | "then"
                | "time"
                | "until"
                | "while"
        ) && words.iter().all(|tok| {
        // Extended globs are kept as unquoted literals by the recovery
        // lexer, which can stop early at a quoted or escaped parenthesis.
        matches!(tok, Tok::Word(word) if word.segs.iter().all(|seg| {
            matches!(seg, Seg::Literal { text, quoted } if *quoted || !text.contains(['(', ')']))
        }))
    })
}

fn unclosed_literal_quote(source: &str, previous_end: u32, message: &str, offset: u32) -> bool {
    // The failed word is missing from the token list. Prove the quote starts
    // in plain text, outside any expansion or escape the lexer could misread.
    let Some(prefix) = source.get(previous_end as usize..offset as usize) else {
        return false;
    };
    if !prefix
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b" \t_./=+-".contains(&byte))
    {
        return false;
    }
    let quote = &source[offset as usize..];
    match message {
        "unterminated single quote" => quote
            .strip_prefix('\'')
            .is_some_and(|body| !body.contains('\'')),
        "unterminated double quote" => quote
            .strip_prefix('"')
            .is_some_and(|body| !body.contains(['"', '$', '`'])),
        _ => false,
    }
}

struct ShellParser<'a> {
    toks: &'a [Tok],
    pos: usize,
    src_end: u32,
    /// Groups already wrapped around this parse. Added to `depth` when the
    /// walk cap is checked, so a resumed interior does not walk past it.
    depth_base: u32,
    // Syntax errors must survive even when a malformed scan consumes a function call.
    errors: Vec<ShellItem>,
}

/// Recover shell items from lexer tokens, preserving regions analysis could not parse.
pub(super) fn parse_shell_items(toks: &[Tok], src_end: u32) -> Vec<ShellItem> {
    let mut items = parse_limited(toks, src_end, 0);
    // One walk resumes every group the stack bound skipped. Restarting from
    // the root after each group made a script of many deep groups quadratic
    // in the number of groups.
    resume_skipped(&mut items, 0, toks, src_end);
    items
}

fn parse_limited(toks: &[Tok], src_end: u32, depth_base: u32) -> Vec<ShellItem> {
    let mut p = ShellParser {
        toks,
        pos: 0,
        src_end,
        depth_base,
        errors: Vec::new(),
    };
    let (mut items, _) = p.parse_command_list(&[], false, 0);
    items.append(&mut p.errors);
    items
}

impl<'a> ShellParser<'a> {
    fn peek(&self) -> Option<&'a Tok> {
        self.toks.get(self.pos)
    }

    /// End of the last token consumed, for closing a construct's span.
    fn prev_end(&self) -> u32 {
        self.toks[..self.pos]
            .last()
            .map(tok_end)
            .unwrap_or(self.src_end)
    }
}

fn tok_end(tok: &Tok) -> u32 {
    tok_span(tok).end
}

fn tok_span(tok: &Tok) -> ShellSpan {
    match tok {
        Tok::Word(word) => word.span,
        Tok::Op(_, span) | Tok::Redir { span, .. } => *span,
    }
}

#[cfg(test)]
fn parse_source(source: &str) -> Vec<ShellItem> {
    let output = super::lex::lex(source);
    assert!(output.error.is_none(), "{:?}", output.error);
    parse_shell_items(&output.toks, source.len() as u32)
}
