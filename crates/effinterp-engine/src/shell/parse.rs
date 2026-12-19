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
mod zsh_forms;

use crate::shell::lex::{self, Op, Seg, ShellSpan, Tok};

use nesting::resume_skipped;
pub(crate) use shell_items::shell_items_span;
pub(super) use shell_items::{
    CaseLocalePattern, ShellAssignment, ShellGroupKind, ShellItem, ShellRedirection,
    ShellSimpleCommand,
};
pub(crate) use word_syntax::{
    command_name_text, split_shell_assignment, split_subscripted_array_element,
    unquoted_literal_text,
};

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

/// The grammar a buffer is parsed in. zsh adds its alternate forms of
/// complex commands (zshmisc, "Alternate Forms For Complex Commands", with
/// SHORT_LOOPS on as zsh starts): `for x (a b) cmd`, `for x in a b; cmd`,
/// `foreach x (a b) ...; end`, `repeat N cmd`, `while [[ c ]] { ... }` and
/// `if [[ c ]] { ... } elif ... else { ... }`, and a `}` that closes a brace
/// body in any position. Bash rejects those forms.
///
/// Unsupported: zsh's `case WORD { ... }` and `function NAME sublist`
/// forms, a `for` header naming several variables, and the options that
/// turn the forms off (`emulate sh`, `unsetopt shortloops`); they parse as
/// bash does, which leaves a parse error rather than an unseen command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::shell) enum ShellDialect {
    Bash,
    Zsh,
}

struct ShellParser<'a> {
    toks: &'a [Tok],
    pos: usize,
    src_end: u32,
    dialect: ShellDialect,
    /// zsh brace bodies (`{ ... }`) open around the cursor, where a `}`
    /// word ends the command it follows.
    zsh_brace_lists: u32,
    /// A zsh-only form shaped the items: without one, bash's grammar reads
    /// the same items (`parse_unresolved_shell_items`).
    zsh_forms: bool,
    /// Groups already wrapped around this parse. Added to `depth` when the
    /// walk cap is checked, so a resumed interior does not walk past it.
    depth_base: u32,
    // Syntax errors must survive even when a malformed scan consumes a function call.
    errors: Vec<ShellItem>,
}

/// Recover shell items from lexer tokens in bash's grammar, preserving
/// regions analysis could not parse.
pub(super) fn parse_shell_items(toks: &[Tok], src_end: u32) -> Vec<ShellItem> {
    parse_shell_items_in(toks, src_end, ShellDialect::Bash)
}

/// [`parse_shell_items`] in the grammar of `dialect`.
pub(super) fn parse_shell_items_in(
    toks: &[Tok],
    src_end: u32,
    dialect: ShellDialect,
) -> Vec<ShellItem> {
    parse_dialect_reading(toks, src_end, dialect).0
}

/// The items a shell that may be bash or zsh runs (an unresolved runtime
/// shell), and whether they hold both readings. Where zsh's alternate forms
/// read the buffer differently, the readings are arms of one alternative,
/// the zsh reading first; otherwise bash's items alone.
pub(super) fn parse_unresolved_shell_items(toks: &[Tok], src_end: u32) -> (Vec<ShellItem>, bool) {
    let bash = parse_shell_items(toks, src_end);
    let (zsh, zsh_forms) = parse_dialect_reading(toks, src_end, ShellDialect::Zsh);
    if !zsh_forms {
        return (bash, false);
    }
    let readings = ShellItem::Alternatives {
        group: 0,
        end: src_end,
        arms: vec![zsh, bash],
        case_patterns: Vec::new(),
    };
    (vec![readings], true)
}

/// The grammar one parse reads in, and what it found: whether a zsh-only
/// form shaped its items.
struct ParseReading {
    dialect: ShellDialect,
    zsh_forms: bool,
}

/// The items in `dialect`'s grammar, and whether a zsh-only form shaped them.
fn parse_dialect_reading(
    toks: &[Tok],
    src_end: u32,
    dialect: ShellDialect,
) -> (Vec<ShellItem>, bool) {
    let mut reading = ParseReading {
        dialect,
        zsh_forms: false,
    };
    let mut items = parse_limited(toks, src_end, 0, &mut reading);
    // One walk resumes every group the stack bound skipped. Restarting from
    // the root after each group made a script of many deep groups quadratic
    // in the number of groups.
    resume_skipped(&mut items, 0, toks, src_end, &mut reading);
    (items, reading.zsh_forms)
}

fn parse_limited(
    toks: &[Tok],
    src_end: u32,
    depth_base: u32,
    reading: &mut ParseReading,
) -> Vec<ShellItem> {
    let mut p = ShellParser {
        toks,
        pos: 0,
        src_end,
        dialect: reading.dialect,
        zsh_brace_lists: 0,
        zsh_forms: false,
        depth_base,
        errors: Vec::new(),
    };
    let (mut items, _) = p.parse_command_list(&[], false, 0);
    items.append(&mut p.errors);
    reading.zsh_forms |= p.zsh_forms;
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
    parse_source_in(source, ShellDialect::Bash)
}

#[cfg(test)]
fn parse_source_in(source: &str, dialect: ShellDialect) -> Vec<ShellItem> {
    let output = super::lex::lex(source);
    assert!(output.error.is_none(), "{:?}", output.error);
    parse_shell_items_in(&output.toks, source.len() as u32, dialect)
}
