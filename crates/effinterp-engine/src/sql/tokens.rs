//! SQL token navigation works on one lexical reading. Top-level scans
//! skip parenthesized content and keyword matching ignores quoted names.

use super::lex::{Lexeme, SqlTok};

pub(super) fn tok(toks: &[Lexeme], i: usize) -> Option<&SqlTok> {
    toks.get(i).map(|lexeme| &lexeme.tok)
}

/// The uppercased bare word at position `i`.
pub(super) fn keyword(toks: &[Lexeme], i: usize) -> Option<String> {
    match tok(toks, i) {
        Some(SqlTok::Word(w)) => Some(w.to_ascii_uppercase()),
        _ => None,
    }
}

pub(super) fn skip_word(toks: &[Lexeme], i: usize, word: &str) -> usize {
    if keyword(toks, i).as_deref() == Some(word) {
        i + 1
    } else {
        i
    }
}

pub(super) fn skip_words(toks: &[Lexeme], mut i: usize, words: &[&str]) -> usize {
    while keyword(toks, i).is_some_and(|w| words.contains(&w.as_str())) {
        i += 1;
    }
    i
}

/// Skip a parenthesized group opening at `i`; no-op when none opens there.
pub(super) fn skip_group(toks: &[Lexeme], i: usize) -> usize {
    if !matches!(tok(toks, i), Some(SqlTok::Punct('('))) {
        return i;
    }
    let mut depth = 0usize;
    for (j, lexeme) in toks.iter().enumerate().skip(i) {
        match lexeme.tok {
            SqlTok::Punct('(') => depth += 1,
            SqlTok::Punct(')') => {
                depth -= 1;
                if depth == 0 {
                    return j + 1;
                }
            }
            _ => {}
        }
    }
    toks.len()
}

pub(super) enum Literal<'a> {
    Number(u64),
    Bool(bool),
    Text(&'a str),
}

pub(super) fn sql_tok_literal(tok: &SqlTok) -> Option<Literal<'_>> {
    match tok {
        SqlTok::Word(w) if w.bytes().all(|b| b.is_ascii_digit()) => {
            w.parse().ok().map(Literal::Number)
        }
        SqlTok::Word(w) if w.eq_ignore_ascii_case("TRUE") => Some(Literal::Bool(true)),
        SqlTok::Word(w) if w.eq_ignore_ascii_case("FALSE") => Some(Literal::Bool(false)),
        SqlTok::Str(s) => Some(Literal::Text(s)),
        _ => None,
    }
}

/// Indices of the tokens outside parentheses.
pub(super) fn top_level(toks: &[Lexeme]) -> impl Iterator<Item = usize> + '_ {
    let mut depth = 0usize;
    toks.iter().enumerate().filter_map(move |(i, lexeme)| {
        match lexeme.tok {
            SqlTok::Punct('(') => depth += 1,
            SqlTok::Punct(')') => depth = depth.saturating_sub(1),
            _ if depth == 0 => return Some(i),
            _ => {}
        }
        None
    })
}

/// Positions of bare word `word` outside parentheses.
pub(super) fn top_level_positions<'a>(
    toks: &'a [Lexeme],
    word: &'a str,
) -> impl Iterator<Item = usize> + 'a {
    top_level_positions_of(toks, std::slice::from_ref(&word))
        .collect::<Vec<_>>()
        .into_iter()
}

/// Positions of any of `words` as bare words outside parentheses.
pub(super) fn top_level_positions_of<'a>(
    toks: &'a [Lexeme],
    words: &'a [&'a str],
) -> impl Iterator<Item = usize> + 'a {
    top_level(toks).filter(move |&i| {
        matches!(&toks[i].tok, SqlTok::Word(w) if words.iter().any(|k| w.eq_ignore_ascii_case(k)))
    })
}

pub(super) fn top_level_any(toks: &[Lexeme], words: &[&str]) -> bool {
    top_level_positions_of(toks, words).next().is_some()
}

/// Whether `seq` appears as consecutive top-level words.
pub(super) fn top_level_seq(toks: &[Lexeme], seq: &[&str]) -> bool {
    top_level_positions_of(toks, &seq[..1]).any(|i| matches_seq(toks, i, seq).is_some())
}

/// The top-level comma-separated items from `i`.
pub(super) fn top_level_split(toks: &[Lexeme], i: usize) -> Vec<&[Lexeme]> {
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut start = i;
    for (j, lexeme) in toks.iter().enumerate().skip(i) {
        match lexeme.tok {
            SqlTok::Punct('(') => depth += 1,
            SqlTok::Punct(')') => depth = depth.saturating_sub(1),
            SqlTok::Punct(',') if depth == 0 => {
                items.push(&toks[start..j]);
                start = j + 1;
            }
            _ => {}
        }
    }
    if start < toks.len() {
        items.push(&toks[start..]);
    }
    items
}

pub(super) fn skip_if_not_exists(toks: &[Lexeme], i: usize) -> usize {
    matches_seq(toks, i, &["IF", "NOT", "EXISTS"])
        .or_else(|| matches_seq(toks, i, &["IF", "EXISTS"]))
        .unwrap_or(i)
}

pub(super) fn skip_if_exists(toks: &[Lexeme], i: usize) -> usize {
    matches_seq(toks, i, &["IF", "EXISTS"]).unwrap_or(i)
}

pub(super) fn matches_seq(toks: &[Lexeme], i: usize, seq: &[&str]) -> Option<usize> {
    for (k, kw) in seq.iter().enumerate() {
        match tok(toks, i + k) {
            Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case(kw) => {}
            _ => return None,
        }
    }
    Some(i + seq.len())
}
