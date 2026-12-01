//! SQL row selection treats a tautological WHERE as unfiltered only when
//! the literal predicate is true and token gaps hide no operators.

use super::SqlCtx;
use super::lex::{Lexeme, SqlTok};
use super::tokens::{
    Literal, keyword, skip_group, sql_tok_literal, tok, top_level_any, top_level_positions,
};

impl SqlCtx<'_> {
    /// The statement without its top-level WHERE clause when that clause
    /// selects every row: its predicate is one the frontend evaluates to
    /// true without reading data. None when there is no such clause.
    pub(super) fn without_tautology(&self, toks: &[Lexeme]) -> Option<Vec<Lexeme>> {
        let mut wheres = top_level_positions(toks, "WHERE");
        let at = wheres.next()?;
        if wheres.next().is_some() {
            return None;
        }
        // A trailing ORDER BY or LIMIT restricts the rows, so it stays part of
        // the predicate and keeps it a filter.
        let end = top_level_positions(toks, "RETURNING")
            .find(|&i| i > at)
            .unwrap_or(toks.len());
        // The lexer drops operator bytes it does not need (`!`, `-`, `<`,
        // `|`) and comments, so `1 != 1` and `-1 = 1` would lex as `1 = 1`.
        // Only whitespace may separate the predicate's tokens.
        let spaced = toks[at..end].windows(2).all(|pair| {
            self.source
                .get(pair[0].span.end as usize..pair[1].span.start as usize)
                .is_some_and(|gap| gap.bytes().all(|b| b.is_ascii_whitespace()))
        });
        if !spaced || sql_constant_truth(&toks[at + 1..end]) != Some(true) {
            return None;
        }
        Some([&toks[..at], &toks[end..]].concat())
    }
}

/// The value of a predicate built only from literals: numbers, TRUE and
/// FALSE, a literal compared equal to another with `=`, and AND, OR, NOT and
/// parentheses over those. None for anything that reads data or that this
/// evaluation does not establish, so such a predicate stays a filter.
fn sql_constant_truth(toks: &[Lexeme]) -> Option<bool> {
    // These carry AND or arbitrary expressions inside one operand, so
    // splitting at AND or OR would not follow the server's precedence.
    if top_level_any(toks, &["BETWEEN", "CASE", "XOR"]) {
        return None;
    }
    let operands = |word| {
        let mut start = 0;
        let mut parts = Vec::new();
        for at in top_level_positions(toks, word) {
            parts.push(&toks[start..at]);
            start = at + 1;
        }
        parts.push(&toks[start..]);
        parts
    };
    let ors = operands("OR");
    if ors.len() > 1 {
        let values = ors.into_iter().map(sql_constant_truth).collect::<Vec<_>>();
        return if values.contains(&Some(true)) {
            Some(true)
        } else if values.iter().all(|value| *value == Some(false)) {
            Some(false)
        } else {
            None
        };
    }
    let ands = operands("AND");
    if ands.len() > 1 {
        let values = ands.into_iter().map(sql_constant_truth).collect::<Vec<_>>();
        return if values.contains(&Some(false)) {
            Some(false)
        } else if values.iter().all(|value| *value == Some(true)) {
            Some(true)
        } else {
            None
        };
    }
    if keyword(toks, 0).as_deref() == Some("NOT") {
        let rest = &toks[1..];
        // Under MySQL's HIGH_NOT_PRECEDENCE, `NOT a = b` is `(NOT a) = b`;
        // only an operand both readings agree on is negated.
        let single =
            rest.len() == 1 || is_group(rest) || keyword(rest, 0).as_deref() == Some("NOT");
        return if single {
            sql_constant_truth(rest).map(|value| !value)
        } else {
            None
        };
    }
    if is_group(toks) {
        return sql_constant_truth(&toks[1..toks.len() - 1]);
    }
    match toks {
        [value] => match sql_tok_literal(&value.tok)? {
            Literal::Number(n) => Some(n != 0),
            Literal::Bool(b) => Some(b),
            Literal::Text(_) => None,
        },
        [left, equals, right] if equals.tok == SqlTok::Punct('=') => {
            match (sql_tok_literal(&left.tok)?, sql_tok_literal(&right.tok)?) {
                (Literal::Number(a), Literal::Number(b)) => Some(a == b),
                (Literal::Bool(a), Literal::Bool(b)) => Some(a == b),
                // Collations can make different text compare equal, and
                // Oracle reads '' as NULL.
                (Literal::Text(a), Literal::Text(b)) if a == b && !a.is_empty() => Some(true),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether the tokens are one balanced parenthesized group.
fn is_group(toks: &[Lexeme]) -> bool {
    matches!(tok(toks, 0), Some(SqlTok::Punct('(')))
        && matches!(
            toks.last().map(|lexeme| &lexeme.tok),
            Some(SqlTok::Punct(')'))
        )
        && skip_group(toks, 0) == toks.len()
}
