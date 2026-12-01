//! A common table expression leaves its main write unread when a target
//! may name a CTE rather than the underlying table.

use effinterp_proto::SqlDialect;

use crate::builder::PlanBuilder;

use super::connection_scope::ConnectionScope;
use super::lex::{Lexeme, SqlStatement, SqlTok};
use super::tokens::{keyword, skip_group, skip_word, skip_words, tok, top_level};
use super::{SqlCtx, statement_fragment};

impl SqlCtx<'_> {
    /// A common table expression can hide the table behind a written target.
    /// Analyze writes only where the target does not depend on a CTE name.
    pub(super) fn common_table_expression(
        &self,
        builder: &mut PlanBuilder,
        stmt: &SqlStatement,
        state: &ConnectionScope,
    ) {
        let toks = &stmt.toks;
        self.unsupported_sql(builder, stmt.span, "common table expression");
        for part in with_writes(self.dialect, toks) {
            self.statement(builder, &statement_fragment(part), state);
        }
    }
}

/// The parts of a `WITH name [(columns)] AS (body), … statement` that
/// write: each data-modifying body (Postgres), and the statement the list
/// leads to. That statement is left out when a CTE is among the tables it
/// writes, where the name may stand for the table behind it.
fn with_writes(dialect: SqlDialect, toks: &[Lexeme]) -> Vec<&[Lexeme]> {
    const WRITES: &[&str] = &["INSERT", "UPDATE", "DELETE", "MERGE"];
    let writes = |part: &[Lexeme]| keyword(part, 0).is_some_and(|w| WRITES.contains(&w.as_str()));
    let modifying_bodies = matches!(dialect, SqlDialect::Postgres | SqlDialect::Generic);
    let mut parts = Vec::new();
    let mut names = Vec::new();
    let mut i = skip_word(toks, 1, "RECURSIVE");
    loop {
        match tok(toks, i) {
            Some(SqlTok::Word(name) | SqlTok::Ident(name)) => names.push(name),
            _ => return parts,
        }
        i = skip_group(toks, i + 1);
        if keyword(toks, i).as_deref() != Some("AS") {
            return parts;
        }
        i = skip_words(toks, i + 1, &["NOT", "MATERIALIZED"]);
        let end = skip_group(toks, i);
        if end == i {
            return parts;
        }
        let closed = matches!(tok(toks, end - 1), Some(SqlTok::Punct(')')));
        let body = &toks[i + 1..end - usize::from(closed)];
        if modifying_bodies && writes(body) {
            parts.push(body);
        }
        i = end;
        if !matches!(tok(toks, i), Some(SqlTok::Punct(','))) {
            break;
        }
        i += 1;
    }
    let main = &toks[i..];
    let names_cte = |lexeme: &Lexeme| {
        matches!(
            &lexeme.tok,
            SqlTok::Word(word) | SqlTok::Ident(word)
                if names.iter().any(|name| name.eq_ignore_ascii_case(word))
        )
    };
    if writes(main) && !top_level(main_targets(main)).any(|j| names_cte(&main[j])) {
        parts.push(main);
    }
    parts
}

/// The start of a data-modifying statement up to the clause that ends its
/// list of written tables: `DELETE FROM t` before `USING`, `WHERE` or a
/// second `FROM`, `UPDATE t` before `SET`, `INSERT INTO t` before its rows,
/// `MERGE INTO t` before `USING`. A CTE named after it is a source the
/// statement reads, as a table there would be.
fn main_targets(toks: &[Lexeme]) -> &[Lexeme] {
    const MODIFIERS: &[&str] = &["LOW_PRIORITY", "QUICK", "IGNORE", "TOP", "PERCENT"];
    let ends: &[&str] = match keyword(toks, 0).as_deref() {
        Some("DELETE") => &["USING", "WHERE"],
        Some("UPDATE") => &["SET"],
        Some("INSERT") => &["SELECT", "VALUES", "DEFAULT", "SET", "TABLE", "WITH"],
        _ => &["USING"],
    };
    let mut named = false;
    for i in top_level(toks).skip(1) {
        let word = keyword(toks, i);
        let word = word.as_deref();
        if word.is_some_and(|word| ends.contains(&word)) || word == Some("FROM") && named {
            return &toks[..i];
        }
        named |= matches!(toks[i].tok, SqlTok::Word(_) | SqlTok::Ident(_))
            && word != Some("FROM")
            && !word.is_some_and(|word| MODIFIERS.contains(&word));
    }
    toks
}
