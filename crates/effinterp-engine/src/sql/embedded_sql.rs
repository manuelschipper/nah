//! Embedded SQL inherits the carrying statement's provenance. PL/pgSQL
//! bodies contribute statements without following their control flow.

use std::cell::RefCell;
use std::collections::HashSet;

use crate::builder::PlanBuilder;

use super::SqlCtx;
use super::connection_scope::ConnectionScope;
use super::lex::{self, Lexeme, SqlSpan, SqlStatement, SqlTok, StatementKind};
use super::named_statements::prepared_statements::SqlParameterBindings;
use super::tokens::{keyword, tok, top_level, top_level_positions, top_level_positions_of};

impl SqlCtx<'_> {
    /// Postgres `DO [LANGUAGE lang] 'code'`, an anonymous block the server
    /// runs at once. A PL/pgSQL body is read statement by statement, each
    /// as if it ran; its control flow is not followed, which the boundary
    /// records.
    pub(super) fn do_block(
        &self,
        builder: &mut PlanBuilder,
        stmt: &SqlStatement,
        state: &ConnectionScope,
    ) {
        let toks = &stmt.toks;
        let language = top_level_positions(toks, "LANGUAGE")
            .next()
            .map(|at| at + 1);
        let plpgsql = language.is_none_or(|at| {
            matches!(
                tok(toks, at),
                Some(SqlTok::Word(name) | SqlTok::Ident(name) | SqlTok::Str(name))
                    if name.eq_ignore_ascii_case("plpgsql")
            )
        });
        let code = toks
            .iter()
            .enumerate()
            .find_map(|(i, lexeme)| match &lexeme.tok {
                SqlTok::Str(code) if language != Some(i) => Some(code),
                _ => None,
            });
        let Some(code) = code.filter(|_| plpgsql) else {
            self.unsupported_sql(builder, stmt.span, "unsupported statement `DO`");
            return;
        };
        self.unsupported_sql(
            builder,
            stmt.span,
            "DO block statements are analyzed as if executed",
        );
        self.analyze_embedded_sql(builder, code, stmt.span, state, true, None);
    }

    /// Analyze SQL text a statement carries (a DO block's body, the string a
    /// PL/pgSQL `EXECUTE` runs) under every lexical reading, attributing
    /// what it does to `span`, the carrying statement.
    pub(super) fn analyze_embedded_sql(
        &self,
        builder: &mut PlanBuilder,
        source: &str,
        span: SqlSpan,
        state: &ConnectionScope,
        plpgsql: bool,
        bindings: Option<&SqlParameterBindings>,
    ) {
        let inner = SqlCtx {
            dialect: self.dialect,
            source,
            scope: self.scope,
            emitted: RefCell::new(self.emitted.take()),
            routines: RefCell::new(self.routines.take()),
        };
        let mut analyzed = HashSet::new();
        for lexing in lex::readings(self.dialect) {
            for mut stmt in lex::lex(source, &lexing) {
                if let Some(bindings) = bindings {
                    inner.bind_sql_parameters(builder, span, &mut stmt.toks, bindings);
                }
                if plpgsql && stmt.kind == StatementKind::Sql {
                    // `PERFORM f()` and `x := f()` run no SQL statement of
                    // their own but still call.
                    inner.follow_routine_calls(builder, &stmt.toks, span, state);
                }
                let toks = if plpgsql {
                    plpgsql_statement_sql(&stmt.toks)
                } else {
                    Some(&stmt.toks[..])
                };
                let Some(toks) = toks.filter(|_| stmt.kind == StatementKind::Sql) else {
                    continue;
                };
                if !analyzed.insert(toks.to_vec()) {
                    continue;
                }
                if plpgsql && keyword(toks, 0).as_deref() == Some("EXECUTE") {
                    match plpgsql_execute_sql(toks) {
                        Some(sql) => {
                            inner.analyze_embedded_sql(builder, &sql, span, state, false, None)
                        }
                        None => inner.unsupported_sql(
                            builder,
                            span,
                            "EXECUTE of a statement built at run time",
                        ),
                    }
                    continue;
                }
                let stmt = SqlStatement {
                    kind: StatementKind::Sql,
                    span,
                    toks: toks.to_vec(),
                };
                inner.statement(builder, &stmt, state);
            }
        }
        self.emitted.replace(inner.emitted.into_inner());
        self.routines.replace(inner.routines.into_inner());
    }
}

/// The SQL statement one PL/pgSQL statement runs: its text from a statement
/// keyword that starts it or follows a block or branch opener (`BEGIN DROP
/// …`, `IF … THEN DELETE …`). None for PL/pgSQL's own statements.
fn plpgsql_statement_sql(toks: &[Lexeme]) -> Option<&[Lexeme]> {
    const OPENERS: &[&str] = &["BEGIN", "THEN", "ELSE", "LOOP"];
    const HEADS: &[&str] = &[
        "INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE", "DROP", "CREATE", "ALTER", "COPY",
        "EXECUTE", "WITH",
    ];
    let is =
        |i: usize, words: &[&str]| keyword(toks, i).is_some_and(|w| words.contains(&w.as_str()));
    top_level(toks)
        .find(|&i| is(i, HEADS) && (i == 0 || is(i - 1, OPENERS)))
        .map(|i| &toks[i..])
}

/// The SQL a PL/pgSQL `EXECUTE` statement runs, with `?` for each part
/// computed at run time: a string literal concatenated with expressions, or
/// `format('…%I…', …)`. None when no literal text starts the command.
fn plpgsql_execute_sql(toks: &[Lexeme]) -> Option<String> {
    let end = top_level_positions_of(toks, &["INTO", "USING"])
        .next()
        .unwrap_or(toks.len());
    let command = &toks[1..end];
    if keyword(command, 0).as_deref() == Some("FORMAT")
        && let Some(SqlTok::Str(format)) = tok(command, 2)
    {
        // `%s`, `%I`, `%L`, with an optional `n$` position and width.
        let mut sql = String::new();
        let mut rest = format.as_str();
        while let Some(at) = rest.find('%') {
            sql.push_str(&rest[..at]);
            rest = &rest[at + 1..];
            if let Some(after) = rest.strip_prefix('%') {
                sql.push('%');
                rest = after;
                continue;
            }
            let spec = rest
                .find(|c: char| !(c.is_ascii_digit() || matches!(c, '$' | '-' | '*')))
                .unwrap_or(rest.len());
            sql.push('?');
            rest = rest[spec..].get(1..).unwrap_or_default();
        }
        sql.push_str(rest);
        return Some(sql);
    }
    if !matches!(tok(command, 0), Some(SqlTok::Str(_))) {
        return None;
    }
    let mut sql = String::new();
    let mut computed = false;
    for i in top_level(command) {
        match &command[i].tok {
            SqlTok::Str(text) => {
                sql.push_str(text);
                computed = false;
            }
            _ if !computed => {
                // A word the literal leaves unfinished is part of the name
                // the expression completes.
                let word = sql
                    .trim_end_matches(|c: char| c.is_alphanumeric() || c == '_')
                    .len();
                sql.truncate(word);
                sql.push('?');
                computed = true;
            }
            _ => {}
        }
    }
    Some(sql)
}
