//! Stored program definitions name the routine or the trigger's table.
//! A MySQL definition can also carry the first fragment of a body.

use effinterp_proto::{AttrValue, SqlDialect};

use crate::builder::PlanBuilder;

use super::SqlCtx;
use super::connection_scope::ConnectionScope;
use super::lex::{Lexeme, SqlSpan, SqlStatement, SqlTok, StatementKind};
use super::object_names::{database_scope, read_name};
use super::statement_effects::{SqlEmission, text_attr_value};
use super::tokens::{
    keyword, matches_seq, skip_group, skip_if_not_exists, skip_word, skip_words, tok, top_level,
    top_level_any, top_level_positions,
};

impl SqlCtx<'_> {
    /// A MySQL stored program's first body statement can share the
    /// definition's fragment when semicolons split the rest.
    pub(super) fn analyze_mysql_program_body(
        &self,
        builder: &mut PlanBuilder,
        stmt: &SqlStatement,
        state: &ConnectionScope,
        head: &str,
    ) {
        let toks = &stmt.toks;
        if matches!(head, "CREATE" | "ALTER")
            && matches!(self.dialect, SqlDialect::Mysql | SqlDialect::Generic)
            && let Some(body) = program_body(self.dialect, toks)
        {
            self.unsupported_sql(
                builder,
                stmt.span,
                "stored-program body statements are analyzed as if executed",
            );
            let body = skip_body_begin(&toks[body..]);
            if let (Some(first), Some(last)) = (body.first(), body.last()) {
                let inner = SqlStatement {
                    kind: StatementKind::Sql,
                    span: SqlSpan {
                        start: first.span.start,
                        end: last.span.end,
                    },
                    toks: body.to_vec(),
                };
                self.statement(builder, &inner, state);
            }
        }
    }

    /// `CREATE [modifiers] FUNCTION|PROCEDURE name` and `CREATE TRIGGER name …
    /// ON table`, from `i` past `CREATE [OR REPLACE|ALTER]`: a schema write
    /// on the routine, or on the table the trigger is defined on. A
    /// definition does not run its body. False when the statement defines
    /// neither.
    pub(super) fn create_program(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        i: usize,
        replaces: bool,
        e: &SqlEmission,
    ) -> bool {
        const MODIFIERS: &[&str] = &[
            "AGGREGATE",
            "TEMP",
            "TEMPORARY",
            "SECURE",
            "EXTERNAL",
            "CONSTRAINT",
        ];
        // BigQuery `CREATE TABLE FUNCTION`.
        let i = match self.dialect {
            SqlDialect::BigQuery => skip_word(toks, i, "TABLE"),
            _ => i,
        };
        let Some((kind, at)) = program_kind(toks, i, MODIFIERS) else {
            return false;
        };
        let at = skip_if_not_exists(toks, at);
        let (kind, resource) = match kind.as_str() {
            "TRIGGER" => {
                let Some(on) = top_level_positions(toks, "ON").find(|&on| on > at) else {
                    return false;
                };
                // T-SQL `ON DATABASE` and `ON ALL SERVER` triggers fire on
                // schema changes rather than on a table's rows.
                let resource = match (keyword(toks, on + 1).as_deref(), keyword(toks, on + 2)) {
                    (Some("DATABASE"), _) => {
                        database_scope(e.state.server.clone(), e.state.database.clone())
                    }
                    (Some("ALL"), Some(server)) if server == "SERVER" => {
                        database_scope(e.state.server.clone(), None)
                    }
                    _ => match read_name(self.dialect, toks, on + 1) {
                        Some((name, _)) => self.sql_table_resource(&name, e),
                        None => return false,
                    },
                };
                ("trigger", resource)
            }
            "FUNCTION" | "PROCEDURE" | "PROC" => {
                let Some((name, _)) = read_name(self.dialect, toks, at) else {
                    return false;
                };
                let kind = if kind == "FUNCTION" {
                    "function"
                } else {
                    "procedure"
                };
                (kind, self.sql_table_resource(&name, e))
            }
            // A MySQL event runs its body later, on a schedule.
            _ => return false,
        };
        // MySQL `SONAME` and Postgres `LANGUAGE C` name a native library the
        // server loads, whose code is not read.
        let native = top_level_any(toks, &["SONAME"])
            || top_level_positions(toks, "LANGUAGE").any(|at| {
                matches!(
                    tok(toks, at + 1),
                    Some(SqlTok::Word(name) | SqlTok::Ident(name) | SqlTok::Str(name))
                        if name.eq_ignore_ascii_case("c")
                )
            });
        if native {
            self.unsupported_sql(
                builder,
                e.span,
                "routine loads a native library into the server",
            );
        }
        let mut attrs = vec![("object_kind", text_attr_value(kind))];
        if replaces || matches_seq(toks, 1, &["OR", "ALTER"]).is_some() {
            attrs.push(("replaces_existing", AttrValue::Bool(true)));
        }
        self.emit_sql_effect(builder, e, "database.schema_write", resource, attrs);
        true
    }
}

/// Where a MySQL `CREATE|ALTER [OR REPLACE] [DEFINER = user] [SQL SECURITY
/// x] [AGGREGATE] {PROCEDURE|FUNCTION|TRIGGER|EVENT}` statement's body
/// starts. The kind is accepted only at that position, so a column named
/// `event` or `function` never makes a table definition a program.
fn program_body(dialect: SqlDialect, toks: &[Lexeme]) -> Option<usize> {
    const BODY_START: &[&str] = &[
        "BEGIN", "SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "TRUNCATE", "SET", "REPLACE",
        "CALL", "CREATE", "ALTER", "IF", "WHILE", "LOOP", "REPEAT", "DECLARE", "RETURN", "RENAME",
        "GRANT", "REVOKE", "LOAD", "WITH", "CASE",
    ];
    let i = matches_seq(toks, 1, &["OR", "REPLACE"]).unwrap_or(1);
    let (kind, i) = program_kind(toks, i, &["AGGREGATE"]).filter(|(kind, _)| kind != "PROC")?;
    let i = skip_if_not_exists(toks, i);
    let from = match kind.as_str() {
        "TRIGGER" => {
            let row = top_level_positions(toks, "ROW").find(|&at| at > i)?;
            match keyword(toks, row + 1).as_deref() {
                Some("FOLLOWS" | "PRECEDES") => row + 3,
                _ => row + 1,
            }
        }
        "EVENT" => top_level_positions(toks, "DO").find(|&at| at > i)? + 1,
        _ => {
            let (_, next) = read_name(dialect, toks, i)?;
            skip_group(toks, next)
        }
    };
    top_level(toks)
        .filter(|&at| at >= from)
        .find(|&at| keyword(toks, at).is_some_and(|w| BODY_START.contains(&w.as_str())))
        .or((from < toks.len()).then_some(from))
}

/// The kind of stored program (`PROCEDURE`, `PROC`, `FUNCTION`, `TRIGGER`,
/// `EVENT`) a definition names at `i`, past `[DEFINER = user] [SQL SECURITY
/// x]` and the `modifiers` a dialect puts before it, and the index after it.
fn program_kind(toks: &[Lexeme], mut i: usize, modifiers: &[&str]) -> Option<(String, usize)> {
    const KINDS: &[&str] = &["PROCEDURE", "PROC", "FUNCTION", "TRIGGER", "EVENT"];
    if keyword(toks, i).as_deref() == Some("DEFINER") {
        i += 1;
        if matches!(tok(toks, i), Some(SqlTok::Punct('='))) {
            i += 1;
        }
        // `user`, `'user'@'host'`, `CURRENT_USER[()]`.
        let stop = i + 6;
        while i < stop.min(toks.len())
            && !keyword(toks, i)
                .is_some_and(|w| w == "SQL" || w == "AGGREGATE" || KINDS.contains(&w.as_str()))
        {
            i += 1;
        }
    }
    if matches_seq(toks, i, &["SQL", "SECURITY"]).is_some() {
        i += 3;
    }
    i = skip_words(toks, i, modifiers);
    let kind = keyword(toks, i).filter(|w| KINDS.contains(&w.as_str()))?;
    Some((kind, i + 1))
}

/// A body without its opening `[label:] BEGIN [NOT ATOMIC]`.
fn skip_body_begin(body: &[Lexeme]) -> &[Lexeme] {
    let at = if keyword(body, 1).as_deref() == Some("BEGIN") {
        2
    } else if keyword(body, 0).as_deref() == Some("BEGIN") {
        1
    } else {
        return body;
    };
    let at = matches_seq(body, at, &["NOT", "ATOMIC"]).unwrap_or(at);
    &body[at.min(body.len())..]
}
