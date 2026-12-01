//! SQL data statements emit effects for named table targets. A write's
//! `filtered` attribute is absent when its row restriction is unknown.

use effinterp_proto::{AttrValue, SqlDialect};

use crate::builder::PlanBuilder;

use super::SqlCtx;
use super::lex::{Lexeme, SqlTok};
use super::object_names::{read_name, resolve_alias, skip_alias};
use super::statement_effects::{SqlEmission, text_attr_value};
use super::tokens::{
    keyword, skip_group, skip_if_exists, skip_word, skip_words, tok, top_level_any,
    top_level_positions, top_level_seq,
};

impl SqlCtx<'_> {
    /// SELECT: read every table after a FROM or JOIN keyword.
    pub(super) fn select_sql_rows(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        e: &SqlEmission,
    ) {
        let mut emitted = false;
        let mut i = 0;
        while i < toks.len() {
            if matches!(keyword(toks, i).as_deref(), Some("FROM" | "JOIN"))
                && let Some((name, next)) = read_name(self.dialect, toks, i + 1)
            {
                self.emit_sql_effect(
                    builder,
                    e,
                    "database.read",
                    self.sql_table_resource(&name, e),
                    Vec::new(),
                );
                emitted = true;
                // A FROM list may continue with `, table`.
                i = next;
                while matches!(tok(toks, i), Some(SqlTok::Punct(','))) {
                    let Some((name, next)) = read_name(self.dialect, toks, i + 1) else {
                        break;
                    };
                    self.emit_sql_effect(
                        builder,
                        e,
                        "database.read",
                        self.sql_table_resource(&name, e),
                        Vec::new(),
                    );
                    i = next;
                }
                continue;
            }
            i += 1;
        }
        if !emitted && !literal_projection(toks) {
            // A SELECT without a resolvable FROM (a call, a subquery) reads
            // nothing we can name; report it rather than stay silent.
            self.unsupported_sql(builder, e.span, "select without a resolvable table");
        }
    }

    /// One `database.write` with `action` per comma-separated target at `at`.
    pub(super) fn write_sql_targets(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        at: usize,
        action: &str,
        e: &SqlEmission,
    ) {
        let (names, _) = self.sql_table_targets(toks, at);
        if names.is_empty() {
            self.unsupported_sql(builder, e.span, "statement target could not be resolved");
        }
        for name in names {
            self.emit_sql_effect(
                builder,
                e,
                "database.write",
                self.sql_table_resource(&name, e),
                vec![("action", text_attr_value(action))],
            );
        }
    }

    /// `INSERT [modifiers] [OVERWRITE] [INTO] [TABLE] t`, and Snowflake's
    /// multi-table `INSERT [OVERWRITE] {ALL|FIRST} INTO a … INTO b …`.
    pub(super) fn insert_sql_rows(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        e: &SqlEmission,
    ) {
        let mut i = skip_words(
            toks,
            1,
            &["LOW_PRIORITY", "DELAYED", "HIGH_PRIORITY", "IGNORE"],
        );
        let mut upsert = false;
        // SQLite `INSERT OR {REPLACE|IGNORE|ABORT|FAIL|ROLLBACK}`.
        if keyword(toks, i).as_deref() == Some("OR") {
            upsert = keyword(toks, i + 1).as_deref() == Some("REPLACE");
            i += 2;
        }
        let overwrite = keyword(toks, i).as_deref() == Some("OVERWRITE");
        if overwrite {
            i += 1;
        }
        upsert |= top_level_seq(toks, &["ON", "DUPLICATE"])
            || (top_level_seq(toks, &["ON", "CONFLICT"]) && top_level_seq(toks, &["DO", "UPDATE"]));
        let action = if overwrite {
            "overwrite"
        } else if upsert {
            "upsert"
        } else {
            "insert"
        };
        if matches!(keyword(toks, i).as_deref(), Some("ALL" | "FIRST")) {
            let mut emitted = false;
            for at in top_level_positions(toks, "INTO") {
                let (names, _) = self.sql_table_targets(toks, at + 1);
                for name in names.into_iter().take(1) {
                    emitted = true;
                    self.emit_sql_effect(
                        builder,
                        e,
                        "database.write",
                        self.sql_table_resource(&name, e),
                        vec![("action", text_attr_value(action))],
                    );
                }
            }
            if !emitted {
                self.unsupported_sql(builder, e.span, "statement target could not be resolved");
            }
            return;
        }
        let i = skip_word(toks, skip_word(toks, i, "INTO"), "TABLE");
        match read_name(self.dialect, toks, i) {
            Some((name, _)) => self.emit_sql_effect(
                builder,
                e,
                "database.write",
                self.sql_table_resource(&name, e),
                vec![("action", text_attr_value(action))],
            ),
            None => self.unsupported_sql(builder, e.span, "statement target could not be resolved"),
        }
    }

    /// `UPDATE [modifiers] t [alias] [, u] SET … [FROM …] [WHERE …]`.
    pub(super) fn update_sql_rows(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        e: &SqlEmission,
    ) {
        let unfiltered;
        let toks = match self.without_tautology(toks) {
            Some(stripped) => {
                unfiltered = stripped;
                &unfiltered[..]
            }
            None => toks,
        };
        let mut i = skip_words(toks, 1, &["LOW_PRIORITY", "IGNORE", "ONLY"]);
        if keyword(toks, i).as_deref() == Some("TOP") {
            i = skip_group(toks, i + 1);
            i = skip_word(toks, i, "PERCENT");
        }
        let (names, _) = self.sql_table_targets(toks, i);
        if names.is_empty() {
            self.unsupported_sql(builder, e.span, "statement target could not be resolved");
            return;
        }
        let absorbed = self.tsql_absorbed(toks, "UPDATE");
        if absorbed {
            self.unsupported_sql(
                builder,
                e.span,
                "update row selection could not be established",
            );
        }
        let filtered = if absorbed {
            None
        } else if top_level_positions(toks, "WHERE").next().is_some() {
            Some(true)
        } else if top_level_any(
            toks,
            &[
                "LIMIT",
                "TOP",
                "ORDER",
                "JOIN",
                "ON",
                "CURRENT",
                "OPTION",
                "PARTITION",
            ],
        ) {
            None
        } else {
            Some(false)
        };
        let aliases = self.sql_table_aliases(toks);
        for name in names {
            let name = resolve_alias(name, &aliases);
            let mut attrs = vec![("action", text_attr_value("update"))];
            if let Some(filtered) = filtered {
                attrs.push(("filtered", AttrValue::Bool(filtered)));
            }
            self.emit_sql_effect(
                builder,
                e,
                "database.write",
                self.sql_table_resource(&name, e),
                attrs,
            );
        }
    }

    /// DELETE in its dialect forms: `DELETE [FROM] t [alias] [USING …]`,
    /// MySQL's `DELETE t1, t2 FROM …` and `DELETE FROM t1, t2 USING …`, T-SQL's
    /// `DELETE [TOP (n)] [FROM] t [FROM …]`, and CQL's `DELETE cols FROM t`.
    pub(super) fn delete_sql_rows(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        e: &SqlEmission,
    ) {
        let unfiltered;
        let toks = match self.without_tautology(toks) {
            Some(stripped) => {
                unfiltered = stripped;
                &unfiltered[..]
            }
            None => toks,
        };
        let mut i = skip_words(toks, 1, &["LOW_PRIORITY", "QUICK", "IGNORE"]);
        let mut restricted = false;
        if keyword(toks, i).as_deref() == Some("TOP") {
            restricted = true;
            i = skip_word(toks, skip_group(toks, i + 1), "PERCENT");
        }
        let from = top_level_positions(toks, "FROM").find(|&at| at >= i);
        let (names, rest) = if keyword(toks, i).as_deref() == Some("FROM") {
            self.sql_table_targets(toks, skip_word(toks, i + 1, "ONLY"))
        } else if let Some(from) = from {
            if self.dialect == SqlDialect::Cql {
                // The list before FROM names columns, not tables.
                self.sql_table_targets(toks, from + 1)
            } else {
                let (names, _) = self.sql_table_targets(toks, i);
                (names, from)
            }
        } else {
            self.sql_table_targets(toks, i)
        };
        if names.is_empty() {
            self.unsupported_sql(builder, e.span, "statement target could not be resolved");
            return;
        }
        let filtered = if self.tsql_absorbed(toks, "DELETE") {
            None
        } else if top_level_positions(toks, "WHERE").next().is_some() {
            Some(true)
        } else if !restricted && plain_delete_tail(self.dialect, toks, rest) {
            Some(false)
        } else {
            None
        };
        if filtered.is_none() {
            self.unsupported_sql(
                builder,
                e.span,
                "delete row selection could not be established",
            );
        }
        let aliases = self.sql_table_aliases(toks);
        for name in names {
            let name = resolve_alias(name, &aliases);
            let mut attrs = vec![("action", text_attr_value("delete"))];
            if let Some(filtered) = filtered {
                attrs.push(("filtered", AttrValue::Bool(filtered)));
            }
            self.emit_sql_effect(
                builder,
                e,
                "database.write",
                self.sql_table_resource(&name, e),
                attrs,
            );
        }
    }

    /// Whether a T-SQL DELETE or UPDATE still holds a word that starts another
    /// statement, so a WHERE after it may belong to that statement. The
    /// lexer splits those; this catches a split it could not make.
    fn tsql_absorbed(&self, toks: &[Lexeme], verb: &str) -> bool {
        const FOREIGN: &[&str] = &[
            "SELECT",
            "PRINT",
            "DECLARE",
            "IF",
            "WHILE",
            "BEGIN",
            "RETURN",
            "RAISERROR",
            "THROW",
        ];
        self.dialect == SqlDialect::TSql
            && (top_level_any(toks, FOREIGN) || (verb == "DELETE" && top_level_any(toks, &["SET"])))
    }

    /// `TRUNCATE [TABLE] [IF EXISTS] [ONLY] a, b …`, and ClickHouse's
    /// `TRUNCATE DATABASE db` / `TRUNCATE ALL TABLES FROM db`.
    pub(super) fn truncate_sql_data(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        e: &SqlEmission,
    ) {
        let database_at = match (keyword(toks, 1).as_deref(), keyword(toks, 2).as_deref()) {
            (Some("DATABASE"), _) => Some(skip_if_exists(toks, 2)),
            (Some("ALL"), Some("TABLES")) => {
                Some(skip_if_exists(toks, skip_words(toks, 3, &["FROM", "IN"])))
            }
            _ => None,
        };
        if let Some(at) = database_at {
            match read_name(self.dialect, toks, at) {
                Some((name, _)) => {
                    let resource = self.sql_database_resource(&name, e);
                    self.emit_sql_effect(builder, e, "database.truncate", resource, Vec::new())
                }
                None => {
                    self.unsupported_sql(builder, e.span, "statement target could not be resolved")
                }
            }
            return;
        }
        let i = skip_word(
            toks,
            skip_if_exists(toks, skip_word(toks, 1, "TABLE")),
            "ONLY",
        );
        let (names, _) = self.sql_table_targets(toks, i);
        if names.is_empty() {
            self.unsupported_sql(builder, e.span, "statement target could not be resolved");
            return;
        }
        // T-SQL `WITH (PARTITIONS (…))` and Hive `PARTITION (…)`.
        let partition = top_level_any(toks, &["PARTITION"])
            || toks
                .iter()
                .any(|t| matches!(&t.tok, SqlTok::Word(w) if w.eq_ignore_ascii_case("PARTITIONS")));
        if top_level_any(toks, &["CASCADE"]) {
            self.unsupported_sql(
                builder,
                e.span,
                "CASCADE may also truncate tables that reference the named ones",
            );
        }
        for name in names {
            let attrs = if partition {
                vec![("partition", AttrValue::Bool(true))]
            } else {
                Vec::new()
            };
            self.emit_sql_effect(
                builder,
                e,
                "database.truncate",
                self.sql_table_resource(&name, e),
                attrs,
            );
        }
    }
}

/// Whether the tokens from `i` of a DELETE, after its targets, restrict no
/// rows: only a `USING`/`FROM` list of table references and a trailing
/// `RETURNING`/`OUTPUT` list may follow.
fn plain_delete_tail(dialect: SqlDialect, toks: &[Lexeme], mut i: usize) -> bool {
    loop {
        match keyword(toks, i).as_deref() {
            None if i >= toks.len() => return true,
            Some("RETURNING" | "OUTPUT") => return true,
            Some("USING" | "FROM") => {
                let mut j = i + 1;
                loop {
                    let next = if matches!(tok(toks, j), Some(SqlTok::Punct('('))) {
                        skip_group(toks, j)
                    } else {
                        match read_name(dialect, toks, j) {
                            Some((_, next)) => next,
                            None => return false,
                        }
                    };
                    j = skip_alias(toks, next);
                    if matches!(tok(toks, j), Some(SqlTok::Punct(','))) {
                        j += 1;
                    } else {
                        break;
                    }
                }
                i = j;
            }
            _ => return false,
        }
    }
}

/// Whether a SELECT that names no table only projects literals: numbers,
/// strings, `NULL` and booleans under operators, each with an optional
/// alias. Such a statement reads and writes nothing. A call, a variable, a
/// placeholder, `INTO` or any other word leaves that unestablished.
fn literal_projection(toks: &[Lexeme]) -> bool {
    const WORDS: &[&str] = &[
        "SELECT", "DISTINCT", "ALL", "AS", "NULL", "TRUE", "FALSE", "AND", "OR", "NOT", "IS",
        "UNION",
    ];
    let calls = |i: usize| matches!(tok(toks, i + 1), Some(SqlTok::Punct('(')));
    toks.iter()
        .enumerate()
        .all(|(i, lexeme)| match &lexeme.tok {
            SqlTok::Str(_) | SqlTok::Punct(_) => true,
            // A quoted name is a column no table supplies, unless it is called.
            SqlTok::Ident(_) => !calls(i),
            SqlTok::Param => false,
            SqlTok::Word(word) => {
                word.starts_with(|c: char| c.is_ascii_digit())
                    || WORDS.contains(&word.to_ascii_uppercase().as_str())
                    || i > 0 && keyword(toks, i - 1).as_deref() == Some("AS") && !calls(i)
            }
        })
}
