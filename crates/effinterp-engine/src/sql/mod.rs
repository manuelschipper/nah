//! Embedded SQL frontend. Interprets a bounded DML/DDL subset reached through
//! a modeled database client (`psql -c`, `mysql -e`, ...). Each statement
//! becomes one or more `database.*` effects over typed table/schema
//! identities; anything outside the subset is a typed boundary with honest
//! partial coverage, never a silently empty plan.
//!
//! Statements are recognized by keywords at fixed positions, never by a
//! keyword found anywhere in the text. Effects carry attributes a policy can
//! match without re-reading SQL:
//!
//! - `object_kind` on `schema_drop` and `schema_write`: `database`, `schema`,
//!   `keyspace`, `table`, `materialized_view`, `view`, `external_table`,
//!   `table_snapshot`, `index`, `owned_objects`; on `schema_write` also
//!   `function` and `procedure` (the resource names the routine) and
//!   `trigger` (the resource is the table it is defined on).
//! - `action` on `write`: `insert`, `update`, `delete`, `merge`, `upsert`,
//!   `overwrite`.
//! - `filtered` on DELETE and UPDATE writes: `true` when a top-level `WHERE`
//!   restricts the rows, `false` only when the statement syntactically has no
//!   row restriction at all, absent when neither is established.
//! - `replaces_existing: true` on `CREATE OR REPLACE` and ClickHouse
//!   `REPLACE TABLE`; `drops_column: true` on `ALTER TABLE … DROP COLUMN`;
//!   `partition: true` on a truncate of partitions only.
//! - `detached: true` with `partition: true` on a ClickHouse
//!   `DROP DETACHED PARTITION|PART` truncate.
//! - `retention_days` and `retention_scope` (`object` or `account`) on a
//!   Snowflake `DATA_RETENTION_TIME_IN_DAYS` change.

mod common_table_expressions;
mod connection_scope;
mod constant_select;
mod copy_files;
mod data_statements;
mod effect_free_statements;
mod embedded_sql;
mod lex;
mod named_statements;
mod object_names;
mod row_selection;
mod schema_statements;
mod statement_effects;
mod stored_programs;
mod tokens;

use std::cell::RefCell;
use std::collections::HashSet;

use effinterp_proto::{
    CoverageLevel, Domain, ProvenanceKind, ProvenanceRef, SqlConnection, SqlDialect,
};

use crate::builder::PlanBuilder;
use crate::nest::Nest;

use connection_scope::{ConnectionScope, client_connection};
pub(crate) use constant_select::{ConstantColumn, PrintedStatement, constant_select_rows};
use effect_free_statements::{explain_runs, prints_values};
use lex::{Lexeme, SqlSpan, SqlStatement, SqlTok, StatementKind};
pub(crate) use named_statements::Routine;
use object_names::{Name, read_name};
use statement_effects::SqlEmission;
use tokens::{keyword, skip_group, skip_word, skip_words, tok, top_level_positions, top_level_seq};

const DB_DOMAIN: &str = "database";

/// The most connection scopes tracked through `USE` switches.
const MAX_SCOPES: usize = 8;

/// Detail prefix of the boundary recorded when the dialect's lexical
/// readings split the source into different statements.
const LEXING_AMBIGUOUS: &str = "sql-lexing-ambiguous";

/// Analyze embedded SQL into `database.*` (and, for COPY, `filesystem.*`)
/// effects. `scope` is the nested-invocation node that introduced this SQL.
pub(crate) fn analyze_sql(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    dialect: SqlDialect,
    connection: &SqlConnection,
    scope: Option<ProvenanceRef>,
    _depth: u64,
) {
    // A database client carries the routines its earlier input defined.
    let carried = nest.sql_routines.take();
    let carries = carried.is_some();
    let ctx = SqlCtx {
        dialect,
        source,
        scope,
        emitted: RefCell::default(),
        routines: RefCell::new(carried.unwrap_or_default()),
    };
    // Coverage starts full and is degraded by any unsupported statement.
    builder.declare_coverage(Domain::new(DB_DOMAIN), CoverageLevel::Full);

    let readings: Vec<Vec<SqlStatement>> = lex::readings(dialect)
        .iter()
        .map(|lexing| lex::lex(source, lexing))
        .collect();
    // Readings that split the source into different statements disagree on
    // what runs. Readings that only tokenize a statement differently (MySQL
    // `"a"` as a string or, under ANSI_QUOTES, an identifier) contribute
    // their effects to the union without making the split ambiguous.
    let split = |reading: &Vec<SqlStatement>| {
        reading
            .iter()
            .map(|stmt| (stmt.kind.clone(), stmt.span))
            .collect::<Vec<_>>()
    };
    let ambiguous = readings
        .iter()
        .any(|reading| split(reading) != split(&readings[0]));
    // Every reading is analyzed; a statement one reading shares with another
    // under the same connection state is analyzed once, and an effect or
    // boundary two readings both produce is recorded once.
    let mut analyzed = HashSet::new();
    'readings: for statements in &readings {
        let mut scopes = vec![ConnectionScope {
            server: connection.server.clone(),
            database: connection.database.clone(),
        }];
        for stmt in statements {
            if nest.budget.timed_out() {
                builder.note_deadline();
                break 'readings;
            }
            for state in &scopes {
                if analyzed.insert((stmt.clone(), state.clone())) {
                    ctx.statement(builder, stmt, state);
                }
            }
            ctx.advance_connection_scopes(stmt, &mut scopes);
        }
    }
    if ambiguous {
        let span = SqlSpan {
            start: 0,
            end: source.len() as u32,
        };
        ctx.unsupported_sql(
            builder,
            span,
            &format!(
                "{LEXING_AMBIGUOUS}: server settings Nah cannot observe change how this SQL \
                 splits into statements; every reading was analyzed"
            ),
        );
    }
    if carries {
        nest.sql_routines.replace(Some(ctx.routines.into_inner()));
    }
}

struct SqlCtx<'a> {
    dialect: SqlDialect,
    /// The analyzed text, which token spans index.
    source: &'a str,
    scope: Option<ProvenanceRef>,
    /// Effects and boundaries already recorded across readings.
    emitted: RefCell<HashSet<String>>,
    /// Postgres routines defined, statements prepared and MySQL user
    /// variables given a literal so far, by this input or an earlier one of
    /// the same client run, for the calls and `EXECUTE`s after them. One is
    /// absent while its own body is read.
    routines: RefCell<Vec<Routine>>,
}

impl SqlCtx<'_> {
    fn statement(&self, builder: &mut PlanBuilder, stmt: &SqlStatement, state: &ConnectionScope) {
        if let StatementKind::Client(command) = &stmt.kind {
            if client_connection(self.dialect, command).is_none() {
                self.unsupported_sql(builder, stmt.span, &format!("client command `{command}`"));
            }
            return;
        }
        let toks = &stmt.toks;
        let Some(head) = keyword(toks, 0) else {
            self.unsupported_sql(builder, stmt.span, "empty or unrecognized statement");
            return;
        };

        if self.dialect == SqlDialect::Postgres && head == "EXPLAIN" && explain_runs(toks) {
            // `EXPLAIN ANALYZE` runs the statement it explains.
            let at = match tok(toks, 1) {
                Some(SqlTok::Punct('(')) => skip_group(toks, 1),
                _ => skip_words(toks, 1, &["ANALYZE", "VERBOSE"]),
            };
            let explained = SqlStatement {
                kind: StatementKind::Sql,
                span: stmt.span,
                toks: toks[at..].to_vec(),
            };
            return self.statement(builder, &explained, state);
        }

        let followed = self.track_postgres_routines(builder, stmt, state);
        if self.prepared_statement(builder, stmt, state) {
            return;
        }
        // Postgres `CREATE TABLE t AS EXECUTE p` fills the table by running
        // the prepared statement.
        if head == "CREATE"
            && !top_level_seq(toks, &["WITH", "NO", "DATA"])
            && let Some(at) = top_level_positions(toks, "AS")
                .find(|&at| keyword(toks, at + 1).as_deref() == Some("EXECUTE"))
        {
            self.prepared_statement(builder, &statement_fragment(&toks[at + 1..]), state);
        }
        if head == "SET" {
            self.track_mysql_user_variables(toks);
        }

        if head == "WITH" {
            self.common_table_expression(builder, stmt, state);
            return;
        }
        if head == "DO" && self.dialect == SqlDialect::Postgres {
            self.do_block(builder, stmt, state);
            return;
        }

        let span_node = self.span_node(builder, stmt.span);
        let model_node = builder.node(
            ProvenanceKind::ModelApplication {
                model: "sql/dml@v0".to_string(),
            },
            &[span_node],
        );
        let e = SqlEmission {
            span: stmt.span,
            span_node,
            model_node,
            state,
        };

        self.analyze_mysql_program_body(builder, stmt, state, &head);

        match head.as_str() {
            "SELECT" => self.select_sql_rows(builder, toks, &e),
            // T-SQL `UPDATE STATISTICS t` refreshes optimizer statistics.
            "UPDATE"
                if self.dialect == SqlDialect::TSql
                    && keyword(toks, 1).as_deref() == Some("STATISTICS") =>
            {
                self.unsupported_sql(
                    builder,
                    stmt.span,
                    "unsupported statement `UPDATE STATISTICS`",
                )
            }
            "INSERT" => self.insert_sql_rows(builder, toks, &e),
            "REPLACE" if keyword(toks, 1).as_deref() == Some("TABLE") => {
                self.create_sql_object(builder, toks, &e)
            }
            "REPLACE" | "UPSERT" => {
                let at = skip_word(toks, 1, "INTO");
                self.write_sql_targets(builder, toks, at, "upsert", &e);
            }
            "UPDATE" => self.update_sql_rows(builder, toks, &e),
            "DELETE" => self.delete_sql_rows(builder, toks, &e),
            "MERGE" => {
                let at = skip_word(toks, 1, "INTO");
                self.write_sql_targets(builder, toks, at, "merge", &e);
            }
            "TRUNCATE" => self.truncate_sql_data(builder, toks, &e),
            "CREATE" => self.create_sql_object(builder, toks, &e),
            "DROP" => self.drop_sql_objects(builder, toks, &e),
            "UNDROP" => self.undrop_sql_object(builder, toks, &e),
            "ALTER" => self.alter_sql_object(builder, toks, &e),
            "COPY" => self.copy_sql_file(builder, toks, &e),
            // Handled by `advance_connection_scopes`; selecting a database touches no data.
            "USE" if self.use_database_target(toks).is_some() => {}
            "SET" if self.session_set(toks) => {}
            "PRINT" if self.dialect == SqlDialect::TSql && prints_values(toks) => {}
            "EXPLAIN" if self.explain_plans(toks) => {}
            // The procedure's body was read where the call was followed;
            // one this run did not define is not known here.
            "CALL"
                if matches!(
                    read_name(self.dialect, toks, 1),
                    Some((Name::Parts(parts), _))
                        if parts.last().is_some_and(|name| followed.contains(name))
                ) => {}
            _ => self.unsupported_sql(
                builder,
                stmt.span,
                &format!("unsupported statement `{head}`"),
            ),
        }
    }
}

/// A statement made of `toks`, a non-empty part of a longer statement.
fn statement_fragment(toks: &[Lexeme]) -> SqlStatement {
    SqlStatement {
        kind: StatementKind::Sql,
        span: SqlSpan {
            start: toks[0].span.start,
            end: toks[toks.len() - 1].span.end,
        },
        toks: toks.to_vec(),
    }
}
