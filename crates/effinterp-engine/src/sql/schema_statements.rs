//! SQL schema statements emit effects on the object they name. ALTER TABLE
//! actions can additionally remove partition data or mutate rows.

use effinterp_proto::{AttrValue, ResourceExpr, SqlDialect};

use crate::builder::PlanBuilder;

use super::SqlCtx;
use super::lex::{Lexeme, SqlTok};
use super::object_names::{database_scope, read_name};
use super::statement_effects::{SqlEffectAttrs, SqlEmission, text_attr_value};
use super::tokens::{
    keyword, matches_seq, skip_if_exists, skip_if_not_exists, skip_word, skip_words, tok,
    top_level_any, top_level_positions, top_level_split,
};

impl SqlCtx<'_> {
    /// `CREATE [OR REPLACE] [modifiers] KIND [IF NOT EXISTS] name`, and
    /// ClickHouse `REPLACE TABLE name`.
    pub(super) fn create_sql_object(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        e: &SqlEmission,
    ) {
        let mut i = 1;
        let mut replaces = keyword(toks, 0).as_deref() == Some("REPLACE");
        if keyword(toks, 1).as_deref() == Some("OR") {
            replaces = keyword(toks, 2).as_deref() == Some("REPLACE");
            i = 3;
        }
        let Some((kind, at)) = object_kind(self.dialect, toks, i) else {
            if !self.create_program(builder, toks, i, replaces, e) {
                self.unsupported_sql(builder, e.span, "unsupported CREATE target");
            }
            return;
        };
        let mut attrs = vec![("object_kind", text_attr_value(kind))];
        if replaces {
            attrs.push(("replaces_existing", AttrValue::Bool(true)));
        }
        if kind == "index" {
            // CREATE INDEX ... ON table: the created object is the table's.
            let on = top_level_positions(toks, "ON").next();
            match on.and_then(|at| read_name(self.dialect, toks, skip_word(toks, at + 1, "ONLY"))) {
                Some((name, _)) => self.emit_sql_effect(
                    builder,
                    e,
                    "database.schema_write",
                    self.sql_table_resource(&name, e),
                    attrs,
                ),
                None => {
                    self.unsupported_sql(builder, e.span, "create index without a resolvable table")
                }
            }
            return;
        }
        let mut at = skip_if_not_exists(toks, at);
        // Postgres `CREATE SCHEMA AUTHORIZATION role` names the schema after
        // the role.
        if matches!(kind, "schema") && keyword(toks, at).as_deref() == Some("AUTHORIZATION") {
            at += 1;
        }
        match read_name(self.dialect, toks, at) {
            Some((name, _)) => {
                let resource = self.sql_object_resource(kind, &name, e);
                self.emit_sql_effect(builder, e, "database.schema_write", resource, attrs)
            }
            None => self.unsupported_sql(builder, e.span, "statement target could not be resolved"),
        }
    }

    /// `DROP [TEMPORARY] [modifiers] KIND [IF EXISTS] a, b …` and Postgres
    /// `DROP OWNED BY role`.
    pub(super) fn drop_sql_objects(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        e: &SqlEmission,
    ) {
        if keyword(toks, 1).as_deref() == Some("OWNED")
            && keyword(toks, 2).as_deref() == Some("BY")
            && matches!(self.dialect, SqlDialect::Postgres | SqlDialect::Generic)
        {
            // Every object the role owns in the current database.
            let resource = database_scope(e.state.server.clone(), e.state.database.clone());
            self.emit_sql_effect(
                builder,
                e,
                "database.schema_drop",
                resource,
                vec![("object_kind", text_attr_value("owned_objects"))],
            );
            return;
        }
        let Some((kind, at)) = object_kind(self.dialect, toks, 1) else {
            let target = keyword(toks, skip_words(toks, 1, &["TEMPORARY", "TEMP"]));
            let cascading = matches!(target.as_deref(), Some("TYPE" | "EXTENSION" | "DOMAIN"))
                && top_level_any(toks, &["CASCADE"]);
            let detail = if cascading {
                "cascading drop may remove dependent columns or tables"
            } else {
                "unsupported DROP target"
            };
            self.unsupported_sql(builder, e.span, detail);
            return;
        };
        if kind == "index" {
            // A bare index name has no resolvable table scope here.
            self.unsupported_sql(builder, e.span, "drop index target not a table");
            return;
        }
        // ClickHouse `DROP TABLE IF EMPTY t`.
        let at =
            matches_seq(toks, at, &["IF", "EMPTY"]).unwrap_or_else(|| skip_if_exists(toks, at));
        let (names, _) = self.sql_table_targets(toks, at);
        if names.is_empty() {
            self.unsupported_sql(builder, e.span, "statement target could not be resolved");
        }
        // MySQL `DROP TEMPORARY TABLE` can only drop a temporary table.
        let temporary =
            self.dialect == SqlDialect::Mysql && keyword(toks, 1).as_deref() == Some("TEMPORARY");
        for name in names {
            let resource = self.sql_object_resource(kind, &name, e);
            let mut attrs = vec![("object_kind", text_attr_value(kind))];
            if temporary {
                attrs.push(("temporary", AttrValue::Bool(true)));
            }
            self.emit_sql_effect(builder, e, "database.schema_drop", resource, attrs);
        }
    }

    /// Snowflake and ClickHouse `UNDROP KIND name`: restores the object.
    pub(super) fn undrop_sql_object(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        e: &SqlEmission,
    ) {
        let supported = matches!(
            self.dialect,
            SqlDialect::Snowflake | SqlDialect::ClickHouse | SqlDialect::Generic
        );
        let parsed = object_kind(self.dialect, toks, 1)
            .filter(|_| supported)
            .and_then(|(kind, at)| read_name(self.dialect, toks, at).map(|(name, _)| (kind, name)));
        match parsed {
            Some((kind, name)) => {
                let resource = self.sql_object_resource(kind, &name, e);
                self.emit_sql_effect(
                    builder,
                    e,
                    "database.schema_write",
                    resource,
                    vec![("object_kind", text_attr_value(kind))],
                )
            }
            None => self.unsupported_sql(builder, e.span, "unsupported UNDROP target"),
        }
    }

    pub(super) fn alter_sql_object(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        e: &SqlEmission,
    ) {
        let target = skip_words(toks, 1, &["DYNAMIC", "ICEBERG", "HYBRID", "EXTERNAL"]);
        match keyword(toks, target).as_deref() {
            Some("TABLE") => self.alter_table(builder, toks, target + 1, e),
            Some(kind @ ("SCHEMA" | "DATABASE" | "ACCOUNT")) => {
                let retention = retention(toks);
                if !retention.present {
                    self.unsupported_sql(builder, e.span, "unsupported ALTER target");
                    return;
                }
                let (object_kind, resource) = if kind == "ACCOUNT" {
                    (None, database_scope(e.state.server.clone(), None))
                } else {
                    let kind = if kind == "SCHEMA" {
                        "schema"
                    } else {
                        "database"
                    };
                    let at = skip_if_exists(toks, target + 1);
                    let Some((name, _)) = read_name(self.dialect, toks, at) else {
                        self.unsupported_sql(
                            builder,
                            e.span,
                            "statement target could not be resolved",
                        );
                        return;
                    };
                    (Some(kind), self.sql_object_resource(kind, &name, e))
                };
                let mut attrs = Vec::new();
                if let Some(kind) = object_kind {
                    attrs.push(("object_kind", text_attr_value(kind)));
                }
                self.retention_attrs(builder, e, &retention, kind == "ACCOUNT", &mut attrs);
                self.emit_sql_effect(builder, e, "database.schema_write", resource, attrs);
            }
            _ => self.unsupported_sql(builder, e.span, "unsupported ALTER target"),
        }
    }

    /// `ALTER TABLE [IF EXISTS] [ONLY] t action, action …`: a schema write on
    /// the table, plus the data effects of partition drops and ClickHouse
    /// mutations.
    fn alter_table(&self, builder: &mut PlanBuilder, toks: &[Lexeme], at: usize, e: &SqlEmission) {
        let at = skip_word(toks, skip_if_exists(toks, at), "ONLY");
        let Some((name, next)) = read_name(self.dialect, toks, at) else {
            self.unsupported_sql(builder, e.span, "unsupported ALTER target");
            return;
        };
        let table = self.sql_table_resource(&name, e);
        let mut attrs = vec![("object_kind", text_attr_value("table"))];
        let mut drops_column = false;
        let actions = top_level_split(toks, next);
        let mut prev_verb: Option<String> = None;
        let mut prev_object: Option<String> = None;
        for (k, action) in actions.iter().enumerate() {
            let verb = keyword(action, 0);
            let option = matches!(tok(action, 1), Some(SqlTok::Punct('=')));
            let known = verb.as_deref().is_some_and(|v| ALTER_VERBS.contains(&v));
            if !known {
                let tsql = self.dialect == SqlDialect::TSql;
                match prev_verb.as_deref() {
                    // Lists that continue their action: T-SQL `DROP
                    // CONSTRAINT c, COLUMN d`, `DROP COLUMN a, b` and `ADD a
                    // int, b int`; MySQL `DROP PARTITION p0, p1`.
                    Some("DROP") if tsql && verb.as_deref() == Some("COLUMN") => {
                        drops_column = true
                    }
                    Some("DROP") if tsql || prev_object.as_deref() == Some("PARTITION") => {}
                    Some("ADD") if tsql => {}
                    // A MySQL table option `ENGINE = x`, or a ClickHouse
                    // `UPDATE a = 1, b = 2` assignment.
                    _ if option || action.is_empty() => {}
                    _ => self.unsupported_sql(builder, e.span, "unrecognized ALTER TABLE action"),
                }
                continue;
            }
            prev_verb = verb.clone();
            prev_object = keyword(action, 1);
            match verb.as_deref() {
                Some("DROP") => match drop_action(action) {
                    DropAction::Column => drops_column = true,
                    DropAction::Partition => self.partition_truncate(builder, e, &table),
                    // Detached parts are removed from the table already; the
                    // attribute lets guards treat them as a recovery copy.
                    DropAction::DetachedPartition => self.emit_sql_effect(
                        builder,
                        e,
                        "database.truncate",
                        table.clone(),
                        vec![
                            ("partition", AttrValue::Bool(true)),
                            ("detached", AttrValue::Bool(true)),
                        ],
                    ),
                    DropAction::Other => {}
                    DropAction::Unknown => self.unsupported_sql(
                        builder,
                        e.span,
                        "unrecognized ALTER TABLE DROP action",
                    ),
                },
                // ClickHouse `CLEAR COLUMN` erases the column's data.
                Some("CLEAR") if keyword(action, 1).as_deref() == Some("COLUMN") => {
                    drops_column = true
                }
                // ClickHouse `MODIFY|MATERIALIZE TTL` deletes expired rows;
                // MySQL `DISCARD TABLESPACE` deletes the table's data file.
                Some("MODIFY" | "MATERIALIZE") if keyword(action, 1).as_deref() == Some("TTL") => {
                    self.emit_sql_effect(builder, e, "database.truncate", table.clone(), Vec::new())
                }
                Some("DISCARD") if keyword(action, 1).as_deref() == Some("TABLESPACE") => {
                    self.emit_sql_effect(builder, e, "database.truncate", table.clone(), Vec::new())
                }
                // MySQL `TRUNCATE PARTITION`; ClickHouse `REPLACE PARTITION p
                // FROM t2` overwrites the partition's data.
                Some("TRUNCATE" | "REPLACE")
                    if keyword(action, 1).as_deref() == Some("PARTITION") =>
                {
                    self.partition_truncate(builder, e, &table)
                }
                // ClickHouse mutations, which always carry WHERE; a list of
                // assignments continues into the following items.
                Some(verb @ ("DELETE" | "UPDATE")) => {
                    let filtered = actions[k..]
                        .iter()
                        .enumerate()
                        .take_while(|(n, item)| {
                            *n == 0
                                || !keyword(item, 0)
                                    .is_some_and(|v| ALTER_VERBS.contains(&v.as_str()))
                        })
                        .any(|(_, item)| {
                            top_level_positions(item, "WHERE").next().is_some()
                                && self.without_tautology(item).is_none()
                        });
                    self.emit_sql_effect(
                        builder,
                        e,
                        "database.write",
                        table.clone(),
                        vec![
                            ("action", text_attr_value(&verb.to_ascii_lowercase())),
                            ("filtered", AttrValue::Bool(filtered)),
                        ],
                    );
                }
                _ => {}
            }
        }
        if drops_column {
            attrs.push(("drops_column", AttrValue::Bool(true)));
        }
        let retention = retention(toks);
        if retention.present {
            self.retention_attrs(builder, e, &retention, false, &mut attrs);
        }
        self.emit_sql_effect(builder, e, "database.schema_write", table, attrs);
    }

    fn partition_truncate(&self, builder: &mut PlanBuilder, e: &SqlEmission, table: &ResourceExpr) {
        self.emit_sql_effect(
            builder,
            e,
            "database.truncate",
            table.clone(),
            vec![("partition", AttrValue::Bool(true))],
        );
    }

    fn retention_attrs(
        &self,
        builder: &mut PlanBuilder,
        e: &SqlEmission,
        retention: &Retention,
        account: bool,
        attrs: &mut SqlEffectAttrs,
    ) {
        let scope = if account || retention.minimum {
            "account"
        } else {
            "object"
        };
        attrs.push(("retention_scope", text_attr_value(scope)));
        match retention.days {
            Some(days) => attrs.push(("retention_days", AttrValue::Int(days))),
            None => self.unsupported_sql(
                builder,
                e.span,
                "retention reverts to an inherited value nah cannot observe",
            ),
        }
    }
}

/// Retention settings a Snowflake ALTER changes.
struct Retention {
    present: bool,
    /// The new value, when set to a literal number.
    days: Option<i64>,
    /// `MIN_DATA_RETENTION_TIME_IN_DAYS`, an account-level floor.
    minimum: bool,
}

fn retention(toks: &[Lexeme]) -> Retention {
    let mut out = Retention {
        present: false,
        days: None,
        minimum: false,
    };
    let mut unset = false;
    for i in 0..toks.len() {
        match keyword(toks, i).as_deref() {
            Some("UNSET") => unset = true,
            Some("SET") => unset = false,
            Some(word @ ("DATA_RETENTION_TIME_IN_DAYS" | "MIN_DATA_RETENTION_TIME_IN_DAYS")) => {
                out.present = true;
                out.minimum |= word.starts_with("MIN_");
                if !unset && matches!(tok(toks, i + 1), Some(SqlTok::Punct('='))) {
                    out.days = match tok(toks, i + 2) {
                        Some(SqlTok::Word(n)) => n.parse().ok(),
                        _ => None,
                    };
                }
            }
            _ => {}
        }
    }
    out
}

/// Words that begin an `ALTER TABLE` action across the supported dialects.
/// Only DROP, CLEAR, TRUNCATE, REPLACE, DELETE, and UPDATE remove data; an
/// action outside this list is reported rather than assumed harmless.
const ALTER_VERBS: &[&str] = &[
    "ADD",
    "ALGORITHM",
    "ALTER",
    "ANALYZE",
    "APPLY",
    "ATTACH",
    "AUTO_INCREMENT",
    "CHANGE",
    "CHARACTER",
    "CHARSET",
    "CHECK",
    "CLEAR",
    "CLUSTER",
    "COALESCE",
    "COLLATE",
    "COMMENT",
    "CONVERT",
    "DEFAULT",
    "DELETE",
    "DETACH",
    "DISABLE",
    "DISCARD",
    "DROP",
    "ENABLE",
    "ENGINE",
    "EXCHANGE",
    "FETCH",
    "FORCE",
    "FREEZE",
    "IMPORT",
    "INHERIT",
    "LOCK",
    "MATERIALIZE",
    "MERGE",
    "MODIFY",
    "MOVE",
    "NO",
    "NOCHECK",
    "NOT",
    "OF",
    "OPTIMIZE",
    "ORDER",
    "OWNER",
    "REBUILD",
    "RECLUSTER",
    "REMOVE",
    "RENAME",
    "REORGANIZE",
    "REPAIR",
    "REPLACE",
    "REPLICA",
    "RESET",
    "RESUME",
    "ROW_FORMAT",
    "SET",
    "SPLIT",
    "SUSPEND",
    "SWAP",
    "SWITCH",
    "TRUNCATE",
    "UNFREEZE",
    "UNSET",
    "UPDATE",
    "UPGRADE",
    "VALIDATE",
    "WITH",
];

enum DropAction {
    Column,
    Partition,
    /// A ClickHouse detached partition or part.
    DetachedPartition,
    /// A constraint, index, key, or other metadata.
    Other,
    Unknown,
}

/// Classify one `ALTER TABLE … DROP …` action.
fn drop_action(action: &[Lexeme]) -> DropAction {
    const METADATA: &[&str] = &[
        "CONSTRAINT",
        "INDEX",
        "KEY",
        "PRIMARY",
        "FOREIGN",
        "UNIQUE",
        "CHECK",
        "DEFAULT",
        "CLUSTERING",
        "ROW",
        "SEARCH",
        "ALL",
        "AGGREGATION",
        "PROJECTION",
        "STATISTICS",
        "TTL",
        "PERIOD",
        "SYSTEM",
        "FULLTEXT",
        "SPATIAL",
        "IDENTITY",
        "EXPRESSION",
        "NOT",
        "ATTRIBUTE",
        "MASKING",
        "TAG",
        "COMMENT",
        "TRIGGER",
    ];
    match tok(action, 1) {
        Some(SqlTok::Ident(_)) => DropAction::Column,
        Some(SqlTok::Word(word)) => {
            let word = word.to_ascii_uppercase();
            match word.as_str() {
                "COLUMN" | "IF" => DropAction::Column,
                "PARTITION" | "PART" => DropAction::Partition,
                // ClickHouse detached parts, often the only recovery copy.
                "DETACHED"
                    if matches!(keyword(action, 2).as_deref(), Some("PARTITION" | "PART")) =>
                {
                    DropAction::DetachedPartition
                }
                w if METADATA.contains(&w) => DropAction::Other,
                // `DROP c`, where COLUMN is optional, ends at the column name.
                _ if action.len() == 2
                    || matches!(keyword(action, 2).as_deref(), Some("CASCADE" | "RESTRICT")) =>
                {
                    DropAction::Column
                }
                _ => DropAction::Unknown,
            }
        }
        _ => DropAction::Unknown,
    }
}

/// The object kind at `i` of a CREATE/DROP/UNDROP, after optional modifiers,
/// and the index just past it. `None` when the kind is not one this frontend
/// maps to a data object.
fn object_kind(dialect: SqlDialect, toks: &[Lexeme], i: usize) -> Option<(&'static str, usize)> {
    const MODIFIERS: &[&str] = &[
        "TEMP",
        "TEMPORARY",
        "LOCAL",
        "GLOBAL",
        "TRANSIENT",
        "VOLATILE",
        "UNLOGGED",
        "SECURE",
        "RECURSIVE",
        "UNIQUE",
        "CLUSTERED",
        "NONCLUSTERED",
        "FULLTEXT",
        "SPATIAL",
        "DYNAMIC",
        "HYBRID",
        "ICEBERG",
        "EXTERNAL",
        "FOREIGN",
        "MATERIALIZED",
        "SNAPSHOT",
    ];
    let mut j = i;
    let mut modifiers = Vec::new();
    while let Some(word) = keyword(toks, j).filter(|w| MODIFIERS.contains(&w.as_str())) {
        modifiers.push(word);
        j += 1;
    }
    let has = |m: &str| modifiers.iter().any(|w| w == m);
    let kind = match keyword(toks, j)?.as_str() {
        // BigQuery `TABLE FUNCTION` is a function.
        "TABLE" if keyword(toks, j + 1).as_deref() == Some("FUNCTION") => return None,
        "TABLE" if has("EXTERNAL") || has("FOREIGN") => "external_table",
        "TABLE" if has("SNAPSHOT") => "table_snapshot",
        "TABLE" => "table",
        "VIEW" if has("MATERIALIZED") => "materialized_view",
        "VIEW" => "view",
        "INDEX" => "index",
        "DATABASE" => "database",
        "KEYSPACE" => "keyspace",
        // MySQL SCHEMA is DATABASE; CQL SCHEMA is KEYSPACE.
        "SCHEMA" if dialect == SqlDialect::Mysql => "database",
        "SCHEMA" if dialect == SqlDialect::Cql => "keyspace",
        "SCHEMA" => "schema",
        _ => return None,
    };
    Some((kind, j + 1))
}
