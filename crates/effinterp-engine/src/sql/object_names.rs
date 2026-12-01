//! SQL object names take missing qualifiers from the connection scope.
//! A placeholder in any part leaves the identity unresolved.

use effinterp_proto::{ResourceExpr, ResourceIdentity, SqlDialect};

use crate::value::unresolved_resource;

use super::SqlCtx;
use super::connection_scope::ConnectionScope;
use super::lex::{Lexeme, SqlTok};
use super::statement_effects::SqlEmission;
use super::tokens::{keyword, skip_group, skip_word, tok, top_level_positions_of};

/// A statement's object name: dotted parts, or unresolved when any part is
/// a client variable or placeholder the server receives substituted.
#[derive(Debug, Clone)]
pub(super) enum Name {
    Parts(Vec<String>),
    Unresolved,
}

impl SqlCtx<'_> {
    /// Comma-separated table references at `i`, each with an optional alias,
    /// and the index just past the list.
    pub(super) fn sql_table_targets(&self, toks: &[Lexeme], i: usize) -> (Vec<Name>, usize) {
        let mut names = Vec::new();
        let mut j = i;
        while let Some((name, next)) = read_name(self.dialect, toks, j) {
            names.push(name);
            j = skip_alias(toks, next);
            if matches!(tok(toks, j), Some(SqlTok::Punct(','))) {
                j += 1;
            } else {
                break;
            }
        }
        (names, j)
    }

    /// Alias → table name for every top-level `FROM`/`USING`/`JOIN` table
    /// reference, so `DELETE a FROM users a` targets `users`.
    pub(super) fn sql_table_aliases(&self, toks: &[Lexeme]) -> Vec<(String, Name)> {
        let mut aliases = Vec::new();
        for at in top_level_positions_of(toks, &["FROM", "USING", "JOIN"]) {
            let mut j = at + 1;
            while let Some((name, next)) = read_name(self.dialect, toks, j) {
                let alias_at = skip_word(toks, next, "AS");
                if let Some(SqlTok::Word(alias) | SqlTok::Ident(alias)) = tok(toks, alias_at)
                    && !is_clause_word(alias)
                {
                    aliases.push((alias.clone(), name.clone()));
                }
                j = skip_alias(toks, next);
                if matches!(tok(toks, j), Some(SqlTok::Punct(','))) {
                    j += 1;
                } else {
                    break;
                }
            }
        }
        aliases
    }

    /// The resource for an object of `kind` named `name`.
    pub(super) fn sql_object_resource(
        &self,
        kind: &str,
        name: &Name,
        e: &SqlEmission,
    ) -> ResourceExpr {
        match kind {
            "database" | "keyspace" => self.sql_database_resource(name, e),
            "schema" => {
                let Name::Parts(parts) = name else {
                    return unresolved_resource("db");
                };
                // `db.schema` names its database; otherwise the connection's.
                let database = match parts.as_slice() {
                    [.., database, _] => non_empty(database),
                    _ => e.state.database.clone(),
                };
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::DatabaseSchema {
                        server: e.state.server.clone(),
                        database,
                        schema: parts.last().cloned(),
                    },
                }
            }
            _ => self.sql_table_resource(name, e),
        }
    }

    pub(super) fn sql_database_resource(&self, name: &Name, e: &SqlEmission) -> ResourceExpr {
        match name {
            Name::Parts(parts) => ResourceExpr::Concrete {
                identity: ResourceIdentity::DatabaseSchema {
                    server: e.state.server.clone(),
                    database: parts.last().cloned(),
                    schema: None,
                },
            },
            Name::Unresolved => unresolved_resource("db"),
        }
    }

    pub(super) fn sql_table_resource(&self, name: &Name, e: &SqlEmission) -> ResourceExpr {
        match name {
            Name::Parts(parts) => ResourceExpr::Concrete {
                identity: self.qualify(parts, e.state),
            },
            Name::Unresolved => unresolved_resource("db"),
        }
    }

    /// Build a table identity from dotted name parts plus connection scope.
    fn qualify(&self, parts: &[String], state: &ConnectionScope) -> ResourceIdentity {
        let mut server = state.server.clone();
        let conn_db = state.database.clone();
        let (database, schema, table) = match parts {
            [table] => (conn_db, None, table.clone()),
            [a, b] => {
                // MySQL, ClickHouse, and CQL two-part names are database.table
                // (a keyspace is CQL's database); elsewhere schema.table.
                if matches!(
                    self.dialect,
                    SqlDialect::Mysql | SqlDialect::ClickHouse | SqlDialect::Cql
                ) {
                    (non_empty(a), None, b.clone())
                } else {
                    (conn_db, non_empty(a), b.clone())
                }
            }
            [a, b, c] => (non_empty(a), non_empty(b), c.clone()),
            // T-SQL four-part names start with a linked server.
            many => {
                let n = many.len();
                if self.dialect == SqlDialect::TSql && n == 4 {
                    server = non_empty(&many[0]);
                }
                (
                    non_empty(&many[n - 3]),
                    non_empty(&many[n - 2]),
                    many[n - 1].clone(),
                )
            }
        };
        ResourceIdentity::DatabaseTable {
            server,
            database,
            schema,
            table,
        }
    }
}

/// A server- or database-wide scope; unresolved when neither is known.
pub(super) fn database_scope(server: Option<String>, database: Option<String>) -> ResourceExpr {
    if server.is_none() && database.is_none() {
        return unresolved_resource("db");
    }
    ResourceExpr::Concrete {
        identity: ResourceIdentity::DatabaseSchema {
            server,
            database,
            schema: None,
        },
    }
}

/// An empty part (T-SQL `db..table`) leaves that scope unnamed.
fn non_empty(part: &str) -> Option<String> {
    (!part.is_empty()).then(|| part.to_string())
}

/// Read a (possibly dotted, quoted, or parameterized) object name at `i`,
/// returning it and the index just past it. Snowflake `IDENTIFIER('t')`
/// names its argument; a placeholder anywhere in the name, or glued to a
/// part, leaves the name unresolved.
pub(super) fn read_name(dialect: SqlDialect, toks: &[Lexeme], i: usize) -> Option<(Name, usize)> {
    let mut parts: Vec<String> = Vec::new();
    let mut unresolved = false;
    let mut j = i;
    loop {
        match tok(toks, j) {
            Some(SqlTok::Word(w))
                if w.eq_ignore_ascii_case("IDENTIFIER")
                    && matches!(tok(toks, j + 1), Some(SqlTok::Punct('('))) =>
            {
                let end = skip_group(toks, j + 1);
                match &toks[j + 2..end.saturating_sub(1).max(j + 2)] {
                    // Quoted parts (`'"a.b"'`) may contain dots; not split.
                    [
                        Lexeme {
                            tok: SqlTok::Str(s),
                            ..
                        },
                    ] if !s.contains('"') => parts.extend(s.split('.').map(str::to_string)),
                    _ => unresolved = true,
                }
                j = end;
            }
            Some(SqlTok::Word(w)) if !is_keyword(w) => {
                parts.push(w.clone());
                j += 1;
            }
            Some(SqlTok::Ident(s)) => {
                // A BigQuery backtick path quotes every part at once.
                if dialect == SqlDialect::BigQuery {
                    parts.extend(s.split('.').map(str::to_string));
                } else {
                    parts.push(s.clone());
                }
                j += 1;
            }
            Some(SqlTok::Param) => {
                unresolved = true;
                j += 1;
            }
            _ => return None,
        }
        // `prefix_:var` or `&{db}_raw` glue a placeholder into one name.
        while j < toks.len()
            && toks[j].span.start == toks[j - 1].span.end
            && matches!(
                toks[j].tok,
                SqlTok::Word(_) | SqlTok::Ident(_) | SqlTok::Param
            )
        {
            unresolved = true;
            j += 1;
        }
        if !matches!(tok(toks, j), Some(SqlTok::Punct('.'))) {
            break;
        }
        j += 1;
        // T-SQL `db..table` leaves the schema unnamed.
        while matches!(tok(toks, j), Some(SqlTok::Punct('.'))) {
            parts.push(String::new());
            j += 1;
        }
    }
    // Postgres `t *` includes descendant tables; MySQL `t.*` in a delete list.
    if matches!(tok(toks, j), Some(SqlTok::Punct('*'))) {
        j += 1;
    }
    let name = if unresolved || parts.is_empty() {
        Name::Unresolved
    } else {
        Name::Parts(parts)
    };
    Some((name, j))
}

pub(super) fn resolve_alias(name: Name, aliases: &[(String, Name)]) -> Name {
    match &name {
        Name::Parts(parts) if parts.len() == 1 => aliases
            .iter()
            .find(|(alias, _)| alias.eq_ignore_ascii_case(&parts[0]))
            .map(|(_, table)| table.clone())
            .unwrap_or(name),
        _ => name,
    }
}

/// Skip an optional `[AS] alias` after a table reference.
pub(super) fn skip_alias(toks: &[Lexeme], i: usize) -> usize {
    if keyword(toks, i).as_deref() == Some("AS") {
        return i + 2;
    }
    match tok(toks, i) {
        Some(SqlTok::Word(w)) if !is_clause_word(w) => i + 1,
        Some(SqlTok::Ident(_)) => i + 1,
        _ => i,
    }
}

/// Keywords that must not be mistaken for a table name when scanning.
fn is_keyword(w: &str) -> bool {
    const KW: &[&str] = &[
        "SELECT",
        "FROM",
        "WHERE",
        "JOIN",
        "INNER",
        "LEFT",
        "RIGHT",
        "FULL",
        "OUTER",
        "CROSS",
        "ON",
        "GROUP",
        "ORDER",
        "BY",
        "HAVING",
        "LIMIT",
        "OFFSET",
        "UNION",
        "SET",
        "VALUES",
        "INTO",
        "AS",
        "AND",
        "OR",
        "NOT",
        "NULL",
        "USING",
        "TABLE",
        "INDEX",
        "VIEW",
        "SCHEMA",
        "DATABASE",
        "IF",
        "EXISTS",
        "TO",
        "WITH",
        "RETURNING",
    ];
    KW.contains(&w.to_ascii_uppercase().as_str())
}

/// Words that end a table reference rather than alias it.
fn is_clause_word(w: &str) -> bool {
    const CLAUSE: &[&str] = &[
        "OUTPUT",
        "PARTITION",
        "OPTION",
        "TOP",
        "CASCADE",
        "RESTRICT",
        "PURGE",
        "SYNC",
        "NATURAL",
        "LATERAL",
        "SAMPLE",
        "FINAL",
        "PREWHERE",
        "QUALIFY",
        "WINDOW",
        "FETCH",
        "FOR",
        "ALTER",
        "RENAME",
        "ADD",
        "DROP",
        "MODIFY",
        "TRUNCATE",
        "DELETE",
        "UPDATE",
        "SWAP",
        "CLUSTER",
        "RESTART",
        "CONTINUE",
    ];
    is_keyword(w) || CLAUSE.contains(&w.to_ascii_uppercase().as_str())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::super::lex::{lex, readings};
    use super::*;

    fn resolve(dialect: SqlDialect, name_at: &str) -> ResourceIdentity {
        let ctx = SqlCtx {
            dialect,
            source: name_at,
            scope: None,
            emitted: RefCell::default(),
            routines: RefCell::default(),
        };
        let stmts = lex(name_at, &readings(dialect)[0]);
        let (name, _) = read_name(dialect, &stmts[0].toks, 0).unwrap();
        let Name::Parts(parts) = name else { panic!() };
        ctx.qualify(
            &parts,
            &ConnectionScope {
                server: None,
                database: None,
            },
        )
    }

    #[test]
    fn mysql_two_part_is_database_table() {
        match resolve(SqlDialect::Mysql, "app.users") {
            ResourceIdentity::DatabaseTable {
                database,
                schema,
                table,
                ..
            } => {
                assert_eq!(database.as_deref(), Some("app"));
                assert_eq!(schema, None);
                assert_eq!(table, "users");
            }
            _ => panic!(),
        }
    }
}
