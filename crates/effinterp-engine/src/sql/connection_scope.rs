//! SQL connection scopes after `USE` or a client reconnect. The previous
//! scope is still possible when the switch fails and the client continues.

use effinterp_proto::SqlDialect;

use super::lex::{Lexeme, SqlStatement, StatementKind};
use super::object_names::{Name, read_name};
use super::tokens::keyword;
use super::{MAX_SCOPES, SqlCtx};

/// One connection scope a statement may run in. `USE` and psql `\c` add
/// scopes rather than replace them: the server may reject the switch (an
/// unknown database) while the client keeps executing, so later statements
/// run in either.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct ConnectionScope {
    pub(super) server: Option<String>,
    pub(super) database: Option<String>,
}

impl SqlCtx<'_> {
    /// Add the scope a statement switches to for the statements after it.
    pub(super) fn advance_connection_scopes(
        &self,
        stmt: &SqlStatement,
        scopes: &mut Vec<ConnectionScope>,
    ) {
        let (database, server) = match &stmt.kind {
            StatementKind::Client(command) => match client_connection(self.dialect, command) {
                Some(switch) => switch,
                None => return,
            },
            StatementKind::Sql => {
                if keyword(&stmt.toks, 0).as_deref() != Some("USE") {
                    return;
                }
                match self.use_database_target(&stmt.toks) {
                    Some(database) => (database, None),
                    None => return,
                }
            }
        };
        for state in scopes.clone() {
            let mut next = ConnectionScope {
                server: server.clone().or(state.server),
                database: database.clone(),
            };
            // Past a bound, further switches fold into an unnamed database.
            if scopes.len() >= MAX_SCOPES {
                next.database = None;
            }
            if !scopes.contains(&next) {
                scopes.push(next);
            }
        }
    }

    /// The database a `USE` statement selects: `Some(None)` when it selects
    /// one whose name is not established, `None` when the statement leaves
    /// the database as it was (Snowflake `USE ROLE`, a dialect without USE).
    pub(super) fn use_database_target(&self, toks: &[Lexeme]) -> Option<Option<String>> {
        if matches!(
            self.dialect,
            SqlDialect::Postgres | SqlDialect::Sqlite | SqlDialect::BigQuery
        ) {
            return None;
        }
        let mut i = 1;
        match keyword(toks, 1).as_deref() {
            Some("ROLE" | "WAREHOUSE" | "SECONDARY") => return None,
            Some("DATABASE") => i = 2,
            Some("SCHEMA") => {
                // `USE SCHEMA db.schema` also selects db.
                return match read_name(self.dialect, toks, 2) {
                    Some((Name::Parts(parts), _)) if parts.len() >= 2 => {
                        Some(Some(parts[parts.len() - 2].clone()))
                    }
                    Some((Name::Parts(_), _)) => None,
                    _ => Some(None),
                };
            }
            _ => {}
        }
        Some(match read_name(self.dialect, toks, i) {
            // Snowflake's bare `USE db.schema` selects db, like `USE SCHEMA`.
            Some((Name::Parts(parts), _))
                if self.dialect == SqlDialect::Snowflake && i == 1 && parts.len() >= 2 =>
            {
                Some(parts[parts.len() - 2].clone())
            }
            Some((Name::Parts(parts), _)) => parts.last().cloned(),
            _ => None,
        })
    }
}

/// The database a client command connects to, with the server when it names
/// one: psql `\c db [user] [host]`, mysql `use db`, `\u db`, `connect db
/// host`. `Some((None, _))` when it connects to a database whose name is not
/// established. `None` for any other command.
pub(super) fn client_connection(
    dialect: SqlDialect,
    command: &str,
) -> Option<(Option<String>, Option<String>)> {
    let mut words = command.split_whitespace();
    let verb = words.next()?.trim_end_matches(';').to_ascii_lowercase();
    let rest = command.trim_start()[verb.len()..].trim_start();
    // mysql `use `a b``: a backticked name runs to its closing backtick.
    if dialect == SqlDialect::Mysql
        && let Some(quoted) = rest.strip_prefix('`')
    {
        let database = quoted.split_once('`').map(|(name, _)| name.to_string());
        return matches!(verb.as_str(), "use" | "\\u" | "connect" | "\\r")
            .then_some((database, None));
    }
    let args: Vec<&str> = words.map(|w| w.trim_end_matches(';')).collect();
    let plain = |arg: &str| {
        !arg.is_empty()
            && arg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    };
    let (database, server) = match (dialect, verb.as_str()) {
        (SqlDialect::Postgres, "\\c" | "\\connect") => (args.first(), args.get(2)),
        (SqlDialect::Mysql, "use" | "\\u") => (args.first(), None),
        (SqlDialect::Mysql, "connect" | "\\r") => (args.first(), args.get(1)),
        _ => return None,
    };
    let database = database.copied().filter(|arg| plain(arg) && *arg != "-");
    let server = server.filter(|arg| plain(arg));
    Some((database.map(str::to_string), server.map(|s| s.to_string())))
}
