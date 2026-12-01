//! The row a constant query prints: `SELECT 'text', 42 AS answer`, with no
//! table, function or expression, prints exactly its literals. A client that
//! sends query output to a command (sqlite3 `.once |CMD`, psql `\o |CMD`)
//! hands that command these bytes as its input.

use effinterp_proto::SqlDialect;

use super::lex::{self, SqlTok, StatementKind};
use super::tokens::keyword;

/// One column of a constant query's single row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConstantColumn {
    /// The name the query gives the column (`AS name`), as the server folds
    /// it: lower case unless quoted. `None` for an unnamed literal.
    pub(crate) name: Option<String>,
    /// The literal's text as the server returns it.
    pub(crate) value: String,
    /// Whether the literal is a number, which aligned output right-aligns.
    pub(crate) number: bool,
}

/// One statement of SQL source and the row it prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrintedStatement {
    /// `Some` for a constant query; `None` for any other statement, whose
    /// output is unknown.
    pub(crate) row: Option<Vec<ConstantColumn>>,
    /// The statement's bytes in the source, from its first token to its
    /// last, without the `;` that ends it.
    pub(crate) span: std::ops::Range<usize>,
}

/// Each statement of `source` in order, with the row it prints. When the
/// dialect's lexical readings split the source differently, the output of
/// the whole source is unknown: one statement spanning it all.
pub(crate) fn constant_select_rows(source: &str, dialect: SqlDialect) -> Vec<PrintedStatement> {
    let readings = lex::readings(dialect)
        .iter()
        .map(|lexing| lex::lex(source, lexing))
        .collect::<Vec<_>>();
    let statements = |reading: &Vec<lex::SqlStatement>| {
        reading
            .iter()
            .map(|statement| PrintedStatement {
                row: constant_row(source, statement),
                span: statement.span.start as usize..statement.span.end as usize,
            })
            .collect::<Vec<_>>()
    };
    let first = statements(&readings[0]);
    if readings[1..]
        .iter()
        .any(|reading| statements(reading) != first)
    {
        return vec![PrintedStatement {
            row: None,
            span: 0..source.len(),
        }];
    }
    first
}

/// `SELECT item [, item]...`, where each item is a single-quoted string
/// without backslashes or a plain integer, optionally named.
fn constant_row(source: &str, statement: &lex::SqlStatement) -> Option<Vec<ConstantColumn>> {
    if statement.kind != StatementKind::Sql || keyword(&statement.toks, 0)? != "SELECT" {
        return None;
    }
    let mut columns = Vec::new();
    let mut toks = &statement.toks[1..];
    loop {
        let (value, number) = match &toks.first()?.tok {
            // Only `'…'` reads the same with or without backslash escapes
            // once it holds no backslash.
            SqlTok::Str(text)
                if source.as_bytes()[toks[0].span.start as usize] == b'\''
                    && !text.contains('\\') =>
            {
                (text.clone(), false)
            }
            SqlTok::Word(word)
                if word.bytes().all(|b| b.is_ascii_digit())
                    && (word == "0" || !word.starts_with('0')) =>
            {
                (word.clone(), true)
            }
            _ => return None,
        };
        toks = &toks[1..];
        if keyword(toks, 0).as_deref() == Some("AS") {
            toks = &toks[1..];
        }
        // A name is the one word before the next column or the end; any
        // other word continues the query past its select list (`FROM t`).
        let name = match toks.first().map(|lexeme| &lexeme.tok) {
            Some(SqlTok::Ident(name)) => Some(name.clone()),
            Some(SqlTok::Word(name))
                if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !name.as_bytes()[0].is_ascii_digit() =>
            {
                Some(name.to_ascii_lowercase())
            }
            _ => None,
        };
        if name.is_some() {
            toks = &toks[1..];
        }
        columns.push(ConstantColumn {
            name,
            value,
            number,
        });
        match toks.first().map(|lexeme| &lexeme.tok) {
            None => return Some(columns),
            Some(SqlTok::Punct(',')) => toks = &toks[1..],
            Some(_) => return None,
        }
    }
}
