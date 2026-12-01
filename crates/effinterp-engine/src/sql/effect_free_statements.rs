//! SQL statements that only plan, change session state, or print values
//! leave coverage full only where their form rules out other effects.

use effinterp_proto::SqlDialect;

use super::SqlCtx;
use super::lex::{Lexeme, SqlTok};
use super::tokens::{keyword, matches_seq, skip_group, sql_tok_literal, tok, top_level_split};

impl SqlCtx<'_> {
    /// Whether a `SET` only changes a setting or variable of the session,
    /// which touches no stored data. A computed value (a call, a subquery)
    /// may run anything, and `GLOBAL`, `PERSIST`, `PASSWORD` and `DEFAULT
    /// ROLE` change the server or an account for later sessions. T-SQL runs
    /// statements without a separator, so there only the forms that leave
    /// no room for another statement are accepted; an engine that is not
    /// known may do the same, so its `SET` stays unread.
    pub(super) fn session_set(&self, toks: &[Lexeme]) -> bool {
        let word = |lexeme: &Lexeme| matches!(lexeme.tok, SqlTok::Word(_) | SqlTok::Ident(_));
        let is = |lexeme: &Lexeme, words: &[&str]| matches!(&lexeme.tok, SqlTok::Word(w) if words.iter().any(|k| w.eq_ignore_ascii_case(k)));
        match self.dialect {
            SqlDialect::Generic => false,
            SqlDialect::TSql => match &toks[1..] {
                // `SET @v = 1`.
                [variable, equals, value] if variable.tok == SqlTok::Param => {
                    equals.tok == SqlTok::Punct('=') && sql_tok_literal(&value.tok).is_some()
                }
                // `SET ROWCOUNT 10`, `SET LANGUAGE us_english`.
                [option, value] if !is(value, &["ON", "OFF"]) => {
                    word(option) && (word(value) || matches!(value.tok, SqlTok::Str(_)))
                }
                [transaction, isolation, level, read @ ..]
                    if is(transaction, &["TRANSACTION"])
                        && is(isolation, &["ISOLATION"])
                        && is(level, &["LEVEL"]) =>
                {
                    (1..=2).contains(&read.len())
                        && read.iter().all(|lexeme| {
                            is(
                                lexeme,
                                &[
                                    "READ",
                                    "COMMITTED",
                                    "UNCOMMITTED",
                                    "REPEATABLE",
                                    "SNAPSHOT",
                                    "SERIALIZABLE",
                                ],
                            )
                        })
                }
                // `SET NOCOUNT ON`, `SET ANSI_NULLS, ANSI_PADDING ON`, `SET
                // IDENTITY_INSERT dbo.t ON`, `SET STATISTICS IO ON`.
                [options @ .., switch] => {
                    is(switch, &["ON", "OFF"])
                        && !options.is_empty()
                        && options.iter().all(|lexeme| {
                            !is(lexeme, &["ON", "OFF"])
                                && (word(lexeme) || matches!(lexeme.tok, SqlTok::Punct(',' | '.')))
                        })
                }
                [] => false,
            },
            _ => {
                let text = match (toks.first(), toks.last()) {
                    (Some(first), Some(last)) => self
                        .source
                        .get(first.span.start as usize..last.span.end as usize),
                    _ => None,
                };
                let lasting = text.is_none_or(|text| {
                    let text = text.to_ascii_uppercase();
                    ["GLOBAL", "PERSIST", "PASSWORD"]
                        .iter()
                        .any(|word| text.contains(word))
                });
                !lasting
                    && toks.len() > 1
                    && matches_seq(toks, 1, &["DEFAULT", "ROLE"]).is_none()
                    && !toks.iter().any(|lexeme| lexeme.tok == SqlTok::Punct('('))
            }
        }
    }

    /// Whether an `EXPLAIN` only plans its statement, which then states
    /// nothing. One that runs it (`ANALYZE`) is read as that statement for
    /// Postgres and stays unread elsewhere; an engine that is not known may
    /// record the plan in a table.
    pub(super) fn explain_plans(&self, toks: &[Lexeme]) -> bool {
        match self.dialect {
            // `statement` already took the form that runs.
            SqlDialect::Postgres => true,
            SqlDialect::Mysql
            | SqlDialect::Sqlite
            | SqlDialect::Snowflake
            | SqlDialect::ClickHouse => {
                !(0..toks.len()).any(|i| keyword(toks, i).as_deref() == Some("ANALYZE"))
            }
            _ => false,
        }
    }
}

/// Whether a T-SQL `PRINT` only shows strings, numbers and variables, with
/// no word after it that could be a call or another statement.
pub(super) fn prints_values(toks: &[Lexeme]) -> bool {
    toks.len() > 1
        && toks[1..].iter().all(|lexeme| match &lexeme.tok {
            SqlTok::Str(_) | SqlTok::Param => true,
            SqlTok::Word(word) => word.bytes().all(|b| b.is_ascii_digit()),
            _ => false,
        })
}

/// Whether a Postgres `EXPLAIN` runs its statement: `EXPLAIN ANALYZE …`, or
/// an option list whose `ANALYZE` is not switched off. Another value than
/// a plain false is taken as on.
pub(super) fn explain_runs(toks: &[Lexeme]) -> bool {
    if !matches!(tok(toks, 1), Some(SqlTok::Punct('('))) {
        return keyword(toks, 1).as_deref() == Some("ANALYZE");
    }
    let options = &toks[2..skip_group(toks, 1).saturating_sub(1).max(2)];
    top_level_split(options, 0).iter().any(|option| {
        keyword(option, 0).as_deref() == Some("ANALYZE")
            && !matches!(keyword(option, 1).as_deref(), Some("FALSE" | "OFF" | "0"))
    })
}
