//! PostgreSQL routine calls match name, schema and arity. Argument types
//! and the search path are unavailable, so multiple definitions may fit.

use std::cell::RefCell;

use effinterp_proto::SqlDialect;

use crate::builder::PlanBuilder;

use super::{Named, Routine};
use crate::sql::SqlCtx;
use crate::sql::connection_scope::ConnectionScope;
use crate::sql::lex::{Lexeme, SqlSpan, SqlStatement, SqlTok};
use crate::sql::object_names::{Name, read_name};
use crate::sql::tokens::{
    keyword, matches_seq, skip_group, skip_if_exists, skip_words, tok, top_level_positions,
    top_level_seq, top_level_split,
};

impl SqlCtx<'_> {
    /// A PostgreSQL routine call can only follow definitions seen earlier
    /// in this client run. A definition or drop only updates those names.
    pub(in crate::sql) fn track_postgres_routines(
        &self,
        builder: &mut PlanBuilder,
        stmt: &SqlStatement,
        state: &ConnectionScope,
    ) -> Vec<String> {
        let toks = &stmt.toks;
        // The routines this statement called whose bodies were read.
        let mut followed = Vec::new();
        if self.dialect == SqlDialect::Postgres {
            match postgres_routine(self.dialect, toks) {
                Some(routine) => {
                    // The new definition is the one a later call runs.
                    let mut routines = self.routines.borrow_mut();
                    routines.retain(|known| {
                        known.kind != Named::Routine
                            || !(known.name.eq_ignore_ascii_case(&routine.name)
                                && known.schema == routine.schema
                                && known.params == routine.params)
                    });
                    if routine.body.is_some() {
                        routines.push(routine);
                    }
                }
                None if drops_routines(self.dialect, toks, &self.routines) => {}
                None if evaluates_calls(toks) => {
                    followed = self.follow_routine_calls(builder, toks, stmt.span, state)
                }
                None => {}
            }
        }
        followed
    }

    /// Read the body of each routine this input defined that `toks` calls
    /// (`SELECT f()`, `CALL p()`, `PERFORM f()`), as if every statement in it
    /// ran, and return the names `toks` called them by. A routine the
    /// database already holds is not known here.
    pub(in crate::sql) fn follow_routine_calls(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        span: SqlSpan,
        state: &ConnectionScope,
    ) -> Vec<String> {
        let name_at = |i: usize| match tok(toks, i) {
            Some(SqlTok::Word(name) | SqlTok::Ident(name)) => Some(name.as_str()),
            _ => None,
        };
        let calls = |routine: &Routine| {
            (0..toks.len()).find_map(|i| {
                let opens = matches!(tok(toks, i + 1), Some(SqlTok::Punct('(')));
                let name = name_at(i).filter(|n| n.eq_ignore_ascii_case(&routine.name))?;
                if !opens {
                    return None;
                }
                let schema = (i >= 2 && matches!(tok(toks, i - 1), Some(SqlTok::Punct('.'))))
                    .then(|| name_at(i - 2))
                    .flatten();
                let arguments = &toks[i + 2..skip_group(toks, i + 1).saturating_sub(1).max(i + 2)];
                routine
                    .accepts(schema, top_level_split(arguments, 0).len())
                    .then(|| name.to_string())
            })
        };
        let (called, rest): (Vec<_>, Vec<_>) = self
            .routines
            .take()
            .into_iter()
            .partition(|routine| calls(routine).is_some());
        self.routines.replace(rest);
        let mut names = Vec::new();
        for routine in &called {
            let Some((body, plpgsql)) = &routine.body else {
                continue;
            };
            names.extend(calls(routine));
            // Also covers the choice among overloads and schemas, which
            // argument types and the search path make and Nah does not read.
            self.unsupported_sql(
                builder,
                span,
                "called routine's statements are analyzed as if executed",
            );
            self.analyze_embedded_sql(builder, body, span, state, *plpgsql, None);
        }
        self.routines.borrow_mut().extend(called);
        names
    }
}

/// The routine a Postgres `CREATE [OR REPLACE] FUNCTION|PROCEDURE name(…)`
/// defines. Its body is read from `AS 'body'` under `LANGUAGE plpgsql|sql`,
/// whatever order the clauses come in.
fn postgres_routine(dialect: SqlDialect, toks: &[Lexeme]) -> Option<Routine> {
    if keyword(toks, 0).as_deref() != Some("CREATE") {
        return None;
    }
    let at = matches_seq(toks, 1, &["OR", "REPLACE"]).unwrap_or(1);
    if !matches!(keyword(toks, at).as_deref(), Some("FUNCTION" | "PROCEDURE")) {
        return None;
    }
    let (Name::Parts(parts), open) = read_name(dialect, toks, at + 1)? else {
        return None;
    };
    let (name, schema) = parts.split_last()?;
    let params = &toks[(open + 1).min(toks.len())..skip_group(toks, open).saturating_sub(1)];
    let items = top_level_split(params, 0);
    let starts = |item: &[Lexeme], words: &[&str]| {
        keyword(item, 0).is_some_and(|word| words.contains(&word.as_str()))
    };
    let optional = |item: &[Lexeme]| {
        item.iter().any(|lexeme| match &lexeme.tok {
            SqlTok::Word(word) => word.eq_ignore_ascii_case("DEFAULT"),
            tok => *tok == SqlTok::Punct('='),
        })
    };
    let arity = (!items.iter().any(|item| starts(item, &["OUT", "VARIADIC"]))).then(|| {
        (
            items.len() - items.iter().filter(|item| optional(item)).count(),
            items.len(),
        )
    });
    let text_after = |word: &str| {
        let at = top_level_positions(toks, word).next()?;
        match tok(toks, at + 1)? {
            SqlTok::Word(text) | SqlTok::Ident(text) | SqlTok::Str(text) => Some(text),
            _ => None,
        }
    };
    let body = || {
        let language = text_after("LANGUAGE")?;
        let plpgsql = language.eq_ignore_ascii_case("plpgsql");
        if !plpgsql && !language.eq_ignore_ascii_case("sql") {
            return None;
        }
        let as_at = top_level_positions(toks, "AS").next()?;
        match tok(toks, as_at + 1)? {
            SqlTok::Str(body) => Some((body.clone(), plpgsql)),
            _ => None,
        }
    };
    Some(Routine {
        schema: schema.last().cloned(),
        name: name.clone(),
        params: params
            .iter()
            .map(|lexeme| match &lexeme.tok {
                SqlTok::Word(word) => SqlTok::Word(word.to_ascii_uppercase()),
                tok => tok.clone(),
            })
            .collect(),
        arity,
        body: body(),
        kind: Named::Routine,
    })
}

/// Whether `toks` is a Postgres `DROP FUNCTION|PROCEDURE|ROUTINE`, which
/// runs nothing. Each routine it names is forgotten when exactly one known
/// routine fits the name, schema and argument count; where several fit,
/// the argument types choose and all are kept.
fn drops_routines(dialect: SqlDialect, toks: &[Lexeme], routines: &RefCell<Vec<Routine>>) -> bool {
    if keyword(toks, 0).as_deref() != Some("DROP")
        || !matches!(
            keyword(toks, 1).as_deref(),
            Some("FUNCTION" | "PROCEDURE" | "ROUTINE")
        )
    {
        return false;
    }
    for item in top_level_split(toks, skip_if_exists(toks, 2)) {
        let Some((Name::Parts(parts), open)) = read_name(dialect, item, 0) else {
            continue;
        };
        let Some((name, schema)) = parts.split_last() else {
            continue;
        };
        // Without an argument list the name alone must identify it.
        let args = matches!(tok(item, open), Some(SqlTok::Punct('('))).then(|| {
            let end = skip_group(item, open).saturating_sub(1).max(open + 1);
            top_level_split(&item[open + 1..end], 0).len()
        });
        let fits = |known: &Routine| {
            known.kind == Named::Routine
                && known.name.eq_ignore_ascii_case(name)
                && known.schema.as_ref() == schema.last()
                && args.is_none_or(|args| known.accepts(None, args))
        };
        let mut routines = routines.borrow_mut();
        if routines.iter().filter(|known| fits(known)).count() == 1 {
            routines.retain(|known| !fits(known));
        }
    }
    true
}

/// Whether a Postgres statement runs the expressions it holds. A routine
/// named by a signature (`ALTER FUNCTION f()`, `COMMENT ON`, `GRANT`), by a
/// `CREATE` that keeps it for later (a trigger, a view) or leaves the new
/// relation unpopulated (`WITH NO DATA`), by a `PREPARE`, or by an `EXPLAIN`
/// that only plans is not called. `CREATE TABLE … AS` and a populated
/// materialized view evaluate theirs.
fn evaluates_calls(toks: &[Lexeme]) -> bool {
    const MODIFIERS: &[&str] = &[
        "OR",
        "REPLACE",
        "CONSTRAINT",
        "EVENT",
        "TEMP",
        "TEMPORARY",
        "RECURSIVE",
    ];
    const KINDS: &[&str] = &[
        "TRIGGER",
        "VIEW",
        "RULE",
        "POLICY",
        "AGGREGATE",
        "OPERATOR",
        "CAST",
        "DOMAIN",
        "TYPE",
        "FUNCTION",
        "PROCEDURE",
    ];
    const SIGNATURES: &[&str] = &["FUNCTION", "PROCEDURE", "ROUTINE", "AGGREGATE"];
    let next_is = |i: usize, words: &[&str]| {
        keyword(toks, i).is_some_and(|word| words.contains(&word.as_str()))
    };
    match keyword(toks, 0).as_deref() {
        Some("DROP" | "COMMENT" | "GRANT" | "REVOKE" | "PREPARE") => false,
        Some("ALTER") => !next_is(1, SIGNATURES),
        Some("CREATE") => {
            !next_is(skip_words(toks, 1, MODIFIERS), KINDS)
                && !top_level_seq(toks, &["WITH", "NO", "DATA"])
        }
        // One that runs its statement is read as that statement instead.
        Some("EXPLAIN") => false,
        _ => true,
    }
}

impl Routine {
    /// Whether a call `[schema.]name(...)` passing `args` arguments may
    /// resolve to this routine. Argument types are not compared, and a call
    /// or definition without a schema may meet any schema.
    fn accepts(&self, schema: Option<&str>, args: usize) -> bool {
        let schema_fits = match (schema, &self.schema) {
            (Some(called), Some(defined)) => called.eq_ignore_ascii_case(defined),
            _ => true,
        };
        self.kind == Named::Routine
            && schema_fits
            && self
                .arity
                .is_none_or(|(least, most)| (least..=most).contains(&args))
    }
}
