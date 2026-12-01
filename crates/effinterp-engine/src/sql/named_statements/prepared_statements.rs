//! A prepared statement is read at EXECUTE, using only literal argument
//! values and statement text the client run has supplied.

use effinterp_proto::SqlDialect;

use crate::builder::PlanBuilder;

use super::{Named, Routine};
use crate::sql::SqlCtx;
use crate::sql::connection_scope::ConnectionScope;
use crate::sql::lex::{Lexeme, SqlSpan, SqlStatement, SqlTok};
use crate::sql::object_names::{Name, read_name};
use crate::sql::tokens::{
    keyword, matches_seq, skip_group, skip_word, sql_tok_literal, tok, top_level_positions,
    top_level_split,
};

/// The literal values an `EXECUTE` supplies for the parameters of the
/// statement it runs, each put in the parameter's place before that
/// statement is read: `EXECUTE p(1)` for `$1`, `sp_executesql … @id = 1`,
/// BigQuery `USING 1 AS id`.
#[derive(Default)]
pub(in crate::sql) struct SqlParameterBindings {
    /// By the parameter's text (`$1`, `@id`), case ignored.
    named: Vec<(String, SqlTok)>,
    /// For each `?` in order. None where the value is not a literal.
    positional: Vec<Option<SqlTok>>,
}

impl SqlCtx<'_> {
    /// `PREPARE`, `EXECUTE` and `DEALLOCATE` of a prepared statement
    /// (Postgres `PREPARE name [(types)] AS statement`, MySQL `PREPARE name
    /// FROM 'statement'`), and an `EXECUTE` of statement text. Preparing
    /// runs nothing; the text is kept and read where an `EXECUTE` of that
    /// name runs it. False for any other statement, which the caller goes
    /// on to read.
    pub(in crate::sql) fn prepared_statement(
        &self,
        builder: &mut PlanBuilder,
        stmt: &SqlStatement,
        state: &ConnectionScope,
    ) -> bool {
        let toks = &stmt.toks;
        let as_form = matches!(self.dialect, SqlDialect::Postgres | SqlDialect::Generic);
        let from_form = matches!(self.dialect, SqlDialect::Mysql | SqlDialect::Generic);
        // Postgres folds a bare name to lower case and keeps a quoted one
        // as written; MySQL compares prepared names without case.
        let name_at = |i: usize| match tok(toks, i) {
            Some(SqlTok::Ident(name)) if self.dialect == SqlDialect::Postgres => Some(name.clone()),
            Some(SqlTok::Word(name) | SqlTok::Ident(name)) => Some(name.to_ascii_lowercase()),
            _ => None,
        };
        let head = keyword(toks, 0);
        if matches!(head.as_deref(), Some("EXECUTE" | "EXEC"))
            && let Some((text, bindings)) = self.executed_text(toks)
        {
            match self.statement_text(builder, stmt.span, text) {
                Some(sql) => {
                    let bindings = Some(&bindings);
                    self.analyze_embedded_sql(builder, &sql, stmt.span, state, false, bindings)
                }
                None => self.unsupported_sql(
                    builder,
                    stmt.span,
                    "EXECUTE of a statement built at run time",
                ),
            }
            return true;
        }
        if !as_form && !from_form {
            return false;
        }
        match head.as_deref() {
            Some("PREPARE") => {
                let Some(name) = name_at(1) else {
                    return false;
                };
                let after = skip_group(toks, 2);
                let body = if as_form
                    && keyword(toks, after).as_deref() == Some("AS")
                    && let (Some(first), Some(last)) = (toks.get(after + 1), toks.last())
                {
                    self.source
                        .get(first.span.start as usize..last.span.end as usize)
                        .map(str::to_string)
                } else if from_form && keyword(toks, 2).as_deref() == Some("FROM") {
                    self.statement_text(builder, stmt.span, &toks[3..])
                } else {
                    // Postgres `PREPARE TRANSACTION 'id'` prepares no statement.
                    return false;
                };
                // MySQL replaces a statement of the same name. Postgres
                // rejects the second and keeps the first, and whether the
                // client then goes on is not known, so both stay.
                if self.dialect != SqlDialect::Postgres {
                    self.forget(Named::Prepared, Some(&name));
                }
                if let Some(body) = body {
                    self.keep(Named::Prepared, name, body);
                }
            }
            Some("EXECUTE") => {
                let Some(name) = name_at(1) else {
                    return false;
                };
                let (run, rest): (Vec<_>, Vec<_>) = self
                    .routines
                    .take()
                    .into_iter()
                    .partition(|known| known.is(Named::Prepared, &name));
                self.routines.replace(rest);
                if run.is_empty() {
                    // Prepared by a startup file, from text built at run
                    // time, or not at all.
                    self.unsupported_sql(
                        builder,
                        stmt.span,
                        "EXECUTE of a statement this input did not prepare",
                    );
                }
                // Postgres `EXECUTE p(1, 'a')` gives `$1` and `$2`; MySQL's
                // `USING @a` gives variables, whose values are not read.
                let arguments = toks
                    .get(3..skip_group(toks, 2).saturating_sub(1).max(3))
                    .unwrap_or_default();
                let bindings = SqlParameterBindings {
                    named: top_level_split(arguments, 0)
                        .into_iter()
                        .enumerate()
                        .filter_map(|(n, item)| Some((format!("${}", n + 1), self.literal(item)?)))
                        .collect(),
                    positional: Vec::new(),
                };
                for prepared in &run {
                    if let Some((body, _)) = &prepared.body {
                        let bindings = Some(&bindings);
                        self.analyze_embedded_sql(builder, body, stmt.span, state, false, bindings);
                    }
                }
                self.routines.borrow_mut().extend(run);
            }
            Some(head @ ("DEALLOCATE" | "DROP")) => {
                // Postgres `DEALLOCATE [PREPARE] p`; MySQL `DEALLOCATE PREPARE
                // p` and `DROP PREPARE p`, which Postgres rejects.
                let at = skip_word(toks, 1, "PREPARE");
                let stated = match head {
                    "DROP" => from_form && at == 2,
                    _ => as_form || at == 2,
                };
                if !stated {
                    return false;
                }
                let Some(name) = name_at(at) else {
                    return false;
                };
                // A quoted `"ALL"` is a name.
                let all = as_form && keyword(toks, at).as_deref() == Some("ALL");
                self.forget(Named::Prepared, (!all).then_some(&name));
            }
            // Postgres `DISCARD ALL` also deallocates every prepared
            // statement; what else it resets stays unread.
            Some("DISCARD")
                if self.dialect == SqlDialect::Postgres
                    && keyword(toks, 1).as_deref() == Some("ALL") =>
            {
                self.forget(Named::Prepared, None);
                return false;
            }
            _ => return false,
        }
        true
    }

    /// The expression naming the statement an `EXECUTE` of text runs, and
    /// the values it supplies for that statement's parameters: MariaDB,
    /// Snowflake and BigQuery `EXECUTE IMMEDIATE text [USING values]`, T-SQL
    /// `EXEC (text) [AS USER = 'name']` and `EXEC [@status =] sp_executesql
    /// text[, declarations, values]` with arguments by position or by name
    /// (`@stmt = text`). None for an `EXECUTE` of a prepared statement or
    /// another procedure, and for `EXEC (text) AT server`, which runs on a
    /// linked server.
    fn executed_text<'t>(
        &self,
        toks: &'t [Lexeme],
    ) -> Option<(&'t [Lexeme], SqlParameterBindings)> {
        let mut bindings = SqlParameterBindings::default();
        match self.dialect {
            SqlDialect::Mysql
            | SqlDialect::Snowflake
            | SqlDialect::BigQuery
            | SqlDialect::Generic => {
                let at = matches_seq(toks, 1, &["IMMEDIATE"])?;
                // BigQuery stores results after `INTO`; values follow `USING`.
                let clause = |word| top_level_positions(toks, word).next();
                let (into, using) = (clause("INTO"), clause("USING"));
                let end = into.into_iter().chain(using).min().unwrap_or(toks.len());
                if let Some(using) = using {
                    let values = into.filter(|&into| into > using).unwrap_or(toks.len());
                    for item in top_level_split(&toks[using + 1..values], 0) {
                        // `value AS name` fills `@name`, a bare value the next `?`.
                        match top_level_positions(item, "AS").next() {
                            Some(named) => {
                                if let (Some(value), Some(name)) =
                                    (self.literal(&item[..named]), item.get(named + 1))
                                    && let Some(name) = self.lexeme_text(name)
                                {
                                    bindings.named.push((format!("@{name}"), value));
                                }
                            }
                            None => bindings.positional.push(self.literal(item)),
                        }
                    }
                }
                Some((toks.get(at..end.max(at))?, bindings))
            }
            SqlDialect::TSql => {
                if matches!(tok(toks, 1), Some(SqlTok::Punct('('))) {
                    let end = skip_group(toks, 1);
                    // `AS USER|LOGIN = 'name'` runs it here under another
                    // identity.
                    let local = match &toks[end..] {
                        [] => true,
                        [_, _, equals, name] => {
                            matches_seq(toks, end, &["AS"]).is_some()
                                && matches!(
                                    keyword(toks, end + 1).as_deref(),
                                    Some("USER" | "LOGIN")
                                )
                                && equals.tok == SqlTok::Punct('=')
                                && matches!(name.tok, SqlTok::Str(_))
                        }
                        _ => false,
                    };
                    return local
                        .then(|| toks.get(2..end.saturating_sub(1).max(2)))
                        .flatten()
                        .map(|text| (text, bindings));
                }
                // `EXEC @status = procedure` keeps the procedure's return value.
                let assigns = matches!(tok(toks, 1), Some(SqlTok::Param))
                    && matches!(tok(toks, 2), Some(SqlTok::Punct('=')));
                let (Name::Parts(parts), next) =
                    read_name(self.dialect, toks, if assigns { 3 } else { 1 })?
                else {
                    return None;
                };
                if !parts
                    .last()
                    .is_some_and(|name| name.eq_ignore_ascii_case("sp_executesql"))
                {
                    return None;
                }
                // Arguments by position are the statement, its parameter
                // declarations, then a value for each declared parameter.
                let mut positional = Vec::new();
                let mut text = None;
                let mut declared = None;
                for item in top_level_split(toks, next) {
                    let named = match item {
                        [name, equals, value @ ..]
                            if name.tok == SqlTok::Param && equals.tok == SqlTok::Punct('=') =>
                        {
                            self.lexeme_text(name).map(|name| (name, value))
                        }
                        _ => None,
                    };
                    match named {
                        Some((name, value)) if name.eq_ignore_ascii_case("@stmt") => {
                            text = Some(value)
                        }
                        Some((name, value)) if name.eq_ignore_ascii_case("@params") => {
                            declared = Some(value)
                        }
                        Some((name, value)) => {
                            if let Some(value) = self.literal(value) {
                                bindings.named.push((name.to_string(), value));
                            }
                        }
                        None => positional.push(item),
                    }
                }
                let mut positional = positional.into_iter();
                let text = text.or_else(|| positional.next())?;
                let declared = declared.or_else(|| positional.next());
                // `N'@id int, @name nvarchar(20)'` names the parameters in order.
                if let Some(SqlTok::Str(declared)) = declared.and_then(|d| d.last()).map(|d| &d.tok)
                {
                    let names = declared
                        .split(',')
                        .filter_map(|part| part.split_whitespace().next())
                        .filter(|name| name.starts_with('@'));
                    for (name, value) in names.zip(positional) {
                        if let Some(value) = self.literal(value) {
                            bindings.named.push((name.to_string(), value));
                        }
                    }
                }
                Some((text, bindings))
            }
            _ => None,
        }
    }

    /// The literal an execution argument is: a number, a string (T-SQL
    /// `N'…'` included), a boolean or `NULL`. None for anything computed.
    fn literal(&self, value: &[Lexeme]) -> Option<SqlTok> {
        let value = match value {
            [prefix, rest @ ..]
                if self.dialect == SqlDialect::TSql
                    && matches!(&prefix.tok, SqlTok::Word(n) if n.eq_ignore_ascii_case("N")) =>
            {
                rest
            }
            all => all,
        };
        let [value] = value else {
            return None;
        };
        let null = matches!(&value.tok, SqlTok::Word(w) if w.eq_ignore_ascii_case("NULL"));
        (null || sql_tok_literal(&value.tok).is_some()).then(|| value.tok.clone())
    }

    /// Put each supplied value in its parameter's place in `toks`, a
    /// statement an `EXECUTE` runs. A parameter left without a literal
    /// keeps what the statement does with it unread: `WHERE $1 = 1` removes
    /// every row or none depending on the value.
    pub(in crate::sql) fn bind_sql_parameters(
        &self,
        builder: &mut PlanBuilder,
        span: SqlSpan,
        toks: &mut [Lexeme],
        bindings: &SqlParameterBindings,
    ) {
        let mut positional = bindings.positional.iter();
        let mut unbound = false;
        for lexeme in toks.iter_mut().filter(|lexeme| lexeme.tok == SqlTok::Param) {
            let value = match self.lexeme_text(lexeme) {
                Some("?") => positional.next().cloned().flatten(),
                Some(text) => bindings
                    .named
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(text))
                    .map(|(_, value)| value.clone()),
                None => None,
            };
            match value {
                Some(value) => lexeme.tok = value,
                None => unbound = true,
            }
        }
        if unbound {
            self.unsupported_sql(
                builder,
                span,
                "a parameter of the executed statement is not bound to a literal",
            );
        }
    }

    /// The text of a statement given as a string expression: a literal
    /// (T-SQL `N'…'` included), or a MySQL user variable an earlier `SET @v
    /// = '…'` of this run assigned. Another form of assignment in between
    /// (`SELECT … INTO @v`) is not seen, which the boundary records. None
    /// when the text is built at run time.
    fn statement_text(
        &self,
        builder: &mut PlanBuilder,
        span: SqlSpan,
        expression: &[Lexeme],
    ) -> Option<String> {
        let expression = match expression {
            [prefix, rest @ ..]
                if self.dialect == SqlDialect::TSql
                    && matches!(&prefix.tok, SqlTok::Word(n) if n.eq_ignore_ascii_case("N")) =>
            {
                rest
            }
            all => all,
        };
        let [value] = expression else {
            return None;
        };
        match &value.tok {
            SqlTok::Str(text) => Some(text.clone()),
            SqlTok::Param => {
                let name = self.lexeme_text(value)?.to_ascii_lowercase();
                let text = self
                    .routines
                    .borrow()
                    .iter()
                    .find(|known| known.is(Named::Variable, &name))
                    .and_then(|known| known.body.clone())?
                    .0;
                self.unsupported_sql(
                    builder,
                    span,
                    "statement text is read from the last literal assigned to a user variable",
                );
                Some(text)
            }
            _ => None,
        }
    }

    /// Note each MySQL `SET @v = 'text'` for a later `PREPARE … FROM @v`,
    /// and forget a variable assigned anything else.
    pub(in crate::sql) fn track_mysql_user_variables(&self, toks: &[Lexeme]) {
        if !matches!(self.dialect, SqlDialect::Mysql | SqlDialect::Generic) {
            return;
        }
        for item in top_level_split(toks, 1) {
            let [variable, equals, value @ ..] = item else {
                continue;
            };
            if variable.tok != SqlTok::Param || equals.tok != SqlTok::Punct('=') {
                continue;
            }
            // User variable names ignore case.
            let Some(name) = self.lexeme_text(variable).map(str::to_ascii_lowercase) else {
                continue;
            };
            self.forget(Named::Variable, Some(&name));
            if let [
                Lexeme {
                    tok: SqlTok::Str(text),
                    ..
                },
            ] = value
            {
                self.keep(Named::Variable, name, text.clone());
            }
        }
    }

    /// The source text of one token.
    fn lexeme_text(&self, lexeme: &Lexeme) -> Option<&str> {
        self.source
            .get(lexeme.span.start as usize..lexeme.span.end as usize)
    }

    /// Keep `body` under `name` for the statements after this one.
    fn keep(&self, kind: Named, name: String, body: String) {
        let mut routines = self.routines.borrow_mut();
        let body = Some((body, false));
        // A statement read under several connection scopes is kept once.
        if !routines
            .iter()
            .any(|known| known.is(kind, &name) && known.body == body)
        {
            routines.push(Routine {
                schema: None,
                name,
                params: Vec::new(),
                arity: None,
                body,
                kind,
            });
        }
    }

    /// Forget what is kept as `kind` under `name`, or under any name.
    fn forget(&self, kind: Named, name: Option<&str>) {
        self.routines
            .borrow_mut()
            .retain(|known| known.kind != kind || name.is_some_and(|name| !known.is(kind, name)));
    }
}

impl Routine {
    /// Whether this is what `name` stands for as a `kind`. Prepared
    /// statement and user variable names are kept in the form their dialect
    /// compares them in, so they match exactly.
    fn is(&self, kind: Named, name: &str) -> bool {
        self.kind == kind && self.name == name
    }
}
