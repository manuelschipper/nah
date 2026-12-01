//! Named SQL text is carried across inputs of one client run. A routine
//! body is temporarily absent from this state while the walker reads it.

mod postgres_routines;
pub(super) mod prepared_statements;

use super::lex::SqlTok;

/// SQL text a client run named for its later statements: a Postgres function
/// or procedure a `CREATE` defined, a statement a `PREPARE` named, or the
/// string a MySQL `SET @v = '…'` assigned.
pub(crate) struct Routine {
    /// The schema the definition names. None leaves it to the search path,
    /// which is not read.
    schema: Option<String>,
    name: String,
    /// The parameter list as written. A later definition with the same
    /// list replaces this one; a different list may be an overload.
    params: Vec<SqlTok>,
    /// The fewest and most arguments a call passes. None where an `OUT` or
    /// `VARIADIC` parameter leaves the count unread.
    arity: Option<(usize, usize)>,
    /// The `plpgsql` or `sql` body and whether it is PL/pgSQL. None for a
    /// body that is not read (another language), which is never followed.
    body: Option<(String, bool)>,
    kind: Named,
}

/// What a [`Routine`]'s name stands for, and so what runs its body.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Named {
    /// A function or procedure, run by a call.
    Routine,
    /// A prepared statement, run by `EXECUTE name`.
    Prepared,
    /// A user variable (`@v`) holding statement text, run once a `PREPARE`
    /// or `EXECUTE IMMEDIATE` takes its statement from it.
    Variable,
}
