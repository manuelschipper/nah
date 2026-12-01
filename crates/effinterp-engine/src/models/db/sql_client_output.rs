//! Query output a SQL client sends to a command: sqlite3 `.once |CMD` and
//! `.output |CMD`, psql `\o |CMD` and `\g |CMD`. The client starts the
//! command and writes the rows its queries print to the command's standard
//! input, so a shell there runs whatever the rows say. The rows are known
//! when each query is constant (`SELECT 'text', 42`) and the client prints
//! them in a layout this module reproduces; otherwise the command reads
//! input Nah cannot name.
//!
//! Unsupported: settings in `~/.sqliterc` and `~/.psqlrc`, which can change
//! the layout, are not read.

use effinterp_proto::{ProvenanceRef, Subject};

use crate::builder::PlanBuilder;
use crate::sql::{ConstantColumn, PrintedStatement, constant_select_rows};

use super::sql_client_run::SqlClientRun;
use super::{CLIENT_DOMAINS, db_gap};

/// Where a client output command sends query output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ClientOutput {
    /// A shell command the client starts, reading the output on stdin.
    Command(String),
    /// A file the client writes, which this model does not follow.
    File,
    /// The client's own standard output.
    Stdout,
}

/// Which queries an output destination receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutputReach {
    /// The next input sqlite3 runs as one (`.once`): a whole SQL argument,
    /// or the first chunk of lines that ends a statement (`SqlInputUnit`).
    Query,
    /// Every later query, until another destination is chosen (sqlite3
    /// `.output`, psql `\o`).
    Session,
    /// The query just sent, or the one before it when none is buffered
    /// (psql `\g`).
    LastQuery,
}

/// How SQL reaches the client, which decides where a sqlite3 `.once`
/// destination ends: sqlite3 runs a SQL argument whole, and reads a script
/// or standard input line by line, running what it has gathered each time a
/// line ends a complete statement (`process_input` in its shell.c.in).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SqlInputUnit {
    Argument,
    Lines,
}

/// The end of the first chunk sqlite3 runs from lines of `sql`: the first
/// line end, at or after the first statement's end, that no statement spans
/// and that a `;` precedes; the end of the text when no line qualifies.
/// Where this reading is unsure (a comment after the `;`), the chunk runs
/// on, so the destination receives more statements, never fewer.
fn first_line_chunk_end(sql: &str, statements: &[PrintedStatement]) -> usize {
    let Some(first) = statements.first() else {
        return sql.len();
    };
    sql.match_indices('\n')
        .map(|(end, _)| end)
        .filter(|end| *end >= first.span.end)
        .find(|end| {
            sql[..*end].trim_end().ends_with(';')
                && !statements
                    .iter()
                    .any(|statement| statement.span.start < *end && statement.span.end > *end)
        })
        .unwrap_or(sql.len())
}

/// The layout a client prints query rows in when no option or command
/// changes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrintedRows {
    /// sqlite3's `list` mode: no header, values joined by `|`.
    SqliteList,
    /// psql's aligned table: a centered header, a dashed rule, the rows,
    /// then a `(N rows)` footer and a blank line.
    PsqlAligned,
}

impl PrintedRows {
    /// The text the client prints for one constant row. `None` where the
    /// layout depends on something this model does not reproduce, such as
    /// the display width of a character outside printable ASCII.
    fn row_text(self, row: &[ConstantColumn]) -> Option<String> {
        match self {
            PrintedRows::SqliteList => Some(
                row.iter()
                    .map(|column| column.value.as_str())
                    .collect::<Vec<_>>()
                    .join("|")
                    + "\n",
            ),
            PrintedRows::PsqlAligned => psql_aligned_row(row),
        }
    }
}

/// psql's default aligned table for one row (border 1): header names
/// centered in each column, a rule of dashes, the row with text left- and
/// numbers right-aligned, the footer and a blank line.
fn psql_aligned_row(row: &[ConstantColumn]) -> Option<String> {
    let printable = |text: &str| text.bytes().all(|b| (b' '..=b'~').contains(&b));
    let mut header = Vec::new();
    let mut rule = Vec::new();
    let mut cells = Vec::new();
    for (position, column) in row.iter().enumerate() {
        let name = column.name.as_deref().unwrap_or("?column?");
        if !printable(name) || !printable(&column.value) {
            return None;
        }
        let width = name.len().max(column.value.len());
        let left = (width - name.len()) / 2;
        header.push(format!(
            "{}{name}{}",
            " ".repeat(left),
            " ".repeat(width - name.len() - left)
        ));
        rule.push("-".repeat(width + 2));
        let last = position + 1 == row.len();
        cells.push(if column.number {
            format!("{:>width$}", column.value)
        } else if last {
            column.value.clone()
        } else {
            format!("{:<width$}", column.value)
        });
    }
    Some(format!(
        " {} \n{}\n {}\n(1 row)\n\n",
        header.join(" | "),
        rule.join("+"),
        cells.join(" | ")
    ))
}

/// A command destination that is open, with the output it has received.
pub(super) struct ClientOutputPipe {
    command: String,
    reach: OutputReach,
    /// What the client has written to the command; `None` once any of it is
    /// unknown.
    text: Option<String>,
    provenance: Vec<ProvenanceRef>,
}

impl SqlClientRun<'_, '_> {
    /// A client output command. Each but psql `\g` ends the open command
    /// destination; a command destination then starts, and `\g`'s command
    /// reads the last query's output at once.
    pub(super) fn switch_client_output(
        &mut self,
        builder: &mut PlanBuilder,
        to: ClientOutput,
        reach: OutputReach,
        provenance: &[ProvenanceRef],
    ) {
        if reach != OutputReach::LastQuery {
            self.close_client_output(builder);
        }
        let command = match to {
            ClientOutput::Command(command) => command,
            ClientOutput::File => {
                db_gap(
                    builder,
                    provenance,
                    CLIENT_DOMAINS,
                    "client output to a file is not modeled",
                );
                return;
            }
            ClientOutput::Stdout => return,
        };
        let pipe = ClientOutputPipe {
            command,
            reach,
            text: match reach {
                OutputReach::LastQuery => self.last_query_output.clone(),
                OutputReach::Query | OutputReach::Session => Some(String::new()),
            },
            provenance: provenance.to_vec(),
        };
        if reach == OutputReach::LastQuery {
            self.run_output_command(builder, pipe);
        } else {
            self.client_output = Some(pipe);
        }
    }

    /// Record what the queries in `sql`, which the client just sent as
    /// `unit`, print.
    pub(super) fn print_query_rows(
        &mut self,
        builder: &mut PlanBuilder,
        sql: &str,
        unit: SqlInputUnit,
    ) {
        let statements = constant_select_rows(sql, self.spec.dialect);
        let once_end = match unit {
            SqlInputUnit::Argument => sql.len(),
            SqlInputUnit::Lines => first_line_chunk_end(sql, &statements),
        };
        for statement in &statements {
            let once_ended = statement.span.start >= once_end
                && self
                    .client_output
                    .as_ref()
                    .is_some_and(|pipe| pipe.reach == OutputReach::Query);
            if once_ended {
                self.close_client_output(builder);
            }
            let printed = statement
                .row
                .as_ref()
                .zip(self.printed_rows)
                .and_then(|(row, layout)| layout.row_text(row));
            self.last_query_output = printed.clone();
            if let Some(pipe) = &mut self.client_output {
                pipe.text = pipe
                    .text
                    .take()
                    .zip(printed)
                    .map(|(text, printed)| text + &printed);
            }
        }
        let once_open = self
            .client_output
            .as_ref()
            .is_some_and(|pipe| pipe.reach == OutputReach::Query);
        if once_open && !statements.is_empty() {
            self.close_client_output(builder);
        }
    }

    /// A client command that changes what the client prints: what follows is
    /// no longer the layout this module reproduces.
    pub(super) fn client_display_changed(&mut self) {
        self.printed_rows = None;
        self.last_query_output = None;
        if let Some(pipe) = &mut self.client_output {
            pipe.text = None;
        }
    }

    /// End the open command destination: the command reads what it was sent.
    pub(super) fn close_client_output(&mut self, builder: &mut PlanBuilder) {
        if let Some(pipe) = self.client_output.take() {
            self.run_output_command(builder, pipe);
        }
    }

    /// The destination command runs with the output on its standard input,
    /// given as a quoted here-document so the shell reads the bytes as they
    /// are.
    fn run_output_command(&mut self, builder: &mut PlanBuilder, pipe: ClientOutputPipe) {
        let Some(text) = pipe.text.filter(|_| !self.substitutes_into(&pipe.command)) else {
            db_gap(
                builder,
                &pipe.provenance,
                CLIENT_DOMAINS,
                "query output the client sends to a command is not modeled",
            );
            self.shell(builder, pipe.command, &pipe.provenance);
            return;
        };
        let mut delimiter = "NAH_QUERY_OUTPUT".to_string();
        while text.lines().any(|line| line == delimiter) {
            delimiter.push('_');
        }
        let source = format!(
            "{{ {}\n}} <<'{delimiter}'\n{text}{delimiter}\n",
            pipe.command
        );
        let subject = Subject::Shell {
            source,
            cwd: self.ctx.cwd.map(str::to_string),
            context: Default::default(),
        };
        self.ctx.nest_subject(builder, subject, &pipe.provenance);
    }
}
