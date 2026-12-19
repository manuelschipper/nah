//! The PowerShell frontend: walks a script statement by statement, tracking
//! what the session changed (aliases, functions, location, variable content),
//! and dispatches each command to its cmdlet model or to a native program.

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, Effect,
    Modality, Operation, ProvenanceKind, ProvenanceRef, RequestAssurance, ResourceExpr,
    ResourceIdentity,
};

use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::nest::{Nest, Transition, word_resource};
use crate::word::Word;

mod cmdlet_parameters;
mod command_definitions;
mod content_removal;
mod copy_or_move_item;
mod file_cmdlets;
mod item_landing;
mod loop_values;
mod path_resolution;
pub(super) mod ps_words;
mod registry_provider;
mod remove_item;
mod script_blocks;
mod subexpression_arguments;
mod untrusted_code;
mod web_requests;
mod wildcards;

use cmdlet_parameters::{
    COMPRESS_ARCHIVE, COPY_ITEM, FILE_CMDLETS, GET_CHILD_ITEM, GET_ITEM, MOVE_ITEM, NEW_ITEM,
    NEW_ITEM_PROPERTY, REMOVE_ITEM, REMOVE_ITEM_PROPERTY, RENAME_ITEM, SET_ALIAS,
    SET_ITEM_PROPERTY, SET_LOCATION, START_PROCESS, WEB_REQUEST, WRITE_HOST, WRITE_OUTPUT,
    bind_cmdlet_parameters,
};
pub(crate) use cmdlet_parameters::{Cmdlet, PsBoundParameters, read_cmdlet_parameters};
pub use command_definitions::powershell_command_definitions;
use copy_or_move_item::copy_or_move_item;
use file_cmdlets::{compress_archive, file_cmdlet, new_item};
use loop_values::{PIPELINE_VALUE_VARIABLES, foreach_object_blocks, list_values, walk_loop_values};
use path_resolution::{
    assigns_environment, environment_assignment, environment_provider_read,
    expand_environment_words, refused_expansion, resolved_path, resolved_word_path,
};
use ps_words::{
    PsExpansion, PsRedirection, PsVariable, PsWord, evaluated_statement_bodies, ps_command_words,
    ps_statement_words, ps_statements, ps_variable, variable_index, whole_evaluated_statements,
};
use registry_provider::{registry_provider_command, registry_read_cmdlet};
use remove_item::remove_item;
use script_blocks::{
    ActiveFunction, PsFunction, call_function, called_function, opens_block_construct,
    ps_block_construct, run_block_construct, start_job, start_job_block,
};
use subexpression_arguments::{captured_program, content_subexpression, redirected_launch_output};
use untrusted_code::{
    CodeSource, UntrustedValue, code_source, code_source_effect, connection_value,
    invoked_code_source, run_code_source,
};
use web_requests::{
    DownloadExpression, invoked_scriptblock_content, remote_content, scriptblock_create,
    web_request, webclient_download,
};

/// Statements nested through `Invoke-Expression` that themselves nest again.
const MAX_NESTED_SOURCE_DEPTH: u32 = 4;

/// Analyze PowerShell source as the program itself. `cwd` is the session's
/// starting location; `scope` is the provenance the source was reached from.
pub(super) fn analyze(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    cwd: Option<&str>,
    scope: Option<ProvenanceRef>,
) {
    let node = builder.node(
        ProvenanceKind::SourceSpan {
            start: 0,
            end: source.len() as u32,
        },
        scope.as_slice(),
    );
    if source.len() as u64 > nest.limits.max_source_bytes {
        let mut boundary = powershell_unsupported_boundary(node);
        boundary.reason = BoundaryReason::LIMIT_SATURATED;
        boundary.class = BoundaryClass::Limit;
        boundary.limit = Some("max_source_bytes".into());
        builder.boundary(boundary);
        return;
    }
    if nest.budget.timed_out() {
        builder.note_deadline();
        return;
    }
    if nested(builder, nest, source, cwd, node, 0) {
        for domain in ["filesystem", "process"] {
            builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
        }
    }
}

/// Analyze PowerShell source reached from another frontend. Returns whether
/// every statement was understood; a caller that nests this source only claims
/// full coverage when it was.
fn nested(
    builder: &mut PlanBuilder,
    nest: &Nest,
    source: &str,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    // The script-block reader (`scriptblock_create`) recurses once per grouping
    // parenthesis, so source nested past the native stack overflows the hook.
    // Refuse it before reading with a partial-analysis boundary; the rest of
    // the command still analyzes and coverage stays partial.
    if grouping_depth_exceeds(source) {
        let mut boundary = powershell_unsupported_boundary(node);
        boundary.reason = BoundaryReason::PARTIAL_ANALYSIS;
        boundary.class = BoundaryClass::Unmodeled;
        boundary.detail = Some("PowerShell source nesting exceeds the walk limit".into());
        builder.boundary(boundary);
        return false;
    }
    let mut session = Session::default();
    let complete = script(builder, nest, &mut session, source, cwd, node, depth);
    complete && !session.unread_job_statements
}

/// Whether the bracket nesting of PowerShell source exceeds the walk limit,
/// skipping the string and comment forms [`ps_statements`] recognizes so their
/// contents never count. Conservative: it only ever over-counts.
fn grouping_depth_exceeds(source: &str) -> bool {
    let mut depth: u32 = 0;
    let mut quote: Option<char> = None;
    let mut characters = source.chars().peekable();
    while let Some(character) = characters.next() {
        if let Some(open) = quote {
            if character == open {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '`' => {
                characters.next();
            }
            '<' if characters.peek() == Some(&'#') => {
                characters.next();
                let mut previous = None;
                for character in characters.by_ref() {
                    if previous == Some('#') && character == '>' {
                        break;
                    }
                    previous = Some(character);
                }
            }
            '#' => {
                while characters
                    .next_if(|next| !matches!(next, '\n' | '\r'))
                    .is_some()
                {}
            }
            '(' | '[' | '{' => {
                depth += 1;
                if depth > crate::lang::frontend::MAX_WALK_DEPTH {
                    return true;
                }
            }
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// What earlier statements of one PowerShell session changed about how later
/// ones resolve. `Invoke-Expression` runs in the caller's scope, so it shares
/// the session of the source that invokes it.
#[derive(Default)]
struct Session {
    /// Command names (lowercase) that a function, alias or alias removal
    /// defined anew, so they no longer name the built-in this grammar models.
    shadowed: Vec<String>,
    /// Alias names a definition or removal changed, so the built-in alias of
    /// that name no longer applies.
    aliases: Vec<String>,
    /// Names a function or filter definition bound.
    functions: Vec<String>,
    /// Variables (lowercase) that `$name = Get-Content PATH` assigned, with
    /// the effect slot of that file read.
    contents: Vec<(String, u32)>,
    /// Variables (lowercase) whose value the analysis knows, as the list of
    /// values they hold (one for a single value): a `$name = LIST`
    /// assignment the grammar reads (`loop_values::list_values`), or the
    /// variable of a loop iteration being walked.
    values: Vec<(String, Vec<String>)>,
    /// Every variable (lowercase) a binding of `values` was replaced or
    /// dropped for, in order, so a walk can tell which variables the
    /// statements it ran assigned.
    assigned: Vec<String>,
    /// Variables (lowercase) that `$name = [scriptblock]::Create(DOWNLOAD)`
    /// assigned, with the URL of the download when it is literal.
    remote_blocks: Vec<(String, Option<String>)>,
    /// Variables (lowercase) holding code from outside the request, or a
    /// connection that reads it (`untrusted_code`).
    untrusted: Vec<(String, UntrustedValue)>,
    /// Whether an earlier statement may have changed the current location,
    /// which relative paths resolve against. It starts as the invocation
    /// directory.
    location_moved: bool,
    /// The functions the source defined with a body the grammar read, in
    /// definition order.
    function_bodies: Vec<PsFunction>,
    /// The function bodies being walked, outermost first.
    active_functions: Vec<ActiveFunction>,
    /// Processes started without waiting for them (`Start-Process` without
    /// `-Wait`, `Start-Job`), counted so a loop or a recursion can tell it
    /// launched one.
    background_launches: u32,
    /// Statements the grammar did not fully read, counted so a loop or a
    /// recursion can tell every statement it ran was read.
    unread_statements: u32,
    /// Flow-control keywords the walk ran that unwind past the function
    /// they are written in (`break`, `continue`, `exit`, `throw`), counted
    /// so a loop or a recursion can tell nothing it ran, also in a function
    /// it called, may have ended it.
    early_exits: u32,
    /// `return` statements the walk ran in the function or script block
    /// being walked. A return ends only that body, so a call restores the
    /// count its callee's returns raised (`call_function`).
    function_returns: u32,
    /// Whether a background job's block held a statement the grammar did not
    /// read. A job runs in a process of its own and cannot change this
    /// session's control flow, variables or location, so it does not count
    /// in `unread_statements`; the source as a whole is still not fully read.
    unread_job_statements: bool,
}

impl Session {
    /// Mark `name` as a command the source changed. A body the source gave
    /// `name` earlier no longer runs: `Remove-Item function:NAME` removed it,
    /// or a later definition replaced it.
    fn shadow(&mut self, name: &str) {
        self.shadowed.push(name.to_ascii_lowercase());
        self.function_bodies
            .retain(|function| !function.name.eq_ignore_ascii_case(name));
    }

    fn define_alias(&mut self, name: &str) {
        self.shadow(name);
        self.aliases.push(name.to_ascii_lowercase());
    }

    fn define_function(&mut self, name: &str) {
        self.shadow(name);
        self.functions.push(name.to_ascii_lowercase());
    }

    /// Whether `name` runs the built-in `cmdlet`. PowerShell resolves an
    /// alias before a function, and a function before a cmdlet
    /// (about_Command_Precedence): a function named like a surviving
    /// built-in alias does not replace it, while one named like the alias's
    /// cmdlet does.
    fn runs_cmdlet(&self, name: &str, cmdlet: &str) -> bool {
        let changed =
            |list: &[String], name: &str| list.iter().any(|entry| entry.eq_ignore_ascii_case(name));
        if changed(&self.aliases, name) {
            return false;
        }
        let target = resolved_command(name);
        let aliased = !target.eq_ignore_ascii_case(name);
        target.eq_ignore_ascii_case(cmdlet)
            && !changed(&self.aliases, target)
            && !changed(&self.functions, target)
            && (aliased || !changed(&self.functions, name))
    }

    /// The code or connection a variable holds, by its name without `$`.
    fn untrusted_value(&self, name: &str) -> Option<UntrustedValue> {
        self.untrusted
            .iter()
            .rev()
            .find(|(bound, _)| bound.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
    }

    fn shadows(&self, name: &str) -> bool {
        self.shadowed
            .iter()
            .any(|shadowed| shadowed.eq_ignore_ascii_case(name))
    }

    /// The values the session bound `name` to, if it knows them.
    fn value(&self, name: &str) -> Option<&[String]> {
        self.values
            .iter()
            .rev()
            .find(|(bound, _)| bound.eq_ignore_ascii_case(name))
            .map(|(_, values)| values.as_slice())
    }

    /// Bind `name` to `values`, replacing what it held.
    fn bind_value(&mut self, name: &str, values: Vec<String>) {
        self.unbind_value(name);
        self.values.push((name.to_ascii_lowercase(), values));
    }

    /// Forget the value of `name`: it holds something the analysis does not
    /// know.
    fn unbind_value(&mut self, name: &str) {
        self.values
            .retain(|(bound, _)| !bound.eq_ignore_ascii_case(name));
        self.assigned.push(name.to_ascii_lowercase());
    }

    /// Forget every content, code and value binding: something may have
    /// assigned any variable.
    fn forget_variables(&mut self) {
        self.contents.clear();
        self.untrusted.clear();
        self.values.clear();
    }

    /// After a statement the grammar did not fully read, which may have
    /// assigned any variable, so no content, code or value binding survives
    /// it, and may have changed the current location.
    fn forget_after_unread_statement(&mut self) {
        self.unread_statements += 1;
        self.forget_variables();
        self.location_moved = true;
    }

    /// Drop every binding of the variable `name`, which a statement assigns
    /// anew.
    fn forget_variable(&mut self, name: &str) {
        let assigned = |bound: &str| bound.eq_ignore_ascii_case(name);
        self.contents.retain(|(bound, _)| !assigned(bound));
        self.remote_blocks.retain(|(bound, _)| !assigned(bound));
        self.untrusted.retain(|(bound, _)| !assigned(bound));
        self.unbind_value(name);
    }

    /// The file read whose content an unquoted `$name` word holds.
    fn content(&self, word: &PsWord) -> Option<u32> {
        let name = word.text.strip_prefix('$').filter(|_| !word.quoted)?;
        self.contents
            .iter()
            .rev()
            .find(|(bound, _)| bound.eq_ignore_ascii_case(name))
            .map(|(_, slot)| *slot)
    }
}

/// The statements of one block, in order, with the brace depth of what the
/// walk has taken so far. `ps_statements` splits at every separator, also
/// inside braces, so a construct the grammar does not join (`if`, `try`,
/// `switch`, `trap`, a script-block literal) leaves its statements at a
/// depth above zero. The pipe position follows the statements taken, including
/// when a reader consumes a whole pipeline element at once.
#[derive(Clone)]
struct BlockStatements {
    statements: std::iter::Peekable<std::vec::IntoIter<(String, bool)>>,
    depth: i64,
    piped: bool,
    after_pipe: bool,
}

impl BlockStatements {
    fn new(statements: Vec<(String, bool)>) -> Self {
        Self {
            statements: statements.into_iter().peekable(),
            depth: 0,
            piped: false,
            after_pipe: false,
        }
    }

    fn peek(&mut self) -> Option<&(String, bool)> {
        self.statements.peek()
    }

    /// Whether `taken`, the statement taken last, stands at the top level of
    /// the block: no construct is open around it, and it opens or closes
    /// none itself.
    fn at_top_level(&self, taken: &str) -> bool {
        self.depth == 0 && script_blocks::brace_balance(taken) == 0
    }
}

impl Iterator for BlockStatements {
    type Item = (String, bool);

    fn next(&mut self) -> Option<Self::Item> {
        let statement = self.statements.next()?;
        self.depth += script_blocks::brace_balance(&statement.0);
        self.after_pipe = std::mem::replace(&mut self.piped, statement.1);
        Some(statement)
    }
}

/// Run each statement of `source` in order through one session. Returns
/// whether every statement was understood; a statement that was not clears
/// the session's content bindings and marks the location as moved.
fn script(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    source: &str,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    let statements = match ps_statements(source) {
        Ok(statements) => statements,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    let mut complete = true;
    let traps_errors = script_blocks::holds_trap(&statements);
    let mut statements = BlockStatements::new(statements);
    while let Some((mut source, mut piped)) = statements.next() {
        let sink = statements.after_pipe;
        // A loop or function block may open on the line after its header.
        if !piped
            && script_blocks::block_header_alone(&source)
            && statements
                .peek()
                .is_some_and(|(next, _)| next.trim_start().starts_with('{'))
            && let Some((block, block_piped)) = statements.next()
        {
            source = format!("{source} {block}");
            piped = block_piped;
        }
        // A loop, function or job whose block holds statement separators
        // was split at them; read it whole, as written.
        if opens_block_construct(&source) {
            let mut pieces = vec![(source, piped)];
            let mut joined = pieces[0].0.clone();
            while script_blocks::brace_balance(&joined) > 0
                && let Some((next, next_piped)) = statements.next()
            {
                let separator = if pieces.last().is_some_and(|(_, piped)| *piped) {
                    " | "
                } else {
                    "; "
                };
                joined.push_str(separator);
                joined.push_str(&next);
                pieces.push((next, next_piped));
            }
            let piped = pieces.last().is_some_and(|(_, piped)| *piped);
            let read = if let Some(construct) = ps_block_construct(&joined) {
                vec![(run_block_construct(builder, nest, session, construct, cwd, node, depth))]
            } else if start_job_block(&joined).is_some() {
                vec![statement(
                    builder, nest, session, &joined, piped, cwd, node, depth,
                )]
            } else {
                // Not a construct the grammar reads: each piece runs as the
                // statement it was split into.
                pieces
                    .iter()
                    .map(|(piece, piece_piped)| {
                        statement(
                            builder,
                            nest,
                            session,
                            piece,
                            *piece_piped,
                            cwd,
                            node,
                            depth,
                        )
                    })
                    .collect()
            };
            for understood in read {
                if !understood {
                    session.forget_after_unread_statement();
                    complete = false;
                }
            }
            continue;
        }
        if let Some(construct) = ps_block_construct(&source) {
            if !run_block_construct(builder, nest, session, construct, cwd, node, depth) {
                session.forget_after_unread_statement();
                complete = false;
            }
            continue;
        }
        // A flow-control keyword runs no program. Written at the top level
        // of this block, no statement after it runs, except after a `throw`
        // a `trap` of this scope takes. Inside a construct the grammar did
        // not read (an `if`, `try` or script-block literal split across
        // statements), whether it runs is unknown: the walk goes on, and
        // that construct's own statement is already unread.
        if !piped
            && !sink
            && let Some(control) = script_blocks::control_keyword_statement(&source)
        {
            if !walk_all_statement_bodies(builder, nest, session, &source, cwd, node, depth) {
                complete = false;
            }
            if control.ends_only_its_function() {
                session.function_returns += 1;
            } else {
                session.early_exits += 1;
            }
            if !statements.at_top_level(&source) {
                continue;
            }
            if !control.read {
                powershell_boundary(
                    builder,
                    node,
                    "PowerShell flow-control keyword argument is not modeled",
                );
                session.unread_statements += 1;
                complete = false;
            }
            if control.keyword == "throw" && traps_errors {
                continue;
            }
            break;
        }
        // A pipeline into `ForEach-Object { ... }` runs the block once per
        // value. A producer that opens a block is the start of a construct,
        // which is read whole above.
        if piped
            && script_blocks::brace_balance(&source) == 0
            && let Some(understood) = foreach_object_pipeline(
                builder,
                nest,
                session,
                &source,
                &mut statements,
                cwd,
                node,
                depth,
            )
        {
            if !understood {
                session.forget_after_unread_statement();
                complete = false;
            }
            continue;
        }
        // Code from outside the request piped into Invoke-Expression runs.
        if piped
            && let Some((sink, _)) = statements.peek()
            && session.runs_cmdlet(sink.trim(), "Invoke-Expression")
            && let Some(code) = code_source(builder, nest, session, &source, node)
        {
            statements.next();
            run_code_source(builder, code, node);
            session.forget_variables();
            session.location_moved = true;
            complete = false;
            continue;
        }
        // The lines Get-Content writes are the paths a Remove-Item it pipes
        // into deletes.
        if piped
            && let Some((sink, _)) = statements.peek()
            && let Some(read) = content_removal::piped_content_removal(
                builder,
                nest,
                session,
                &source,
                sink,
                cwd.filter(|_| !session.location_moved),
                node,
            )
        {
            statements.next();
            if !read {
                session.forget_after_unread_statement();
                complete = false;
            }
            continue;
        }
        // The entries Get-ChildItem lists are the items a Remove-Item it
        // pipes into deletes, and a string piped into Invoke-Expression is
        // the code it runs.
        let (source, piped) = match statements.peek().filter(|_| piped).and_then(|(sink, _)| {
            piped_removal(session, &source, sink)
                .or_else(|| piped_expression(session, &source, sink))
        }) {
            Some(rewritten) => (rewritten, statements.next().is_some_and(|(_, piped)| piped)),
            None => (source, piped),
        };
        if !statement(builder, nest, session, &source, piped, cwd, node, depth) {
            session.forget_after_unread_statement();
            complete = false;
        }
    }
    complete
}

/// `PRODUCER | ForEach-Object { BODY }`: the process block runs once per
/// value the producer emits, with `$_` and `$PSItem` bound to it, in this
/// session's scope, after a `-Begin` block and before an `-End` block
/// (`loop_values::foreach_object_blocks`). With `-Parallel` each value runs
/// in a runspace of its own. Where PRODUCER is not a list the grammar reads
/// (`list_values`), or the element's parameters are not all read, the
/// producer runs as a statement and every block is walked once with no
/// variable value known, behind a boundary, as a loop with an unread header
/// is. Whatever the element pipes on to runs as the statements that follow.
/// `statements` holds the rest of the source; the element and any
/// statements its blocks were split into are taken from it. Returns whether
/// the pipeline was fully understood, or `None` (taking nothing) where the
/// pipeline is not of this form.
#[allow(clippy::too_many_arguments)]
fn foreach_object_pipeline(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    producer: &str,
    statements: &mut BlockStatements,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> Option<bool> {
    if !statements
        .peek()
        .and_then(|(sink, _)| sink.split_whitespace().next())
        .is_some_and(|head| {
            session.runs_cmdlet(head.split('{').next().unwrap_or(head), "ForEach-Object")
        })
    {
        return None;
    }
    // A block that holds statement separators was split at them.
    let mut rest = statements.clone();
    let (mut sink, mut piped) = rest.next()?;
    while script_blocks::brace_balance(&sink) > 0
        && let Some((next, next_piped)) = rest.next()
    {
        sink.push_str(if piped { " | " } else { "; " });
        sink.push_str(&next);
        piped = next_piped;
    }
    let form = foreach_object_blocks(session, &sink)?;
    *statements = rest;
    let redirected = construct_redirections(builder, nest, session, form.redirections, cwd, node);
    let values = if form.read {
        list_values(builder, nest, session, producer, node)
    } else {
        None
    };
    let Some(values) = values else {
        statement(builder, nest, session, producer, true, cwd, node, depth);
        powershell_boundary(
            builder,
            node,
            if form.read {
                "PowerShell ForEach-Object input is not modeled"
            } else {
                "PowerShell ForEach-Object parameters are not modeled"
            },
        );
        session.values.clear();
        for block in form.blocks() {
            script(builder, nest, session, block, cwd, node, depth);
        }
        session.values.clear();
        return Some(false);
    };
    if form.parallel {
        // A runspace starts with none of this session's state.
        let location = cwd.filter(|_| !session.location_moved);
        let mut complete = redirected;
        for value in values {
            if nest.budget.timed_out() {
                builder.note_deadline();
                return Some(false);
            }
            let mut runspace = Session::default();
            for variable in PIPELINE_VALUE_VARIABLES {
                runspace.bind_value(variable, vec![value.clone()]);
            }
            for block in &form.process {
                complete &= script(builder, nest, &mut runspace, block, location, node, depth);
            }
            complete &= !runspace.unread_job_statements;
        }
        return Some(complete);
    }
    let previous = PIPELINE_VALUE_VARIABLES
        .iter()
        .map(|variable| session.value(variable).map(<[String]>::to_vec))
        .collect::<Vec<_>>();
    let mut complete = redirected;
    if let Some(begin) = form.begin {
        complete &= script(builder, nest, session, begin, cwd, node, depth);
    }
    complete &= walk_loop_values(
        builder,
        nest,
        session,
        PIPELINE_VALUE_VARIABLES,
        values,
        false,
        &form.process.join("; "),
        cwd,
        node,
        depth,
    );
    // `$_` holds the outer pipeline's value again once the blocks are done.
    for (variable, previous) in PIPELINE_VALUE_VARIABLES.iter().zip(previous) {
        match previous {
            Some(values) => session.bind_value(variable, values),
            None => session.unbind_value(variable),
        }
    }
    if let Some(end) = form.end {
        complete &= script(builder, nest, session, end, cwd, node, depth);
    }
    Some(complete)
}

/// The redirections written after a construct's closing bracket
/// (`script_blocks::trailing_redirections`), as a statement's own
/// redirections are: each writes the file it names. Returns whether every
/// redirection was understood.
fn construct_redirections(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &Session,
    redirections: &str,
    cwd: Option<&str>,
    node: ProvenanceRef,
) -> bool {
    if redirections.trim().is_empty() {
        return true;
    }
    let mut parsed = match ps_statement_words(redirections) {
        Ok(parsed) => parsed,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    if !expand_environment_words(builder, nest, session, false, &mut parsed, node) {
        return false;
    }
    let location = cwd.filter(|_| !session.location_moved);
    parsed
        .redirections
        .iter()
        .fold(true, |complete, redirection| {
            redirected_write(builder, nest, redirection, location, node).is_ok() && complete
        })
}

/// `Get-ChildItem PATH | Remove-Item` as the one Remove-Item that deletes the
/// same items: every entry of PATH, which is the current directory when the
/// listing names none. Only switches that leave the listed directory unchanged
/// are read; a filter is dropped, so the removal names a superset.
fn piped_removal(session: &Session, listing: &str, sink: &str) -> Option<String> {
    let listing = ps_statement_words(listing).ok()?;
    let sink = ps_statement_words(sink).ok()?;
    if !listing.redirections.is_empty() || !sink.redirections.is_empty() {
        return None;
    }
    let (lister, listed) = listing.words.split_first()?;
    let (remover, switches) = sink.words.split_first()?;
    let lists = lists_child_items(session, lister);
    if !lists || remover.quoted || !session.runs_cmdlet(&remover.text, "Remove-Item") {
        return None;
    }
    let switch = |word: &PsWord, names: &[&str]| {
        !word.quoted
            && names
                .iter()
                .any(|name| word.text.eq_ignore_ascii_case(name))
    };
    let mut path = None;
    let mut recursive = false;
    let mut listed = listed.iter();
    while let Some(word) = listed.next() {
        if switch(word, &["-Recurse", "-r"]) {
            recursive = true;
        } else if switch(word, &["-Force", "-File", "-Directory"]) {
        } else if switch(word, &["-Path", "-LiteralPath"]) {
            path = Some(listed.next()?);
        } else if word.quoted || !word.text.starts_with('-') {
            path = Some(word);
        } else {
            return None;
        }
        if path.is_some_and(|path| !path.elements.is_empty() || path.text.contains(['\'', '"'])) {
            return None;
        }
    }
    let mut removal = String::from("Remove-Item -Force");
    for word in switches {
        if switch(word, &["-Recurse", "-r"]) {
            recursive = true;
        } else if !switch(word, &["-Force", "-fo"]) {
            return None;
        }
    }
    if recursive {
        removal.push_str(" -Recurse");
    }
    let (quote, directory) = match path {
        Some(path) if path.expandable => ('"', path.text.trim_end_matches(['\\', '/'])),
        Some(path) => ('\'', path.text.trim_end_matches(['\\', '/'])),
        None => ('\'', "."),
    };
    Some(format!("{removal} -Path {quote}{directory}\\*{quote}"))
}

/// The names that run Get-ChildItem. `ls` is its built-in alias on Windows
/// (about_Aliases) and names the native program elsewhere, so it is read
/// as Get-ChildItem only where a listing of an item path is the question:
/// a listing piped into Remove-Item, or one of the `Env:` drive.
const CHILD_ITEM_LISTERS: &[&str] = &["Get-ChildItem", "gci", "dir", "ls"];

/// Whether `word` names Get-ChildItem as a command the session left alone.
fn lists_child_items(session: &Session, word: &PsWord) -> bool {
    !word.quoted
        && !session.shadows(&word.text)
        && CHILD_ITEM_LISTERS
            .iter()
            .any(|name| word.text.eq_ignore_ascii_case(name))
}

/// `'CODE' | Invoke-Expression`, or `Write-Output 'CODE' | iex`, as the one
/// `Invoke-Expression 'CODE'` that runs the same string, keeping the source's
/// and the sink's redirections. Only one quoted string is read, and only while
/// it still reaches the sink: a source that sends its success output
/// elsewhere runs nothing. Anything else the source writes stays unmodeled.
fn piped_expression(session: &Session, source: &str, sink: &str) -> Option<String> {
    let sink = sink.trim();
    let [invoker] = &ps_statement_words(sink).ok()?.words[..] else {
        return None;
    };
    if invoker.quoted || !session.runs_cmdlet(&invoker.text, "Invoke-Expression") {
        return None;
    }
    let sink_redirections = sink.strip_prefix(invoker.text.as_str())?;
    let source = source.trim();
    let parsed = ps_statement_words(source).ok()?;
    // The string and the source's redirections, in the order written, are
    // what is left once a writer is dropped; Invoke-Expression takes them as
    // they stand.
    let arguments = match &parsed.words[..] {
        [_] => source,
        [writer, _] if !writer.quoted && session.runs_cmdlet(&writer.text, "Write-Output") => {
            source.strip_prefix(writer.text.as_str())?.trim_start()
        }
        _ => return None,
    };
    let string = parsed.words.last()?;
    let reaches_sink = parsed
        .redirections
        .iter()
        .all(|redirection| !redirection.diverts_success);
    (string.leading_quote && string.elements.is_empty() && reaches_sink)
        .then(|| format!("{} {arguments}{sink_redirections}", invoker.text))
}

/// `[System.IO.Directory]::Delete('PATH', $true)` and
/// `[System.IO.File]::Delete('PATH')` as the Remove-Item that deletes the same
/// path. Only a path written as one literal string is read.
fn dotnet_removal(statement: &str) -> Option<String> {
    let statement = statement.trim();
    let lower = statement.to_ascii_lowercase();
    let arguments = ["[system.io.", "[io."]
        .iter()
        .find_map(|namespace| lower.strip_prefix(namespace))
        .and_then(|call| {
            call.strip_prefix("directory]::delete(")
                .or_else(|| call.strip_prefix("file]::delete("))
        })?;
    let arguments = statement[statement.len() - arguments.len()..].strip_suffix(')')?;
    let quote = arguments
        .chars()
        .next()
        .filter(|quote| matches!(quote, '\'' | '"'))?;
    let (path, after) = arguments[1..].split_once(quote)?;
    if path.contains(['$', '`']) {
        return None;
    }
    let recursive = match after.trim().strip_prefix(',').map(str::trim) {
        None if after.trim().is_empty() => false,
        Some(flag) if flag.eq_ignore_ascii_case("$true") => true,
        Some(flag) if flag.eq_ignore_ascii_case("$false") => false,
        _ => return None,
    };
    Some(format!(
        "Remove-Item -Force{} -LiteralPath {quote}{path}{quote}",
        if recursive { " -Recurse" } else { "" }
    ))
}

/// The common parameters that store a cmdlet's output or messages in a
/// variable (about_CommonParameters).
const VARIABLE_PARAMETERS: &[&str] = &[
    "OutVariable",
    "ErrorVariable",
    "WarningVariable",
    "InformationVariable",
    "PipelineVariable",
];

/// Drop the content bindings that a bound cmdlet's variable-writing common
/// parameters replace once it has run. A `+name` value appends, so the
/// variable keeps its content. A variable name the grammar cannot read may
/// replace any binding, which is a boundary.
fn variable_writes(
    builder: &mut PlanBuilder,
    session: &mut Session,
    bound: &PsBoundParameters,
    node: ProvenanceRef,
) -> bool {
    let mut complete = true;
    for parameter in VARIABLE_PARAMETERS {
        let Some(values) = bound.values(parameter) else {
            continue;
        };
        let name = match values {
            [value] => value
                .strip_prefix('+')
                .map_or((false, value.as_str()), |name| (true, name)),
            _ => (false, ""),
        };
        match name {
            // Appending keeps a file's content in the variable, but the
            // values it held are no longer all it holds.
            (true, name) if identifier(name) => session.unbind_value(name),
            (false, name) if identifier(name) => session.forget_variable(name),
            _ => {
                session.forget_variables();
                powershell_boundary(
                    builder,
                    node,
                    "PowerShell common parameter writes a variable the grammar cannot name",
                );
                complete = false;
            }
        }
    }
    complete
}

/// Whether `name` is a plain variable name.
fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// Whether a word is an unquoted `$name` naming a variable the script
/// assigns itself.
fn session_variable(word: &PsWord) -> bool {
    !word.quoted
        && word.text.strip_prefix('$').is_some_and(|name| {
            identifier(name) && matches!(ps_variable(name), Some((PsVariable::Session, _)))
        })
}

/// Whether a word is one whole session variable or an indexed value whose
/// contents this invocation does not establish.
fn unestablished_session_word(word: &PsWord) -> bool {
    word.text.strip_prefix('$').is_some_and(|name| {
        ps_variable(name).is_some_and(|(variable, length)| {
            matches!(variable, PsVariable::Session)
                && (length == name.len() || variable_index(&name[length..]))
        })
    })
}

/// The PowerShell unsupported boundary without a detail: unrecognized
/// arguments over every known domain. Callers set the detail or the limit.
fn powershell_unsupported_boundary(node: ProvenanceRef) -> Boundary {
    Boundary {
        reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
        class: BoundaryClass::Unsupported,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: KNOWN_DOMAINS
            .iter()
            .map(|domain| Domain::new(*domain))
            .collect(),
        provenance: vec![node],
        limit: None,
        detail: None,
    }
}

/// Record the PowerShell unsupported boundary with `detail`, which states
/// what the grammar did not read.
fn powershell_boundary(builder: &mut PlanBuilder, node: ProvenanceRef, detail: &str) {
    let mut boundary = powershell_unsupported_boundary(node);
    boundary.detail = Some(detail.into());
    builder.boundary(boundary);
}

/// Run one statement. `piped` says its output feeds the next pipeline
/// element. Returns whether the statement was fully understood.
#[allow(clippy::too_many_arguments)]
fn statement(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    statement: &str,
    piped: bool,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    // A function or filter definition replaces whatever its name resolved
    // to. Its body runs only when called, and a call to it is refused below.
    if let Some(name) = ps_function_definition(statement) {
        session.define_function(name);
        powershell_boundary(
            builder,
            node,
            "PowerShell function definition is not modeled",
        );
        return false;
    }
    let removal = dotnet_removal(statement);
    let statement = removal.as_deref().unwrap_or(statement);
    // The power, storage, service and scheduled-task cmdlets are modeled as
    // a whole statement rather than through the command grammar below.
    let cmdlet_statement = call_operator_cmdlet_statement(statement);
    let cmdlet_statement = cmdlet_statement.as_ref();
    if crate::models::system::powershell_power(builder, cmdlet_statement, node) {
        return true;
    }
    // The storage, service and scheduled-task cmdlets are read after the
    // built-in aliases (`spsv`) and unless the script redefined them.
    let head = cmdlet_statement
        .split_ascii_whitespace()
        .next()
        .unwrap_or_default();
    let command = resolved_command(head);
    if !session.shadows(head)
        && !session.shadows(command)
        && (crate::models::system::powershell_storage(builder, cmdlet_statement, node)
            || crate::models::system::powershell_service_cmdlet(
                builder,
                command,
                cmdlet_statement,
                node,
            )
            || crate::models::system::powershell_scheduled_task_cmdlet(
                builder,
                command,
                cmdlet_statement,
                node,
            ))
    {
        return true;
    }
    if let Some(complete) = webclient_download(builder, nest, statement, node) {
        return complete;
    }
    if let Some(code) = invoked_code_source(builder, nest, session, statement, node).or_else(|| {
        invoked_scriptblock_content(builder, nest, session, statement, node).map(
            |block| match block {
                DownloadExpression::Content(url) => CodeSource::Download(url),
                DownloadExpression::Saturated => CodeSource::Saturated,
            },
        )
    }) {
        run_code_source(builder, code, node);
        return false;
    }
    // An assignment replaces what the variable held before. Only the output
    // of Get-Content is modeled; any other command stays a boundary below.
    if let Some((name, command)) = assignment(statement) {
        session.forget_variable(name);
        // A connection, or code from outside the request, that a later
        // statement may read or run.
        if !piped {
            if let Some(connect) = connection_value(builder, session, command, node) {
                session.untrusted.push((
                    name.to_ascii_lowercase(),
                    UntrustedValue::Connection(connect),
                ));
                return true;
            }
            if let Some(code) = code_source(builder, nest, session, command, node) {
                if matches!(code, CodeSource::Download(None)) {
                    powershell_boundary(
                        builder,
                        node,
                        "PowerShell assignment download URI is not established",
                    );
                    return false;
                }
                let saturated = matches!(code, CodeSource::Saturated);
                if let Some(source) = code_source_effect(builder, &code, node) {
                    session
                        .untrusted
                        .push((name.to_ascii_lowercase(), UntrustedValue::Code(source)));
                }
                return !saturated;
            }
        }
        // A list the grammar reads binds its values, except to an automatic
        // variable PowerShell sets again itself. Where the statement pipes
        // on, the variable holds the pipeline's output instead.
        if !piped
            && !automatic_variable(name)
            && let Some(values) = list_values(builder, nest, session, command, node)
        {
            session.bind_value(name, values);
            return true;
        }
        // The block only compiles here; a later statement may run it.
        if let Some((argument, after)) = scriptblock_create(command)
            && after.trim().is_empty()
            && let Some(DownloadExpression::Content(url)) =
                remote_content(builder, nest, session, argument, node)
        {
            session.remote_blocks.push((name.to_ascii_lowercase(), url));
        }
        if let Some(complete) =
            content_assignment(builder, nest, session, name, command, piped, cwd, node)
        {
            return complete;
        }
        // A preference variable set to a constant changes only how later
        // commands report and stop; it writes nothing.
        if !piped && preference(name) && constant_value(command) {
            return true;
        }
        match evaluated_statement_bodies(command) {
            Ok(subexpressions) if !subexpressions.is_empty() => {
                let mut complete = true;
                for body in subexpressions {
                    complete &=
                        walk_nested_statements(builder, nest, session, body, cwd, node, depth);
                }
                if whole_evaluated_statements(command) {
                    return complete;
                }
                powershell_boundary(
                    builder,
                    node,
                    "PowerShell assignment expression around a subexpression is not modeled",
                );
                return false;
            }
            Err(detail) => {
                powershell_boundary(builder, node, detail);
                return false;
            }
            _ => {}
        }
    }
    if assigns_environment(statement) {
        let nested = walk_all_statement_bodies(builder, nest, session, statement, cwd, node, depth);
        let assigned = environment_assignment(builder, nest, statement, node)
            .expect("the environment assignment shape was checked");
        return nested && assigned;
    }
    // A background job runs its script block in a process of its own.
    if let Some(body) = start_job_block(statement)
        && let Some(head) = statement.split_whitespace().next()
        && session.runs_cmdlet(head, "Start-Job")
    {
        return start_job(builder, nest, session, body, node, depth);
    }
    let (call, statement) = call_operator_operand(statement);
    let mut parsed = match ps_command_words(statement) {
        Ok(parsed) => parsed,
        Err(detail) => {
            walk_all_statement_bodies(builder, nest, session, statement, cwd, node, depth);
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    let mut complete = walk_unowned_statement_bodies(
        builder,
        nest,
        session,
        statement,
        &parsed.words,
        cwd,
        node,
        depth,
    );
    // A statement that is one string or one `$env:` value alone is an
    // expression: PowerShell writes its value to the success stream.
    let expression = !call
        && matches!(&parsed.words[..], [value] if value.leading_quote
            || value.text.strip_prefix('$').and_then(ps_variable).is_some_and(
                |(variable, length)| matches!(variable, PsVariable::Environment(_))
                    && length == value.text.len() - 1));
    // Any other statement that opens with a variable or an increment
    // (`$i++`, `++$i`, `$i += 1`, `$x -eq 1`) is an expression, never a
    // command, and may change the variable it names.
    if !call
        && !expression
        && parsed.words.first().is_some_and(|head| {
            !head.leading_quote
                && (head.text.starts_with('$')
                    || head.text.starts_with("++")
                    || head.text.starts_with("--"))
        })
    {
        walk_argument_statement_bodies(
            builder,
            nest,
            session,
            &parsed.words[1..],
            cwd,
            node,
            depth,
        );
        powershell_boundary(
            builder,
            node,
            "PowerShell expression statement is not modeled",
        );
        return false;
    }
    // A web request reads its own `$name` arguments, so it can still send a
    // body whose content is unknown.
    let requests_web = parsed.words.first().is_some_and(runs_web_request);
    let expanded =
        expand_environment_words(builder, nest, session, requests_web, &mut parsed, node);
    for word in &mut parsed.words {
        word.source_value_producers.extend(
            nest.source_value_producers_in_statement_word(statement, word.source_range.clone()),
        );
        word.source_value_producers.sort();
        word.source_value_producers.dedup();
    }
    let printed = !parsed
        .redirections
        .iter()
        .any(PsRedirection::withholds_success);
    // A printed argument keeps the reads it evaluated even when a sibling
    // argument or part of its own string has an unknown value.
    if expression && printed {
        print_environment_reads(builder, &parsed.words);
    } else if let Some((head, arguments)) = parsed.words.split_first() {
        let command = resolved_command(&head.text);
        if head.expansion == PsExpansion::Text
            && (!head.quoted || call)
            && !session.shadows(&head.text)
            && !session.shadows(command)
            && (command.eq_ignore_ascii_case("Write-Host")
                || printed && command.eq_ignore_ascii_case("Write-Output"))
        {
            print_environment_reads(builder, arguments);
        }
    }
    // Unknown arguments still reach the command. Its binder or native model
    // weighs the unknown word alongside every established argument.
    complete &= expanded;
    let location = cwd.filter(|_| !session.location_moved);
    // The files the success stream writes, which a launched program's
    // stdout fills.
    let mut stdout_writes = Vec::new();
    for redirection in &parsed.redirections {
        match redirected_write(builder, nest, redirection, location, node) {
            Ok(Some(write)) if redirection.diverts_success => stdout_writes.push(write),
            Ok(_) => {}
            Err(()) => complete = false,
        }
    }
    let Some(head) = parsed.words.first() else {
        // A statement that only redirects still creates the file it names.
        return complete;
    };
    if expression && head.expansion == PsExpansion::Text && head.elements.is_empty() {
        return complete;
    }
    // A command name computed by a subexpression is not modeled.
    if head.expansion != PsExpansion::Text {
        refused_expansion(builder, node, &head.expansion);
        return false;
    }
    if head.quoted && !call {
        walk_argument_statement_bodies(
            builder,
            nest,
            session,
            &parsed.words[1..],
            cwd,
            node,
            depth,
        );
        powershell_boundary(
            builder,
            node,
            "PowerShell command name is a quoted expression",
        );
        return false;
    }
    let arguments = &parsed.words[1..];
    let command = resolved_command(&head.text);
    // A location command or script moves the location only once it runs;
    // the command itself starts where the session is.
    let moves = moves_location(&head.text);
    // A function the source defined runs its body. Its arguments are
    // evaluated first, and a subexpression among them runs a command; the
    // walk reads only literal arguments, which the body sees in `$args`.
    if !head.quoted
        && !call
        && let Some(body) = called_function(session, &head.text).map(str::to_string)
    {
        complete &=
            walk_argument_statement_bodies(builder, nest, session, arguments, cwd, node, depth);
        if let Some(word) = arguments
            .iter()
            .find(|argument| argument.expansion != PsExpansion::Text)
        {
            refused_expansion(builder, node, &word.expansion);
            return false;
        }
        return call_function(builder, nest, session, &head.text, &body, cwd, node, depth)
            && complete;
    }
    if session.shadows(&head.text) || session.shadows(command) {
        walk_argument_statement_bodies(builder, nest, session, arguments, cwd, node, depth);
        powershell_boundary(
            builder,
            node,
            "PowerShell command is redefined earlier in the source",
        );
        return false;
    }
    let launches = builder.effects_len();
    let dispatched = dispatch_command(
        builder,
        nest,
        session,
        command,
        &parsed.words,
        requests_web,
        printed,
        cwd,
        node,
        depth,
    );
    // A pipeline consumer can print its input, so nested stdout follows the
    // same disclosure rule as the success stream of Write-Output.
    builder.route_program_environment_output(launches, printed);
    if !stdout_writes.is_empty() {
        let words = parsed
            .words
            .iter()
            .map(|word| match word.expansion {
                PsExpansion::Unestablished | PsExpansion::Subexpression => {
                    Word::new(vec![crate::word::WordPart::Unknown])
                }
                _ => Word::literal(word.text.clone()),
            })
            .collect::<Vec<_>>();
        let end = builder.effects_len() as u32;
        redirected_launch_output(
            builder,
            nest,
            &words,
            launches as u32,
            end,
            &stdout_writes,
            node,
        );
    }
    // A cmdlet writes its common-parameter variables once it has run, so the
    // request above still read what they held before.
    let written = cmdlet(command)
        .and_then(|cmdlet| read_cmdlet_parameters(arguments, cmdlet).ok())
        .is_none_or(|bound| variable_writes(builder, session, &bound, node));
    if moves {
        session.location_moved = true;
    }
    // A dot-sourced function or script runs in this scope, and any script
    // may assign a global variable, so no variable value survives it.
    if runs_in_session(&head.text) {
        session.forget_variables();
    }
    dispatched && written && complete
}

/// Whether a command may change the current location: the location cmdlets
/// and their aliases, and a script, which runs in the same session.
fn moves_location(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "set-location"
            | "push-location"
            | "pop-location"
            | "cd"
            | "chdir"
            | "sl"
            | "pushd"
            | "popd"
            | "."
    ) || name.ends_with(".ps1")
}

/// Whether a command runs code that may assign this session's variables:
/// the dot-source operator `.`, or a script (`*.ps1`), which may assign a
/// global variable.
fn runs_in_session(name: &str) -> bool {
    name == "." || name.to_ascii_lowercase().ends_with(".ps1")
}

/// The command a name runs, after the built-in aliases.
/// Whether a statement's head names `Invoke-WebRequest` or
/// `Invoke-RestMethod`, by name or alias.
pub(super) fn runs_web_request(head: &PsWord) -> bool {
    let command = resolved_command(&head.text);
    command.eq_ignore_ascii_case("Invoke-WebRequest")
        || command.eq_ignore_ascii_case("Invoke-RestMethod")
}

fn resolved_command(name: &str) -> &str {
    ALIASES
        .iter()
        .find(|(alias, _)| alias.eq_ignore_ascii_case(name))
        .map_or(name, |(_, cmdlet)| *cmdlet)
}

/// The parameters of a cmdlet this grammar binds.
fn cmdlet(command: &str) -> Option<&'static Cmdlet> {
    let named = |name: &str| command.eq_ignore_ascii_case(name);
    if let Some(file) = FILE_CMDLETS
        .iter()
        .find(|file| file.cmdlet.name.eq_ignore_ascii_case(command))
    {
        return Some(&file.cmdlet);
    }
    Some(match () {
        _ if named("Remove-Item") => &REMOVE_ITEM,
        _ if named("Copy-Item") => &COPY_ITEM,
        _ if named("Move-Item") => &MOVE_ITEM,
        _ if named("Rename-Item") => &RENAME_ITEM,
        _ if named("New-Item") => &NEW_ITEM,
        _ if named("Compress-Archive") => &COMPRESS_ARCHIVE,
        _ if named("Set-ItemProperty") => &SET_ITEM_PROPERTY,
        _ if named("New-ItemProperty") => &NEW_ITEM_PROPERTY,
        _ if named("Remove-ItemProperty") => &REMOVE_ITEM_PROPERTY,
        _ if named("Invoke-WebRequest") || named("Invoke-RestMethod") => &WEB_REQUEST,
        _ if named("Start-Process") => &START_PROCESS,
        _ if named("Set-Alias") || named("New-Alias") => &SET_ALIAS,
        _ if named("Write-Output") => &WRITE_OUTPUT,
        _ if named("Write-Host") => &WRITE_HOST,
        _ if named("Set-Location") => &SET_LOCATION,
        _ => return registry_read_cmdlet(command),
    })
}

/// Mark the environment reads `words` hold as printed: their values reach
/// the invocation's output.
fn print_environment_reads(builder: &mut PlanBuilder, words: &[PsWord]) {
    for read in words.iter().flat_map(|word| &word.environment_reads) {
        builder.mark_program_environment_output(*read);
    }
    for producer in words.iter().flat_map(|word| &word.source_value_producers) {
        for read in builder.pending_flow_stage_effects(producer.stage).to_vec() {
            if builder.effect_operation(read as usize) == Some("environment.read") {
                builder.note_program_environment_output(read);
            }
        }
    }
}

/// Run one parsed command: `ps_statement_words` is its name followed by its
/// arguments. `printed` says whether its success stream reaches the
/// invocation's output (or a pipe) rather than a file or `$null`.
#[allow(clippy::too_many_arguments)]
fn dispatch_command(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    command: &str,
    words: &[PsWord],
    requests_web: bool,
    printed: bool,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    let arguments = &words[1..];
    let location = cwd.filter(|_| !session.location_moved);
    let file = FILE_CMDLETS
        .iter()
        .find(|file| file.cmdlet.name.eq_ignore_ascii_case(command));
    if !requests_web
        && arguments
            .iter()
            .any(|argument| session.content(argument).is_some())
    {
        powershell_boundary(
            builder,
            node,
            "PowerShell file content variable reaches an unmodeled parameter",
        );
        return false;
    }
    let removes = command.eq_ignore_ascii_case("Remove-Item");
    let native_program = !command.contains('-') && cmdlet(command).is_none();
    let writes_output = command.eq_ignore_ascii_case("Write-Output");
    let writes_host = command.eq_ignore_ascii_case("Write-Host");
    let mut complete = true;
    let mut dispatchable = true;
    // Whether a refused argument already recorded this invocation's
    // boundary while dispatch continued.
    let mut argument_refused = false;
    let removal_content_argument = removes
        .then(|| content_removal::content_argument_index(session, arguments))
        .flatten();
    let request_content_argument = requests_web
        .then(|| web_requests::content_subexpression_argument(session, arguments))
        .flatten();
    for (index, argument) in arguments.iter().enumerate() {
        if argument.expansion == PsExpansion::Subexpression {
            // Native arguments, web request bodies and the lines Remove-Item
            // deletes (`content_removal`) bind the read to their own
            // consumer. Other commands still evaluate the argument first.
            if native_program
                || request_content_argument == Some(index)
                || removal_content_argument == Some(index)
            {
                continue;
            }
            let disclosed = writes_host || !writes_output || printed;
            if (writes_output || writes_host)
                && let Some((read, _)) = content_subexpression(
                    builder, nest, session, argument, location, node, disclosed,
                )
            {
                complete &= read;
                continue;
            }
            if argument.runs_nested_statements {
                complete &= walk_nested_statements(
                    builder,
                    nest,
                    session,
                    &argument.text,
                    cwd,
                    node,
                    depth,
                );
                if writes_output || writes_host {
                    continue;
                }
                refused_expansion(builder, node, &argument.expansion);
                argument_refused = true;
                complete = false;
                continue;
            }
            refused_expansion(builder, node, &argument.expansion);
            complete = false;
            dispatchable = false;
        } else if matches!(argument.expansion, PsExpansion::OneOf(_)) && file.is_none() && !removes
        {
            refused_expansion(builder, node, &argument.expansion);
            complete = false;
            dispatchable = false;
        } else if argument.expansion == PsExpansion::Unestablished
            && unestablished_session_word(argument)
        {
            refused_expansion(builder, node, &argument.expansion);
            argument_refused = true;
            complete = false;
        }
    }
    if !dispatchable {
        return false;
    }
    // A registry provider path takes these cmdlets from the filesystem
    // provider; the words reaching it hold their text, as checked above.
    if let Some(read) = registry_provider_command(builder, command, arguments, node) {
        return read && complete;
    }
    // So does an `Env:` drive path, from the environment provider.
    let environment_reader = if lists_child_items(session, &words[0]) {
        Some(&GET_CHILD_ITEM)
    } else if command.eq_ignore_ascii_case("Get-Item") {
        Some(&GET_ITEM)
    } else {
        file.filter(|file| file.cmdlet.name == "Get-Content")
            .map(|file| &file.cmdlet)
    };
    if let Some(read) = environment_reader
        .and_then(|reader| environment_provider_read(builder, reader, arguments, printed, node))
    {
        return read && complete;
    }
    if let Some(file) = file {
        return file_cmdlet(builder, nest, arguments, location, node, file, true).0 && complete;
    }
    if removes {
        if let Some(read) = content_removal::removal_of_content_argument(
            builder, nest, session, arguments, location, node,
        ) {
            return read && complete;
        }
        return remove_item(builder, nest, session, arguments, location, node) && complete;
    }
    if command.eq_ignore_ascii_case("Copy-Item")
        || command.eq_ignore_ascii_case("Move-Item")
        || command.eq_ignore_ascii_case("Rename-Item")
    {
        return copy_or_move_item(builder, nest, arguments, location, node, command) && complete;
    }
    if command.eq_ignore_ascii_case("New-Item") {
        return new_item(builder, nest, arguments, location, node) && complete;
    }
    if command.eq_ignore_ascii_case("Compress-Archive") {
        return compress_archive(builder, nest, arguments, location, node) && complete;
    }
    if requests_web {
        return web_request(builder, nest, session, arguments, location, node) && complete;
    }
    if command.eq_ignore_ascii_case("Start-Process") {
        return start_process(builder, nest, session, arguments, cwd, node, depth) && complete;
    }
    if command.eq_ignore_ascii_case("Set-Alias") || command.eq_ignore_ascii_case("New-Alias") {
        return set_alias(builder, session, arguments, node) && complete;
    }
    if command.eq_ignore_ascii_case("Invoke-Expression") {
        return invoke_expression(builder, nest, session, arguments, cwd, node, depth) && complete;
    }
    // The output cmdlets' arguments are bound for the variables they write.
    // The caller has already followed their output and any location change.
    if let Some(cmdlet) = [&WRITE_OUTPUT, &WRITE_HOST, &SET_LOCATION]
        .into_iter()
        .find(|cmdlet| cmdlet.name.eq_ignore_ascii_case(command))
    {
        return match bind_cmdlet_parameters(builder, node, arguments, cmdlet) {
            Ok(bound) => !bound.has_unknown(),
            Err(detail) => {
                powershell_boundary(builder, node, detail);
                false
            }
        } && complete;
    }
    // PowerShell resolves a name as an alias, then a function or cmdlet, and
    // only then a program on the path (about_Command_Precedence). A Verb-Noun
    // name this grammar does not model stays a boundary instead of becoming a
    // program invocation the command models would read with another grammar.
    // A refused argument already recorded the same invocation-wide boundary,
    // and names the unknown more precisely: for a cmdlet a whole-statement
    // model read first (`Stop-Computer $args`), the cmdlet is modeled.
    if command.contains('-') {
        if !argument_refused {
            powershell_boundary(
                builder,
                node,
                "PowerShell cmdlet is outside the modeled grammar",
            );
        }
        return false;
    }
    // A relative Windows PATH entry needs the current location, which this
    // grammar no longer knows after a location-changing statement.
    let program_cwd = if nest.path_platform == effinterp_proto::PathPlatform::Windows {
        location
    } else {
        cwd
    };
    // An argument computed by a subexpression, or holding an environment
    // value, is produced before the program starts.
    if words.iter().any(|word| {
        word.expansion == PsExpansion::Subexpression
            || !word.environment_reads.is_empty()
            || !word.source_value_producers.is_empty()
    }) {
        return captured_program(builder, nest, session, words, program_cwd, node, depth)
            && complete;
    }
    program(builder, nest, words, program_cwd, node, depth) && complete
}

/// `$name = COMMAND`: the variable a statement assigns and the command whose
/// output it stores.
fn assignment(statement: &str) -> Option<(&str, &str)> {
    let rest = statement.trim_start().strip_prefix('$')?;
    let end = rest
        .find(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .unwrap_or(rest.len());
    let (name, rest) = rest.split_at(end);
    let command = rest.trim_start().strip_prefix('=')?;
    (matches!(ps_variable(name), Some((PsVariable::Session, _))) && !command.starts_with('='))
        .then_some((name, command))
}

/// The automatic variables (about_Automatic_Variables) PowerShell itself
/// sets again as a script runs, so a value the script assigns them does not
/// last.
const AUTOMATIC_VARIABLES: &[&str] = &[
    "_",
    "args",
    "Error",
    "Event",
    "EventArgs",
    "foreach",
    "input",
    "LASTEXITCODE",
    "Matches",
    "MyInvocation",
    "PSBoundParameters",
    "PSCmdlet",
    "PSCommandPath",
    "PSItem",
    "PSScriptRoot",
    "PWD",
    "Sender",
    "StackTrace",
    "switch",
    "this",
];

/// Whether `name` is an automatic variable (`AUTOMATIC_VARIABLES`), whose
/// value PowerShell sets again as the script runs.
fn automatic_variable(name: &str) -> bool {
    AUTOMATIC_VARIABLES
        .iter()
        .any(|automatic| automatic.eq_ignore_ascii_case(name))
}

/// The preference variables (about_Preference_Variables) that govern how
/// commands report progress and errors.
fn preference(name: &str) -> bool {
    [
        "ErrorActionPreference",
        "ProgressPreference",
        "VerbosePreference",
        "WarningPreference",
        "InformationPreference",
        "DebugPreference",
    ]
    .iter()
    .any(|preference| preference.eq_ignore_ascii_case(name))
}

/// Whether an assigned value is a constant: a single-quoted string, or one
/// double-quoted or bare word with no expansion or expression.
fn constant_value(value: &str) -> bool {
    let value = value.trim();
    let inner = match value.as_bytes().first() {
        Some(b'\'') | Some(b'"') => value
            .strip_prefix(&value[..1])
            .and_then(|rest| rest.strip_suffix(&value[..1])),
        _ => Some(value),
    };
    inner.is_some_and(|inner| {
        !inner.is_empty()
            && inner
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
    })
}

/// `$name = Get-Content PATH` reads PATH into the variable instead of the
/// output. Returns `None` when the command is not Get-Content. Where the
/// command pipes into another, the variable holds the pipeline's final
/// output instead, which is not modeled: the read stays and nothing binds.
#[allow(clippy::too_many_arguments)]
fn content_assignment(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    name: &str,
    command: &str,
    piped: bool,
    cwd: Option<&str>,
    node: ProvenanceRef,
) -> Option<bool> {
    let (complete, reads) = content_read(builder, nest, session, command, cwd, node, false)?;
    if piped {
        powershell_boundary(
            builder,
            node,
            "PowerShell assignment captures the output of a pipeline",
        );
        return Some(false);
    }
    if let [read] = reads[..] {
        session.contents.push((name.to_string(), read));
    }
    Some(complete)
}

/// The file reads of a command that is Get-Content alone (`Get-Content PATH`,
/// `gc PATH`). Their disclosure follows the consumer of the command's output.
/// Returns coverage and the read slots, or `None` for any other command.
fn content_read(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    command: &str,
    cwd: Option<&str>,
    node: ProvenanceRef,
    disclosed: bool,
) -> Option<(bool, Vec<u32>)> {
    let mut parsed = ps_statement_words(command).ok()?;
    let head = parsed.words.first()?;
    let cmdlet = resolved_command(&head.text);
    let file = FILE_CMDLETS.iter().find(|file| {
        file.cmdlet.name.eq_ignore_ascii_case(cmdlet) && file.operation == "filesystem.read"
    })?;
    if head.quoted
        || !parsed.redirections.is_empty()
        || session.shadows(&head.text)
        || session.shadows(cmdlet)
    {
        return None;
    }
    let expanded = expand_environment_words(builder, nest, session, false, &mut parsed, node);
    let arguments = &parsed.words[1..];
    let location = cwd.filter(|_| !session.location_moved);
    let (complete, reads) = file_cmdlet(builder, nest, arguments, location, node, file, disclosed);
    // The cmdlet's own variable writes land before its output is stored, so
    // `$c = Get-Content PATH -OutVariable c` still holds PATH.
    let written = read_cmdlet_parameters(arguments, &file.cmdlet)
        .is_ok_and(|bound| variable_writes(builder, session, &bound, node));
    Some((expanded && complete && written, reads))
}

/// Run the statements PowerShell evaluates for one `$()` or `@()` before
/// its enclosing expression. The execution-level guard makes recursive
/// subexpressions spend the same nesting budget as other nested programs.
#[allow(clippy::too_many_arguments)]
fn walk_nested_statements(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    source: &str,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    let Some(_execution_level) =
        crate::lang::frontend::enter_execution_level(builder, nest, &KNOWN_DOMAINS, Some(node))
    else {
        return false;
    };
    script(builder, nest, session, source, cwd, node, depth + 1)
}

/// Walk nested statement bodies that are not whole command arguments. Whole
/// argument bodies are deferred to their consumer, which may also bind the
/// output they produce.
#[allow(clippy::too_many_arguments)]
fn walk_unowned_statement_bodies(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    statement: &str,
    words: &[PsWord],
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    let mut deferred = words
        .iter()
        .skip(1)
        .filter(|word| word.expansion == PsExpansion::Subexpression && word.runs_nested_statements)
        .map(|word| word.text.as_str())
        .collect::<Vec<_>>();
    let bodies = match evaluated_statement_bodies(statement) {
        Ok(bodies) => bodies,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    let mut complete = true;
    for body in bodies {
        if let Some(index) = deferred.iter().position(|deferred| *deferred == body) {
            deferred.remove(index);
            continue;
        }
        complete &= walk_nested_statements(builder, nest, session, body, cwd, node, depth);
    }
    complete
}

/// Walk whole nested-statement arguments on a path that returns before
/// command dispatch can evaluate them.
#[allow(clippy::too_many_arguments)]
fn walk_argument_statement_bodies(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    arguments: &[PsWord],
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    let mut complete = true;
    for argument in arguments.iter().filter(|argument| {
        argument.expansion == PsExpansion::Subexpression && argument.runs_nested_statements
    }) {
        complete &=
            walk_nested_statements(builder, nest, session, &argument.text, cwd, node, depth);
    }
    complete
}

/// Walk every nested statement body in source order.
#[allow(clippy::too_many_arguments)]
fn walk_all_statement_bodies(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    statement: &str,
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    let bodies = match evaluated_statement_bodies(statement) {
        Ok(bodies) => bodies,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    let mut complete = true;
    for body in bodies {
        complete &= walk_nested_statements(builder, nest, session, body, cwd, node, depth);
    }
    complete
}

/// Whether a statement starts with the call operator `&`, and the command
/// it runs: `&` runs the command its operand names, which may be a quoted
/// string, so `& 'Set-Alias' ...` runs `Set-Alias`.
fn call_operator_operand(statement: &str) -> (bool, &str) {
    match statement.trim_start().strip_prefix('&') {
        Some(rest)
            if rest.starts_with(|character: char| {
                character.is_whitespace() || matches!(character, '\'' | '"')
            }) =>
        {
            (true, rest)
        }
        _ => (false, statement),
    }
}

/// The statement a whole-statement cmdlet model reads: the call operator
/// runs the cmdlet its operand names, so `& Clear-Disk ...` and
/// `& 'Clear-Disk' ...` both run `Clear-Disk ...`. A quoted operand counts
/// only as a plain name, with nothing a double-quoted string could expand;
/// any other statement is read as written.
fn call_operator_cmdlet_statement(statement: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    let (call, operand) = call_operator_operand(statement);
    if !call {
        return Cow::Borrowed(statement);
    }
    let operand = operand.trim_start();
    let Some(quote) = operand.chars().next().filter(|c| matches!(c, '\'' | '"')) else {
        return Cow::Borrowed(operand);
    };
    let quoted = &operand[1..];
    let Some(end) = quoted.find(quote) else {
        return Cow::Borrowed(statement);
    };
    let (name, after) = (&quoted[..end], &quoted[end + 1..]);
    if name.is_empty()
        || !name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
        || !(after.is_empty() || after.starts_with(char::is_whitespace))
    {
        return Cow::Borrowed(statement);
    }
    Cow::Owned(format!("{name}{after}"))
}

/// The name a `function` or `filter` statement defines.
fn ps_function_definition(statement: &str) -> Option<&str> {
    let statement = statement.trim_start();
    let keyword = statement.split(char::is_whitespace).next()?;
    if !keyword.eq_ignore_ascii_case("function") && !keyword.eq_ignore_ascii_case("filter") {
        return None;
    }
    let rest = statement[keyword.len()..].trim_start();
    let end = rest
        .find(|character: char| character.is_whitespace() || matches!(character, '{' | '('))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The built-in aliases PowerShell defines for the cmdlets this grammar
/// reaches a conclusion about (about_Aliases). An alias names exactly one
/// cmdlet, so resolving it first keeps one grammar per cmdlet. `curl` and
/// `wget` are aliases of `Invoke-WebRequest` in Windows PowerShell, which is
/// why they do not name the native downloader of the same name; `cat` and
/// `type` name Get-Content there in the same way.
const ALIASES: &[(&str, &str)] = &[
    ("%", "ForEach-Object"),
    ("ac", "Add-Content"),
    ("cat", "Get-Content"),
    ("clc", "Clear-Content"),
    ("copy", "Copy-Item"),
    ("cp", "Copy-Item"),
    ("cpi", "Copy-Item"),
    ("curl", "Invoke-WebRequest"),
    ("del", "Remove-Item"),
    ("dir", "Get-ChildItem"),
    ("echo", "Write-Output"),
    ("erase", "Remove-Item"),
    ("foreach", "ForEach-Object"),
    ("gc", "Get-Content"),
    ("gci", "Get-ChildItem"),
    ("gi", "Get-Item"),
    ("gp", "Get-ItemProperty"),
    ("icm", "Invoke-Command"),
    ("iex", "Invoke-Expression"),
    ("irm", "Invoke-RestMethod"),
    ("iwr", "Invoke-WebRequest"),
    ("mi", "Move-Item"),
    ("ni", "New-Item"),
    ("move", "Move-Item"),
    ("mv", "Move-Item"),
    ("nal", "New-Alias"),
    ("rd", "Remove-Item"),
    ("ri", "Remove-Item"),
    ("rm", "Remove-Item"),
    ("rmdir", "Remove-Item"),
    ("rni", "Rename-Item"),
    ("rp", "Remove-ItemProperty"),
    ("sal", "Set-Alias"),
    ("sajb", "Start-Job"),
    ("saps", "Start-Process"),
    ("sasv", "Start-Service"),
    ("sp", "Set-ItemProperty"),
    ("spsv", "Stop-Service"),
    ("type", "Get-Content"),
    ("wget", "Invoke-WebRequest"),
    ("write", "Write-Output"),
];

/// A program the source starts with the given words: `cmd` runs its command
/// line through the cmd grammar, and any other program is a native command.
fn program(
    builder: &mut PlanBuilder,
    nest: &Nest,
    words: &[PsWord],
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    // A comma list reaches the program as the one argument its text holds
    // (`PsWord::elements`).
    let (head, arguments) = words.split_first().expect("a program has a name");
    if crate::models::windows_binary_stem(&head.text)
        .unwrap_or(&head.text)
        .eq_ignore_ascii_case("cmd")
    {
        return nested_cmd(builder, nest, arguments, cwd, node, depth);
    }
    native(builder, nest, words, cwd, node);
    true
}

/// A head that is neither an alias nor a cmdlet name is a native command:
/// PowerShell finds the program on its path and starts it with the words
/// parsed here. The command models own what that program does, so the nested
/// invocation declares its own coverage and an unmodeled program keeps the
/// boundary the registry raises for it.
fn native(
    builder: &mut PlanBuilder,
    nest: &Nest,
    words: &[PsWord],
    cwd: Option<&str>,
    node: ProvenanceRef,
) {
    // The program keeps its name as written: the exec dispatch folds a
    // Windows suffix and case for model selection, and still checks the
    // file actually named, such as a `git.exe` the source wrote.
    let argv = words
        .iter()
        .map(|word| match word.expansion {
            PsExpansion::Unestablished | PsExpansion::Subexpression => {
                Word::new(vec![crate::word::WordPart::Unknown])
            }
            _ => Word::literal(word.text.clone()),
        })
        .collect::<Vec<_>>();
    mark_native_request_environment_reads(builder, words, &argv);
    native_words(builder, nest, argv, cwd, node);
}

/// An environment value PowerShell expands into an argument an HTTP client
/// sends (`curl.exe -d "token=$env:GITHUB_TOKEN"`) leaves with the request:
/// its read is marked `sent_in_request`, as the shell marks a value it
/// expands into curl's or wget's request. `argv` is the launch's argv,
/// one word per `words` entry.
pub(super) fn mark_native_request_environment_reads(
    builder: &mut PlanBuilder,
    words: &[PsWord],
    argv: &[Word],
) {
    let sent =
        crate::models::http_client_sent_arguments(argv, builder.os_dialect()).unwrap_or_default();
    let mut reads = Vec::new();
    for index in sent.whole {
        if let Some(word) = words.get(index as usize) {
            reads.extend(word.environment_reads.iter().copied());
        }
    }
    // A URL's fragment stays on this machine: a read sent there alone is not
    // sent. A read the word holds at no known offset counts.
    for (index, before) in sent.before {
        let Some(word) = words.get(index as usize) else {
            continue;
        };
        reads.extend(word.environment_reads.iter().copied().filter(|read| {
            let mut offsets = word
                .environment_value_ranges
                .iter()
                .filter(|(_, ranged)| ranged == read)
                .map(|(bytes, _)| bytes.start)
                .peekable();
            offsets.peek().is_none() || offsets.any(|start| start < before)
        }));
    }
    for read in reads {
        builder.set_effect_attribute(
            read as usize,
            "sent_in_request",
            effinterp_proto::AttrValue::Bool(true),
        );
    }
}

/// Start a native program with argv words the engine reads, some of which
/// may hold values it does not know.
fn native_words(
    builder: &mut PlanBuilder,
    nest: &Nest,
    words: Vec<Word>,
    cwd: Option<&str>,
    node: ProvenanceRef,
) {
    native_words_with_provenance(builder, nest, words, cwd, node, None);
}

/// Start a native program while retaining value provenance for each argv
/// word. PowerShell's expandable arguments use this path before the command
/// model analyzes an inline program they contain.
pub(super) fn native_words_with_provenance(
    builder: &mut PlanBuilder,
    nest: &Nest,
    words: Vec<Word>,
    cwd: Option<&str>,
    node: ProvenanceRef,
    argv_provenance: Option<&[Vec<ProvenanceRef>]>,
) {
    let runtime_cwd = nest.current_runtime_cwd();
    let runtime_cwd = if nest.path_platform == effinterp_proto::PathPlatform::Windows {
        cwd
    } else {
        runtime_cwd.as_deref()
    };
    nest.nest(
        builder,
        Transition::exec(words.iter().map(word_resource).collect(), words)
            .windows_search_shell(crate::exec::WindowsSearchShell::PowerShell)
            .exec_cwd(cwd)
            .runtime_cwd(runtime_cwd)
            .argv_provenance(argv_provenance),
        &[node],
        builder.execution_depth(),
    );
}

/// A redirection that names a file writes it; `2>&1` merges one stream into
/// another and touches no file. Returns the write's effect slot, or `Err`
/// where the file is not established.
fn redirected_write(
    builder: &mut PlanBuilder,
    nest: &Nest,
    redirection: &PsRedirection,
    location: Option<&str>,
    node: ProvenanceRef,
) -> Result<Option<u32>, ()> {
    let Some(target) = &redirection.target else {
        return Ok(None);
    };
    if matches!(
        target.expansion,
        PsExpansion::Unestablished | PsExpansion::Subexpression
    ) {
        return Err(());
    }
    let Some(resource) = resolved_word_path(
        builder,
        nest,
        Some(target),
        &target.text,
        true,
        location,
        node,
        "redirection",
    ) else {
        return Err(());
    };
    Ok(builder.effect(Effect {
        id: Default::default(),
        operation: Operation::new("filesystem.write"),
        resource,
        attributes: if redirection.append {
            [("append".into(), effinterp_proto::AttrValue::Bool(true))].into()
        } else {
            Default::default()
        },
        modality: Modality::May,
        request_assurance: RequestAssurance::Exact,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance: vec![node],
    }))
}

/// `Invoke-Expression CODE` runs its argument as PowerShell in this session:
/// literal code is analyzed as nested source, up to the nested source depth.
fn invoke_expression(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    arguments: &[PsWord],
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    let [argument] = arguments else {
        powershell_boundary(
            builder,
            node,
            "PowerShell Invoke-Expression has no single literal statement",
        );
        return false;
    };
    if argument.expansion != PsExpansion::Text {
        return false;
    }
    if depth >= MAX_NESTED_SOURCE_DEPTH {
        builder.note_executed_input_limit();
        let mut saturated = powershell_unsupported_boundary(node);
        saturated.reason = BoundaryReason::LIMIT_SATURATED;
        saturated.class = BoundaryClass::Limit;
        saturated.limit = Some("max_execution_depth".into());
        builder.boundary(saturated);
        return false;
    }
    if !argument.elements.is_empty() {
        powershell_boundary(
            builder,
            node,
            "PowerShell Invoke-Expression has no single literal statement",
        );
        return false;
    }
    let mut producers = argument
        .environment_value_ranges
        .iter()
        .map(|(bytes, read)| crate::nest::SourceValueProducer {
            bytes: bytes.clone(),
            producer: builder.environment_read_value_producer(*read, node),
        })
        .collect::<Vec<_>>();
    producers.extend(
        argument
            .source_value_producers
            .iter()
            .cloned()
            .map(|producer| crate::nest::SourceValueProducer {
                bytes: 0..argument.text.len(),
                producer,
            }),
    );
    nest.with_source_value_producers(&argument.text, producers, || {
        script(builder, nest, session, &argument.text, cwd, node, depth + 1)
    })
}

/// The command line cmd runs for the words PowerShell passes after `/c`.
/// PowerShell wraps an argument that holds whitespace in double quotes and
/// leaves the quotes inside it alone. cmd then drops the first quote of a line
/// that starts with one, and the last quote of the line, unless the two
/// enclose the name of a program: `"rd /s /q \" C:\dir` runs `rd /s /q \ C:\dir`.
fn cmd_command_line(words: &[&PsWord]) -> String {
    let line = words
        .iter()
        .map(|word| {
            if word.text.contains(char::is_whitespace) {
                format!("\"{}\"", word.text)
            } else {
                word.text.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let Some((quoted, after)) = line
        .strip_prefix('"')
        .and_then(|rest| rest.rsplit_once('"'))
    else {
        return line;
    };
    let program = !quoted.contains('"')
        && quoted
            .rsplit(['/', '\\'])
            .next()
            .is_some_and(|name| crate::models::windows_executable_stem(name).is_some());
    if program {
        line
    } else {
        format!("{quoted}{after}")
    }
}

/// `cmd /c ...` from PowerShell starts the Windows command interpreter with
/// the remaining words as its command line.
fn nested_cmd(
    builder: &mut PlanBuilder,
    nest: &Nest,
    arguments: &[PsWord],
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    // `--%` only stops PowerShell parsing what follows; cmd never receives it.
    let arguments = arguments
        .iter()
        .filter(|word| word.quoted || word.text != "--%")
        .collect::<Vec<_>>();
    let Some((switch, command)) = arguments.split_first() else {
        powershell_boundary(
            builder,
            node,
            "PowerShell cmd invocation has no command line",
        );
        return false;
    };
    if switch.quoted || !matches!(switch.text.to_ascii_lowercase().as_str(), "/c" | "/k") {
        powershell_boundary(
            builder,
            node,
            "PowerShell cmd invocation does not pass a command line",
        );
        return false;
    }
    interpreter_exec(builder, node, "cmd");
    let command = cmd_command_line(command);
    if depth >= MAX_NESTED_SOURCE_DEPTH {
        builder.note_executed_input_limit();
        let mut saturated = powershell_unsupported_boundary(node);
        saturated.reason = BoundaryReason::LIMIT_SATURATED;
        saturated.class = BoundaryClass::Limit;
        saturated.limit = Some("max_execution_depth".into());
        builder.boundary(saturated);
        return false;
    }
    super::cmd::nested(builder, nest, &command, cwd, node, depth + 1)
}

/// The interpreter a nested command line starts. Its arguments are the nested
/// source, which the nested analysis reports on its own.
pub(super) fn interpreter_exec(builder: &mut PlanBuilder, node: ProvenanceRef, executable: &str) {
    builder.effect(Effect {
        id: Default::default(),
        operation: Operation::new("process.exec"),
        resource: ResourceExpr::Concrete {
            identity: ResourceIdentity::Process {
                executable: executable.to_string(),
                path: None,
                argv: Vec::new(),
                cwd: None,
            },
        },
        attributes: Default::default(),
        modality: Modality::May,
        request_assurance: RequestAssurance::Exact,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance: vec![node],
    });
}

/// `Start-Process -FilePath PROGRAM -ArgumentList ARGS` starts PROGRAM with a
/// command line that joins ARGS with spaces, which the program splits again.
fn start_process(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    arguments: &[PsWord],
    cwd: Option<&str>,
    node: ProvenanceRef,
    depth: u32,
) -> bool {
    let bound = match bind_cmdlet_parameters(builder, node, arguments, &START_PROCESS) {
        Ok(bound) => bound,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    let program_name = match bound.value("FilePath") {
        Ok(Some(program)) => program,
        _ => {
            powershell_boundary(
                builder,
                node,
                "PowerShell Start-Process does not name one program",
            );
            return false;
        }
    };
    let command_line = bound.values("ArgumentList").unwrap_or_default().join(" ");
    // A double quote groups words in the program's own command-line parsing,
    // which this split does not model.
    if command_line.contains('"') {
        powershell_boundary(
            builder,
            node,
            "PowerShell Start-Process argument list quotes its words",
        );
        return false;
    }
    if bound.switch("WhatIf") {
        return bound.complete(builder, node, "Start-Process");
    }
    let child_cwd = if bound.bound("WorkingDirectory") {
        let Ok(Some(dir)) = bound.value("WorkingDirectory") else {
            powershell_boundary(
                builder,
                node,
                "PowerShell Start-Process working directory is unresolved",
            );
            return false;
        };
        let Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        }) = resolved_path(builder, nest, dir, false, cwd, node, "Start-Process")
        else {
            return false;
        };
        Some(path)
    } else {
        None
    };
    let complete = bound.complete(builder, node, "Start-Process");
    // Without -Wait, Start-Process returns as soon as the program starts.
    if !bound.switch("Wait") {
        session.background_launches += 1;
    }
    let words = std::iter::once(program_name)
        .chain(command_line.split_whitespace())
        .map(|text| PsWord {
            text: text.to_string(),
            quoted: false,
            leading_quote: false,
            expandable: false,
            elements: Vec::new(),
            expansion: PsExpansion::Text,
            runs_nested_statements: false,
            environment_reads: Vec::new(),
            environment_value_ranges: Vec::new(),
            source_value_producers: Vec::new(),
            source_range: 0..text.len(),
            entries: Vec::new(),
        })
        .collect::<Vec<_>>();
    program(
        builder,
        nest,
        &words,
        child_cwd.as_deref().or(cwd),
        node,
        depth,
    ) && complete
}

/// `Set-Alias NAME VALUE` makes NAME resolve to VALUE from then on.
fn set_alias(
    builder: &mut PlanBuilder,
    session: &mut Session,
    arguments: &[PsWord],
    node: ProvenanceRef,
) -> bool {
    let bound = match bind_cmdlet_parameters(builder, node, arguments, &SET_ALIAS) {
        Ok(bound) => bound,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    let Ok(Some(name)) = bound.value("Name") else {
        powershell_boundary(builder, node, "PowerShell alias definition names no alias");
        return false;
    };
    if !bound.switch("WhatIf") {
        session.define_alias(name);
    }
    bound.complete(builder, node, "Set-Alias")
}
