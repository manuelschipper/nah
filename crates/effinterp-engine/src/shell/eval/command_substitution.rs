//! Shell command substitution: the value and producer a `$(...)` or backtick
//! substitution yields, including literal output recovered without running it.

use std::borrow::Cow;

use effinterp_proto::{
    Effect, ExecutionNodeRef, Modality, Operation, Port, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::flow::{BindEnd, FlowStage, PortBinding};
use crate::models::{ModelBindingEnd, ModelCausalBinding, PrintedShape};
use crate::shell::lex::{RedirKind, Seg, ShellSpan, WordTok};
use crate::shell::parse::{ShellGroupKind, ShellItem, ShellSimpleCommand};
use crate::shell::shell_env::{CallerBinding, ReadonlyState, ShellEnv, VarEntry};
use crate::shell::{
    MAX_BRACE_EXPANSIONS, Shell, TildeExpansion, WordExpansions, brace, lex, parse,
};
use crate::word::{Word, WordPart};

use super::literal_output;
use super::printed_pattern::printed_pattern_word_to_resource;
use super::word_expansion::field_splitting::uses_default_ifs;
use super::word_expansion::parameter_expansion::apply_parameter_transform;

/// Whether a segment is a quoted expansion, which stays part of one word
/// whatever its value. An unquoted one, or one that expands to a list
/// (`"$@"`), may be several words.
pub(in crate::shell) fn one_word_quoted_expansion(segment: &Seg) -> bool {
    matches!(
        segment,
        Seg::Env { quoted: true, .. }
            | Seg::Param { quoted: true, .. }
            | Seg::Positional { quoted: true, .. }
            | Seg::ArrayIndex { quoted: true, .. }
            | Seg::CommandSub { quoted: true, .. }
            | Seg::BackgroundPid { quoted: true }
    )
}

/// Cache stdout belongs to the direct external query, not a function,
/// alias, hashed command, or descendant launch. Only a literal suppression
/// of stderr leaves the query's output unchanged here.
pub(super) fn direct_cache_stdout_program(
    env: &ShellEnv,
    cmd: &ShellSimpleCommand,
) -> Option<String> {
    let external = |name: &str| {
        crate::shell::captured_file::external_program(env, name)
            && !env.unread_source
            && !env.uncertain_bindings.contains(name)
            && !env.hashed.contains_key(name)
            && !env.hash_alternatives.contains_key(name)
    };
    if !cmd.redirs.iter().all(|redir| {
        matches!(redir.kind, RedirKind::Out | RedirKind::Append)
            && redir.fd == Some(2)
            && redir.named_fd.is_none()
            && !redir.both
            && redir
                .target
                .as_ref()
                .and_then(parse::command_name_text)
                .as_deref()
                == Some("/dev/null")
    }) {
        return None;
    }
    let (head, operands) = cmd.words.split_first()?;
    let name = parse::command_name_text(head)?;
    if !external(&name) {
        return None;
    }
    if name != "command" {
        return Some(name);
    }
    // A direct command builtin invokes its operand. In particular, do not
    // mistake a lookup or the builtin's alternate search path for a query.
    let operand = operands.first()?;
    let name = parse::command_name_text(operand)?;
    let name = if name == "--" {
        parse::command_name_text(operands.get(1)?)?
    } else {
        name
    };
    (!name.starts_with('-') && external(&name)).then_some(name)
}

fn substitution_stdout_redirect_spans(items: &[ShellItem]) -> Vec<ShellSpan> {
    let mut spans = Vec::new();
    for item in items {
        match item {
            ShellItem::Pipeline { cmds, .. } => spans.extend(cmds.iter().filter_map(|cmd| {
                cmd.redirs
                    .iter()
                    .any(|redir| {
                        let default_fd = match redir.kind {
                            RedirKind::Out | RedirKind::Append => 1,
                            _ => 0,
                        };
                        redir.named_fd.is_none()
                            && (redir.both || redir.fd.unwrap_or(default_fd) == 1)
                    })
                    .then_some(cmd.span)
            })),
            ShellItem::Group { items, .. } | ShellItem::For { items, .. } => {
                spans.extend(substitution_stdout_redirect_spans(items));
            }
            ShellItem::Alternatives { arms, .. } => {
                for arm in arms {
                    spans.extend(substitution_stdout_redirect_spans(arm));
                }
            }
            ShellItem::Function { body, .. } => {
                spans.extend(substitution_stdout_redirect_spans(body));
            }
            ShellItem::Unsupported { .. }
            | ShellItem::UnboundedSpawn { .. }
            | ShellItem::CaseMatch { .. }
            | ShellItem::UnwalkedExpansion { .. }
            | ShellItem::ParseError { .. } => {}
        }
    }
    spans
}

/// The exact text a producer with literal arguments writes.
fn literal_stdout(words: &[Word], max_bytes: u64) -> Option<ResourceExpr> {
    let name = words.first()?.as_literal()?;
    let arguments = words
        .get(1..)?
        .iter()
        .map(Word::as_literal)
        .collect::<Option<Vec<_>>>()?;
    // `echo` prints its words and a newline, keeping newlines inside them. A
    // leading `-` word may be an option and a backslash an escape, depending
    // on the shell.
    if name == "echo" {
        if arguments.first().is_some_and(|word| word.starts_with('-'))
            || arguments.iter().any(|word| word.contains('\\'))
        {
            return None;
        }
        return Some(ResourceExpr::Literal {
            value: format!("{}\n", arguments.join(" ")),
        });
    }
    if name != "printf" && literal_output::system_twin(name) != Some("printf") {
        return None;
    }
    // Command substitution drops NUL bytes rather than keeping them.
    let text = literal_output::render(Some(name), &arguments, None, max_bytes)
        .filter(|text| !text.contains('\0'))?;
    Some(ResourceExpr::Literal { value: text })
}

/// The text a command prints for a directory or file it names by a concrete
/// absolute POSIX path: that path and the newline ending the line, which
/// only the end of the whole capture drops. A Windows path is left as the
/// resource, since a POSIX shell there prints another spelling.
fn printed_path(value: ResourceExpr, platform: effinterp_proto::PathPlatform) -> ResourceExpr {
    match value {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if platform == effinterp_proto::PathPlatform::Posix && path.starts_with('/') => {
            ResourceExpr::Literal {
                value: format!("{path}\n"),
            }
        }
        value => value,
    }
}

/// A captured stream's value: command substitution drops the trailing
/// newlines of the whole output, not of each command that wrote it.
fn captured_value(value: ResourceExpr) -> ResourceExpr {
    match value {
        ResourceExpr::Literal { value } => ResourceExpr::Literal {
            value: value.trim_end_matches('\n').to_string(),
        },
        ResourceExpr::Union { alternatives } => ResourceExpr::Union {
            alternatives: alternatives.into_iter().map(captured_value).collect(),
        },
        ResourceExpr::Join { mut parts }
            if parts
                .iter()
                .any(|part| part.printed_pattern_parts().is_some()) =>
        {
            while let Some(ResourceExpr::Literal { value }) = parts.last_mut() {
                let trimmed = value.trim_end_matches('\n');
                if trimmed.is_empty() {
                    parts.pop();
                } else {
                    *value = trimmed.to_string();
                    break;
                }
            }
            match <[_; 1]>::try_from(parts) {
                Ok([only]) => only,
                Err(parts) => ResourceExpr::Join { parts },
            }
        }
        value => value,
    }
}

/// What a list of commands inside a capture prints, before the capture
/// drops the trailing newlines, and what of the shell it leaves changed
/// that the capture's later commands would see.
pub(super) struct PrintedOutput {
    /// What the paths that run past the last command print; `None` where
    /// every path returned from the function first.
    pub(super) value: Option<ResourceExpr>,
    /// What each path that returned from the function printed up to its
    /// `return`, which is all a call of it prints (`Shell::function_output`).
    pub(super) returned: Vec<ResourceExpr>,
    /// A `cd` moved the shell, which the value reader follows only into the
    /// `pwd` right after it.
    pub(super) changed_directory: bool,
    /// An assignment ran, which alternatives each make on their own copy of
    /// the shell.
    pub(super) assigned: bool,
}

impl PrintedOutput {
    fn printed(value: ResourceExpr) -> PrintedOutput {
        PrintedOutput {
            value: Some(value),
            returned: Vec::new(),
            changed_directory: false,
            assigned: false,
        }
    }
}

/// What commands in sequence write into one captured stream. `alternative`
/// says an `a || b` made them one command's output or another's.
fn printed_sequence(mut values: Vec<ResourceExpr>, alternative: bool) -> Option<ResourceExpr> {
    if values.len() == 1 {
        return values.pop();
    }
    if alternative {
        return Some(ResourceExpr::Union {
            alternatives: values,
        });
    }
    // A command that printed nothing adds nothing to what the others
    // wrote.
    values.retain(|value| !matches!(value, ResourceExpr::Literal { value } if value.is_empty()));
    if values.len() == 1 {
        return values.pop();
    }
    // Literal writes to one captured stream are one literal value; streams
    // holding printed patterns stay joined in order. Other resource-valued
    // writes carry no stream separators, so a sequence containing one has no
    // recoverable captured value.
    if let Some(text) = values
        .iter()
        .map(|value| match value {
            ResourceExpr::Literal { value } => Some(value.as_str()),
            _ => None,
        })
        .collect::<Option<String>>()
    {
        return Some(ResourceExpr::Literal { value: text });
    }
    let mut joined = Vec::new();
    let mut has_pattern = false;
    for value in values {
        match value {
            ResourceExpr::Literal { value } => joined.push(ResourceExpr::Literal { value }),
            ResourceExpr::Join { parts }
                if parts.iter().all(|part| {
                    matches!(part, ResourceExpr::Literal { .. })
                        || part.printed_pattern_parts().is_some()
                }) =>
            {
                has_pattern |= parts
                    .iter()
                    .any(|part| part.printed_pattern_parts().is_some());
                joined.extend(parts);
            }
            value if value.printed_pattern_parts().is_some() => {
                has_pattern = true;
                joined.push(value);
            }
            _ => return None,
        }
    }
    has_pattern.then_some(ResourceExpr::Join { parts: joined })
}

/// `values` with `value` written after them, as one captured stream.
fn printed_after(
    values: &[ResourceExpr],
    value: ResourceExpr,
    alternative: bool,
) -> Option<ResourceExpr> {
    let mut values = values.to_vec();
    values.push(value);
    printed_sequence(values, alternative)
}

fn add_output(outputs: &mut Vec<ResourceExpr>, value: ResourceExpr) {
    if !outputs.contains(&value) {
        outputs.push(value);
    }
}

/// Whether an unquoted `[` in the word has a `]` after it, which makes it a
/// bracket expression pathname expansion matches; a `[` with none, such as
/// the `[` of a test, is an ordinary character.
fn opens_bracket_expression(word: &WordTok) -> bool {
    let mut open = false;
    word.segs.iter().any(|segment| match segment {
        Seg::Literal { text, quoted } => text.chars().any(|character| {
            let closes = open && character == ']';
            open |= !quoted && character == '[';
            closes
        }),
        _ => false,
    })
}

/// Whether a redirection sends stdout to stderr (`>&2`, `1>&2`), so the
/// command writes nothing to the capture.
fn stdout_to_stderr(redir: &parse::ShellRedirection) -> bool {
    redir.kind == RedirKind::Dup
        && redir.named_fd.is_none()
        && !redir.both
        && redir.fd.unwrap_or(1) == 1
        && redir.dup == Some(lex::ShellDupTarget::Fd(2))
}

impl Shell<'_> {
    /// Value recovery is separate from causal bindings: reading a file into
    /// stdout does not mean stdout contains the file's path.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn substitution_value(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        source: &str,
        execution: ExecutionNodeRef,
        start: u32,
        end: u32,
        depth: u64,
        fresh_path: &mut Option<bool>,
        depends_on_absence: &mut bool,
    ) -> Option<ResourceExpr> {
        self.printed_source(
            builder,
            &mut Cow::Borrowed(env),
            source,
            0,
            true,
            execution,
            start,
            end,
            depth,
            fresh_path,
            depends_on_absence,
        )
        .and_then(|printed| printed.value)
        .map(captured_value)
    }

    /// What the commands spelled by `source` print. `offset` is where
    /// `source` starts in the text the walk stated the commands' effects
    /// against, so a modeled producer's printed value is found among them.
    /// `whole` says `source` is everything the capture runs, which the
    /// readers of a capture as one form (a PATH lookup chain, a data file)
    /// require.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn printed_source(
        &self,
        builder: &mut PlanBuilder,
        env: &mut Cow<'_, ShellEnv>,
        source: &str,
        offset: u32,
        whole: bool,
        execution: ExecutionNodeRef,
        start: u32,
        end: u32,
        depth: u64,
        fresh_path: &mut Option<bool>,
        depends_on_absence: &mut bool,
    ) -> Option<PrintedOutput> {
        if depth >= self.nest.limits.max_execution_depth {
            return self.unfollowed_body(builder, env, execution);
        }
        let lexed = lex::lex(source);
        if lexed.error.is_some() {
            return None;
        }
        let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
        if items.is_empty() || items.len() > self.nest.limits.value_limits().max_cardinality {
            return None;
        }
        if whole {
            let whole_value = |value| Some(PrintedOutput::printed(value));
            if let Some(value) = super::obfuscated_command::path_lookup_chain(
                self,
                builder,
                env,
                &lexed.toks,
                &items,
            ) {
                return whole_value(value);
            }
            // A name no PATH entry holds fails before it runs: bash reports it
            // on stderr and the substitution captures nothing, unless a
            // duplication (`2>&1`) sends that report to the capture.
            if let Some(name) =
                super::obfuscated_command::unmodeled_printer(self, builder, env, source)
                && !name.contains('/')
                && !matches!(items.as_slice(), [ShellItem::Pipeline { cmds, .. }]
                    if cmds.iter().any(|cmd| cmd.redirs.iter().any(|redir| redir.kind == RedirKind::Dup)))
                && self.known_path(env).is_some()
                && matches!(self.search_command_path(builder, env, &name),
                    Some(ResourceExpr::Literal { value }) if value.is_empty())
            {
                return whole_value(ResourceExpr::Literal {
                    value: String::new(),
                });
            }
            if let Some(value) =
                self.data_file_value(builder, env, source, &items, execution, depends_on_absence)
            {
                return whole_value(value);
            }
        }
        self.printed_items(
            builder,
            env,
            source,
            &items,
            offset,
            whole,
            execution,
            start,
            end,
            depth,
            fresh_path,
            depends_on_absence,
        )
    }

    /// What `items`, parsed from text placed at `offset` (`printed_source`),
    /// print. A brace group prints what its commands print; `if` and `case`
    /// print one of their arms' outputs, each read on the shell as it stands
    /// before them; an assignment or `local` prints
    /// nothing and gives its name the value later commands expand; a call of
    /// a function prints what its body prints (`function_output`).
    #[allow(clippy::too_many_arguments)]
    fn printed_items(
        &self,
        builder: &mut PlanBuilder,
        env: &mut Cow<'_, ShellEnv>,
        source: &str,
        items: &[ShellItem],
        offset: u32,
        whole: bool,
        execution: ExecutionNodeRef,
        start: u32,
        end: u32,
        depth: u64,
        fresh_path: &mut Option<bool>,
        depends_on_absence: &mut bool,
    ) -> Option<PrintedOutput> {
        let mut values = Vec::new();
        let mut returned = Vec::new();
        let mut cwd = env.cwd_resource.clone();
        let mut changed_directory = false;
        // The `cd` entered a known path from a known one, which the reader's
        // copy of the shell now stands in, as a function, group or arm after
        // it reads it.
        let mut directory_followed = false;
        let mut assigned = false;
        // A command left the shell where the reader does not follow it, so
        // no later command's output is known.
        let mut stale = false;
        // Where the shell last entered a directory physically, as
        // `ShellEnv::physical_depth`: `pwd` then prints the physical path.
        let mut physical_depth = env.physical_depth;
        // `a || b` captures one command's output or the other's; commands in
        // sequence all write to the same captured stream.
        let mut alternative = false;
        for (index, item) in items.iter().enumerate() {
            if stale {
                return self.unfollowed_body(builder, env, execution);
            }
            let (cmds, conditional, short_circuit) = match item {
                ShellItem::Pipeline {
                    cmds,
                    conditional,
                    short_circuit,
                } => (cmds, conditional, short_circuit),
                // A directory the reader's shell does not stand in is one
                // only a `pwd` right after the `cd` reads.
                ShellItem::Group { .. } | ShellItem::Alternatives { .. }
                    if changed_directory && !directory_followed =>
                {
                    return self.unfollowed_body(builder, env, execution);
                }
                ShellItem::Group {
                    kind: ShellGroupKind::Brace | ShellGroupKind::Case { .. },
                    items: inner,
                } => {
                    let printed = self.printed_items(
                        builder,
                        env,
                        source,
                        inner,
                        offset,
                        false,
                        execution,
                        start,
                        end,
                        depth + 1,
                        &mut None,
                        depends_on_absence,
                    )?;
                    stale |= printed.changed_directory;
                    assigned |= printed.assigned;
                    for value in printed.returned {
                        add_output(&mut returned, printed_after(&values, value, alternative)?);
                    }
                    let Some(value) = printed.value else {
                        return Some(PrintedOutput {
                            value: None,
                            returned,
                            changed_directory,
                            assigned,
                        });
                    };
                    values.push(value);
                    continue;
                }
                // Each arm runs on the shell as it stands here; which one
                // runs is not followed.
                ShellItem::Alternatives { arms, .. } => {
                    let mut alternatives = Vec::new();
                    for arm in arms {
                        let printed = self.printed_items(
                            builder,
                            &mut Cow::Borrowed(&**env),
                            source,
                            arm,
                            offset,
                            false,
                            execution,
                            start,
                            end,
                            depth + 1,
                            &mut None,
                            depends_on_absence,
                        )?;
                        stale |= printed.changed_directory || printed.assigned;
                        for value in printed.returned {
                            add_output(&mut returned, printed_after(&values, value, alternative)?);
                        }
                        if let Some(value) = printed.value {
                            add_output(&mut alternatives, value);
                        }
                    }
                    if alternatives.is_empty() {
                        return Some(PrintedOutput {
                            value: None,
                            returned,
                            changed_directory,
                            assigned,
                        });
                    }
                    values.push(match <[_; 1]>::try_from(alternatives) {
                        Ok([value]) => value,
                        Err(alternatives) => ResourceExpr::Union { alternatives },
                    });
                    continue;
                }
                // A `case` arm's pattern test prints nothing.
                ShellItem::CaseMatch { .. } => continue,
                _ => return self.unfollowed_body(builder, env, execution),
            };
            // `return` ends the function: what it printed so far is all a
            // call prints on this path. As an `&&`/`||` operand it returns on
            // only some paths, and the others go on.
            if let [cmd] = cmds.as_slice()
                && !env.local_frames.is_empty()
                && cmd.assignments.is_empty()
                && cmd.redirs.is_empty()
                && cmd
                    .words
                    .first()
                    .and_then(parse::unquoted_literal_text)
                    .as_deref()
                    == Some("return")
                && !env.may_redefine("return")
            {
                add_output(
                    &mut returned,
                    printed_sequence(values.clone(), alternative)?,
                );
                if *conditional || short_circuit.is_some() {
                    continue;
                }
                return Some(PrintedOutput {
                    value: None,
                    returned,
                    changed_directory,
                    assigned,
                });
            }
            // `exit` ends the capture's shell, which the reader does not
            // follow out of a function.
            if let [cmd] = cmds.as_slice()
                && cmd
                    .words
                    .first()
                    .and_then(parse::unquoted_literal_text)
                    .as_deref()
                    == Some("exit")
                && !env.may_redefine("exit")
            {
                return self.unfollowed_body(builder, env, execution);
            }
            // `cd DIR && pwd` prints the directory the change entered, which
            // `cd DIR || pwd` never does.
            let chained = match short_circuit {
                None => true,
                Some((_, and)) => *and == changed_directory,
            };
            if (index == 0 && *conditional) || (index > 0 && !chained) {
                return self.unfollowed_body(builder, env, execution);
            }
            alternative |= matches!(short_circuit, Some((_, false)));
            let [cmd] = cmds.as_slice() else {
                return self.unfollowed_body(builder, env, execution);
            };
            // `!` inverts whether a command succeeded, and so whether the
            // next one in `a && b` runs; the parser keeps no trace of it but
            // the text before the command's first word.
            let item_start = index
                .checked_sub(1)
                .and_then(|previous| match &items[previous] {
                    ShellItem::Pipeline { cmds, .. } => cmds.last().map(|cmd| cmd.span.end),
                    _ => None,
                })
                .unwrap_or(0);
            if items.len() > 1
                && cmd.words.first().is_some_and(|word| {
                    source
                        .get(item_start as usize..word.span.start as usize)
                        .is_none_or(|prefix| prefix.split_whitespace().any(|token| token == "!"))
                })
            {
                return self.unfollowed_body(builder, env, execution);
            }
            // `NAME=VALUE` alone, and `local NAME=VALUE` in a function, print
            // nothing and set NAME for the commands after them.
            let local = cmd
                .words
                .first()
                .and_then(parse::unquoted_literal_text)
                .is_some_and(|head| head == "local")
                && !env.may_redefine("local")
                && !env.local_frames.is_empty()
                && cmd.assignments.is_empty();
            if (local || cmd.words.is_empty()) && cmd.redirs.is_empty() {
                let assignments = if local {
                    cmd.words[1..]
                        .iter()
                        .map(parse::split_shell_assignment)
                        .collect::<Option<Vec<_>>>()?
                } else {
                    cmd.assignments.clone()
                };
                for assign in &assignments {
                    self.bind_printed_assignment(
                        builder,
                        env,
                        assign,
                        local,
                        execution,
                        end,
                        depth,
                        depends_on_absence,
                    )?;
                }
                assigned = true;
                values.push(ResourceExpr::Literal {
                    value: String::new(),
                });
                continue;
            }
            // `cd` prints only what a CDPATH search entered, so a change whose
            // stdout is discarded prints nothing, and `CDPATH=` turns the
            // search off.
            let changes_directory = cmd
                .words
                .first()
                .and_then(parse::unquoted_literal_text)
                .as_deref()
                == Some("cd");
            let mut directory_output_discarded = false;
            let mut printed_to_stderr = false;
            // A literal here-string is the producer's whole stdin.
            let mut here_string = None;
            if cmd
                .assignments
                .iter()
                .any(|assign| !changes_directory || assign.name != "CDPATH")
                || cmd.redirs.iter().any(|redir| {
                    if matches!(redir.kind, RedirKind::HereString)
                        && redir.fd.unwrap_or(0) == 0
                        && redir.named_fd.is_none()
                        && here_string.is_none()
                    {
                        // A here-string undergoes tilde expansion and quote
                        // removal but no splitting or globbing, so its text is
                        // the quote-removed literal. A bare leading `~` is
                        // not; recover only forms with no such expansion and
                        // otherwise keep the unresolved boundary.
                        here_string = redir
                            .target
                            .as_ref()
                            .filter(|target| !tilde_expanding_word(target))
                            .and_then(parse::command_name_text);
                        return here_string.is_none();
                    }
                    // A heredoc with a proven literal body (quoted delimiter or
                    // no expansion trigger) feeds that body to stdin, so a
                    // `cat` of it recovers the same literal output.
                    if matches!(redir.kind, RedirKind::HereDoc)
                        && redir.fd.unwrap_or(0) == 0
                        && redir.named_fd.is_none()
                        && here_string.is_none()
                    {
                        here_string = redir
                            .heredoc
                            .as_ref()
                            .filter(|heredoc| !heredoc_body_expands(heredoc))
                            .map(|heredoc| {
                                let body = heredoc_literal_body(heredoc);
                                body.strip_suffix('\n').unwrap_or(&body).to_string()
                            });
                        return here_string.is_none();
                    }
                    if stdout_to_stderr(redir) {
                        printed_to_stderr = true;
                        return false;
                    }
                    // Stderr suppression does not change captured stdout, and
                    // what a `cd` prints may go anywhere.
                    if changes_directory
                        && matches!(redir.kind, RedirKind::Dup)
                        && redir.fd == Some(2)
                    {
                        return false;
                    }
                    let discarded = redir.named_fd.is_none()
                        && matches!(redir.kind, RedirKind::Out | RedirKind::Append)
                        && redir
                            .target
                            .as_ref()
                            .and_then(parse::unquoted_literal_text)
                            .as_deref()
                            == Some("/dev/null");
                    let stdout = redir.both || redir.fd.unwrap_or(1) == 1;
                    directory_output_discarded |= discarded && stdout;
                    !(discarded && (!stdout || changes_directory))
                })
                || !self.charge(builder, 1, 0, cmd.span)
            {
                return self.unfollowed_body(builder, env, execution);
            }
            let mut words = Vec::new();
            let mut opaque_argument = false;
            // The producer is an ordinary command: its unquoted braces expand
            // into separate arguments before anything else.
            let mut toks = Vec::new();
            for tok in &cmd.words {
                let brace::BraceExpansion::Words(expanded) =
                    brace::expand(tok, MAX_BRACE_EXPANSIONS)
                else {
                    return None;
                };
                toks.extend(expanded);
            }
            for tok in &toks {
                words.extend(self.printed_argument_words(
                    builder,
                    env,
                    tok,
                    WordExpansions::POST_BRACE,
                    execution,
                    end,
                    depth,
                    depends_on_absence,
                    &mut opaque_argument,
                )?);
            }
            let mut name = words.first()?.as_literal()?;
            // `command NAME` runs the builtin or program, never a function;
            // `builtin [--] NAME` runs a shell builtin directly.
            let mut skips_functions = false;
            loop {
                if name == "command" && words.get(1).and_then(Word::as_literal) != Some("-v") {
                    words.remove(0);
                    if words.first().and_then(Word::as_literal) == Some("--") {
                        words.remove(0);
                    }
                    name = words.first()?.as_literal()?;
                    skips_functions = true;
                } else if name == "builtin" && !env.may_redefine("builtin") {
                    words.remove(0);
                    if words.first().and_then(Word::as_literal) == Some("--") {
                        words.remove(0);
                    }
                    name = words.first()?.as_literal()?;
                    if !crate::shell::shell_builtin(name) {
                        return None;
                    }
                    skips_functions = true;
                } else {
                    break;
                }
            }
            let calls_function = !skips_functions
                && (env.functions.contains_key(name)
                    || env.function_alternatives.contains_key(name));
            if changed_directory && !directory_followed && (name != "pwd" || env.may_redefine(name))
            {
                if calls_function {
                    self.function_output_unestablished(builder, execution);
                }
                return self.unfollowed_body(builder, env, execution);
            }
            if printed_to_stderr {
                // What a command sends to stderr never reaches the capture,
                // but a builtin that changes the shell changes it all the
                // same.
                if env.may_redefine(name)
                    || changes_directory
                    || crate::shell::shell_builtin(name)
                        && !matches!(name, "echo" | "printf")
                        && !literal_output::prints_nothing(name)
                {
                    return None;
                }
                values.push(ResourceExpr::Literal {
                    value: String::new(),
                });
                continue;
            } else if calls_function {
                // A function's stdin here is the here-string, which its body
                // reads as its own.
                let Some(entry) = here_string
                    .is_none()
                    .then(|| self.followed_function(builder, env, name))
                    .flatten()
                else {
                    self.function_output_unestablished(builder, execution);
                    return None;
                };
                let sole = whole && items.len() == 1;
                let mut part_of_capture = None;
                let Some(printed) = self.function_output(
                    builder,
                    env,
                    &entry,
                    &words[1..],
                    cmd.span,
                    sole,
                    execution,
                    start,
                    end,
                    depth,
                    if sole {
                        &mut *fresh_path
                    } else {
                        &mut part_of_capture
                    },
                    depends_on_absence,
                ) else {
                    self.function_output_unestablished(builder, execution);
                    return None;
                };
                stale |= printed.changed_directory;
                assigned |= printed.assigned;
                values.push(printed.value?);
                continue;
            }
            if env.disabled_builtins.contains(name) {
                return None;
            }
            if self.nest.resolver.is_some() && name == "cd" && index == 0 && items.len() == 2 {
                let (entered, depth) = self.substitution_directory_change(
                    builder,
                    env,
                    cmd,
                    &words[1..],
                    directory_output_discarded,
                )?;
                // The shell now stands in the entered directory, with `PWD`
                // and `OLDPWD` set as a successful `cd` sets them.
                if let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } = &entered
                    && let Some(left) = env.cwd.clone()
                {
                    let shell = env.to_mut();
                    shell.select_directory_resource(entered.clone());
                    shell.physical_depth = depth;
                    for (name, value) in [("PWD", path.clone()), ("OLDPWD", left)] {
                        shell.unset.remove(name);
                        shell.vars.insert(
                            name.to_string(),
                            VarEntry::assigned_literal(value, cmd.span),
                        );
                    }
                    directory_followed = true;
                }
                cwd = Some(entered);
                physical_depth = depth;
                changed_directory = true;
                continue;
            }
            if literal_output::prints_nothing(name)
                && !env.may_redefine(name)
                && here_string.is_none()
            {
                values.push(ResourceExpr::Literal {
                    value: String::new(),
                });
                continue;
            }
            if name == "sed"
                && whole
                && items.len() == 1
                && cmd.redirs.is_empty()
                && let [_, quiet, script, file] = words.as_slice()
                && quiet.as_literal() == Some("-n")
                && super::super::captured_file::external_program(env, name)
                && let Some(value) = self.sed_printed_line(builder, env, script, file, start..end)
            {
                return Some(PrintedOutput::printed(value));
            }
            let identity_output = if builder.preserves_invoking_identity(None)
                && !env.aliases.contains_key(name)
                && !env.alias_alternatives.contains_key(name)
                && !env.unread_alias_names
                && !env.unread_aliases.contains(name)
            {
                self.nest
                    .context
                    .and_then(|context| context.process_identity.as_ref())
                    .and_then(|identity| {
                        let args = words[1..]
                            .iter()
                            .map(Word::as_literal)
                            .collect::<Option<Vec<_>>>()?;
                        match (name, args.as_slice()) {
                            ("whoami" | "/usr/bin/whoami" | "/bin/whoami", [])
                            | ("id" | "/usr/bin/id" | "/bin/id", ["-un" | "-nu"]) => {
                                identity.user.clone()
                            }
                            ("id" | "/usr/bin/id" | "/bin/id", ["-u"]) => {
                                Some(identity.uid.to_string())
                            }
                            ("id" | "/usr/bin/id" | "/bin/id", ["-g"]) => {
                                Some(identity.gid.to_string())
                            }
                            _ => None,
                        }
                    })
            } else {
                None
            };
            if let Some(value) = identity_output {
                values.push(ResourceExpr::Literal {
                    value: format!("{value}\n"),
                });
                continue;
            }
            if matches!(name, "realpath" | "readlink")
                && self.nest.path_platform == effinterp_proto::PathPlatform::Posix
                && !env.aliases.contains_key(name)
                && !env.alias_alternatives.contains_key(name)
                && !env.unread_alias_names
                && !env.unread_aliases.contains(name)
            {
                let use_site = self.scope.iter().copied().collect::<Vec<_>>();
                if let Some((value, _)) = crate::models::coreutils::resolved_link_stdout(
                    builder,
                    name,
                    &words[1..],
                    cwd.clone(),
                    &use_site,
                ) {
                    values.push(ResourceExpr::Literal { value });
                    continue;
                }
            }
            let declarations = self
                .nest
                .catalog
                .find(name)
                .map(|model| model.stdout_value_bindings(&words))
                .unwrap_or_default();
            let bindings = if declarations.is_empty() {
                Vec::new()
            } else {
                crate::flow::stdout_producer_bindings(
                    builder,
                    name,
                    &words,
                    start,
                    end,
                    &declarations,
                )
            };
            let mktemp = name.rsplit('/').next() == Some("mktemp");
            let mut resources = bindings
                .into_iter()
                .filter_map(|binding| {
                    let BindEnd::Effect(effect) = binding.from else {
                        return None;
                    };
                    let span =
                        builder.effect_source_span_in_execution(effect as usize, execution)?;
                    // Argument substitutions feed argv. Keep stdout effects
                    // from the command that consumes those arguments.
                    if span.start > cmd.words.first()?.span.start + offset
                        || span.start < cmd.span.start + offset
                        || span.end > cmd.span.end + offset
                        || builder.effect_execution_command(effect as usize)
                            != name.rsplit('/').next()
                    {
                        return None;
                    }
                    let producer = builder.effect_execution(effect as usize)?;
                    if builder.limit_cut_lookups.contains(&producer) {
                        return None;
                    }
                    let symbolic = builder.execution_has_symbolic_arguments(producer);
                    let value = builder.effect_resource(effect as usize)?;
                    let single_field = mktemp
                        && items.len() == 1
                        && !symbolic
                        && !opaque_argument
                        && !env.unread_source
                        && super::super::captured_file::external_program(env, name)
                        && self.mktemp_path_stays_one_field(builder.execution_at(producer)?, value);
                    Some((value.clone(), symbolic, single_field))
                })
                .collect::<Vec<_>>();
            resources.dedup();
            let located = (resources.is_empty() && here_string.is_none())
                .then(|| self.located_command(builder, env, &words))
                .flatten();
            let value = match resources.as_slice() {
                _ if located.is_some() => located?,
                [(value, symbolic, _)]
                    if mktemp && index + 1 == items.len() && (opaque_argument || *symbolic) =>
                {
                    // A failed mktemp prints no path. A bare empty delete
                    // operand names nothing, but a suffix on it can name a
                    // real path, including the root directory.
                    ResourceExpr::Union {
                        alternatives: vec![
                            value.clone(),
                            ResourceExpr::Literal {
                                value: String::new(),
                            },
                        ],
                    }
                }
                [(value, _, single_field)] => {
                    *fresh_path = (mktemp && items.len() == 1).then_some(*single_field);
                    value.clone()
                }
                [] => match &here_string {
                    // A here-string delivers its word and a newline.
                    Some(text) => {
                        let arguments = words[1..]
                            .iter()
                            .map(Word::as_literal)
                            .collect::<Option<Vec<_>>>()?;
                        let output = literal_output::render(
                            Some(name),
                            &arguments,
                            Some(&format!("{text}\n")),
                            self.nest.limits.max_source_bytes,
                        )
                        .filter(|output| !output.contains('\0'))?;
                        ResourceExpr::Literal { value: output }
                    }
                    // A physical cwd is not its lexical spelling when a link
                    // lies on it.
                    None if name == "pwd"
                        && pwd_prints_physical(&words[1..], env.physical_cd, physical_depth) =>
                    {
                        let use_site = self.scope.iter().copied().collect::<Vec<_>>();
                        match crate::models::common::physical_directory(
                            builder,
                            cwd.as_ref()?,
                            &use_site,
                        ) {
                            ResourceExpr::Unresolved { .. } => return None,
                            physical => physical,
                        }
                    }
                    None => {
                        literal_stdout(&words, self.nest.limits.max_source_bytes)
                            .or_else(|| {
                                let args = words[1..].iter().collect::<Vec<_>>();
                                let word = literal_output::render_pattern_words(
                                    Some(name),
                                    &args,
                                    None,
                                    env.cwd.as_deref(),
                                    self.nest.path_platform,
                                    self.nest.limits.max_source_bytes,
                                )?;
                                printed_pattern_word_to_resource(word)
                            })
                            .or_else(|| {
                                match crate::models::coreutils::coreutils_stdout_value(
                                    &words,
                                    cwd.clone(),
                                )? {
                                    // The modeled text omits the newline the command
                                    // ends its output with.
                                    ResourceExpr::Literal { value } => {
                                        Some(ResourceExpr::Literal {
                                            value: format!("{value}\n"),
                                        })
                                    }
                                    value => Some(value),
                                }
                            })
                            .or_else(|| {
                                // A program whose model knows the shape of
                                // what it prints, run as that program.
                                let shape = self
                                    .runs_named_program(builder, env, &words, execution)
                                    .then(|| {
                                        let dispatched = crate::exec::dispatch_program_name(
                                            &words[0],
                                            self.nest.os_dialect(builder),
                                        )?;
                                        self.nest.catalog.find(dispatched)?.printed_shape(&words)
                                    })
                                    .flatten()?;
                                Some(match shape {
                                    PrintedShape::LiteralLines(value) => {
                                        // Only direct literal arguments, not
                                        // a variable or another capture that
                                        // happened to resolve to an integer.
                                        if !whole
                                            || items.len() != 1
                                            || literal_command_words(cmd).as_deref()
                                                != Some(words.as_slice())
                                            || !self.runs_literal_lines_program(
                                                builder, env, &words, execution,
                                            )
                                            || !literal_lines_launch(
                                                builder,
                                                self.nest.os_dialect(builder),
                                                execution,
                                                start..end,
                                                &words,
                                            )
                                        {
                                            return None;
                                        }
                                        ResourceExpr::Literal { value }
                                    }
                                    PrintedShape::Segment => ResourceExpr::printed_segment(),
                                    PrintedShape::SegmentOrNothing => ResourceExpr::Union {
                                        alternatives: vec![
                                            ResourceExpr::Literal {
                                                value: String::new(),
                                            },
                                            ResourceExpr::printed_segment(),
                                        ],
                                    },
                                    // Field splitting cuts a name at a blank
                                    // into pieces that may start with `.`, so
                                    // the host must list no such name.
                                    PrintedShape::EntryNames { hidden } => {
                                        let listed = words[1..]
                                            .iter()
                                            .filter_map(Word::as_literal)
                                            .find(|word| !word.starts_with('-'))
                                            .unwrap_or(".");
                                        let ResourceExpr::Concrete {
                                            identity: ResourceIdentity::FsPath { path },
                                        } = crate::paths::resolve_fs_word_with_cwd(
                                            &Word::literal(listed),
                                            cwd.clone(),
                                        )
                                        else {
                                            return None;
                                        };
                                        let node = self.span_node(builder, cmd.span);
                                        crate::models::listed_names_survive_splitting(
                                            builder,
                                            node,
                                            &path,
                                            Some(1),
                                            false,
                                            false,
                                        )
                                        .then(|| ResourceExpr::printed_entry_names(hidden))?
                                    }
                                })
                            })?
                    }
                },
                _ => return None,
            };
            let value = match value {
                value if name == "pwd" => printed_path(value, self.nest.path_platform),
                value => value,
            };
            values.push(value);
        }
        Some(PrintedOutput {
            value: Some(printed_sequence(values, alternative)?),
            returned,
            changed_directory,
            assigned,
        })
    }

    /// Where the value reader stops following a function body's commands
    /// (a loop, an `exit`, an unfollowed chain, a limit), the call's output
    /// is not established: inside a function that marks the capture
    /// (`Shell::function_output_unestablished`). A capture's own commands
    /// keep a plain unknown.
    fn unfollowed_body(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        execution: ExecutionNodeRef,
    ) -> Option<PrintedOutput> {
        if !env.local_frames.is_empty() {
            self.function_output_unestablished(builder, execution);
        }
        None
    }

    /// Gives `assign`'s name its value in the value reader's copy of the
    /// shell, as a captured `NAME=VALUE` or `local NAME=VALUE` does; a local
    /// name is restored when its function returns (`function_output`).
    /// `None` where the value is unknown or the name is not a plain scalar
    /// the assignment replaces.
    #[allow(clippy::too_many_arguments)]
    fn bind_printed_assignment(
        &self,
        builder: &mut PlanBuilder,
        env: &mut Cow<'_, ShellEnv>,
        assign: &parse::ShellAssignment,
        local: bool,
        execution: ExecutionNodeRef,
        end: u32,
        depth: u64,
        depends_on_absence: &mut bool,
    ) -> Option<()> {
        let name = &assign.name;
        if assign.subscript.is_some()
            || assign.append
            || env.readonly.contains(name)
            || env.arrays.contains_key(name)
            || env.value_attributes.contains_key(name)
            || env.vars.get(name).is_some_and(|entry| entry.nameref)
        {
            return None;
        }
        // Plain assignments (`NAME=VALUE`) get no brace or pathname expansion;
        // `local NAME=VALUE` is a declaration builtin whose arguments still
        // undergo brace expansion before assignment rules suppress pathname
        // expansion.
        let expansions = WordExpansions::ASSIGNMENT_VALUE.with_brace(local);
        let [value] = <[_; 1]>::try_from(self.printed_argument_words(
            builder,
            env,
            &assign.value,
            expansions,
            execution,
            end,
            depth,
            depends_on_absence,
            &mut false,
        )?)
        .ok()?;
        let value = value.as_literal()?.to_string();
        let env = env.to_mut();
        if local {
            let previous = env.vars.get(name).cloned();
            env.local_frames
                .last_mut()?
                .bindings
                .entry(name.clone())
                .or_insert(CallerBinding {
                    scalar: previous,
                    array: None,
                    readonly: ReadonlyState::Writable,
                    certain: true,
                });
        }
        env.unset.remove(name);
        env.vars
            .insert(name.clone(), VarEntry::assigned_literal(value, assign.span));
        Some(())
    }

    /// The words one argument of a captured command expands to, where the
    /// value reader can tell them, as the shell expands a word under
    /// `expansions`; `None` where it cannot. A quoted part whose text is
    /// unknown is an unknown part, and sets `opaque_argument`.
    #[allow(clippy::too_many_arguments)]
    fn printed_argument_words(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        tok: &WordTok,
        expansions: WordExpansions,
        execution: ExecutionNodeRef,
        end: u32,
        depth: u64,
        depends_on_absence: &mut bool,
        opaque_argument: &mut bool,
    ) -> Option<Vec<Word>> {
        if !self.charge(builder, 1, 0, tok.span) {
            return None;
        }
        let segment_expansions = expansions.with_bracket_expression(opens_bracket_expression(tok));
        // A word that is `~` or starts `~/` names the home folder.
        if let [
            Seg::Literal {
                text,
                quoted: false,
            },
        ] = tok.segs.as_slice()
            && expansions.tilde != TildeExpansion::None
            && let Some(rest) = text
                .strip_prefix('~')
                .filter(|rest| rest.is_empty() || rest.starts_with('/'))
            && crate::shell::is_fixed_literal_text_at(rest, segment_expansions, false, false)
        {
            let home = self
                .fixed_parameter_text(env, "HOME")
                .filter(|home| !home.is_empty())?;
            return Some(vec![Word::literal(format!("{home}{rest}"))]);
        }
        // A pathname-expansion word (`/*`, `~/*`, `"$HOME"/*`) carries its
        // glob pattern into `echo`/`printf` so a shell running the captured
        // script judges the same reach.
        if expansions.pathname
            && let Some(patterns) = self.pathname_pattern_words(env, tok)
        {
            return Some(patterns);
        }
        // `"$@"` is each positional parameter as a word of its own.
        if let [
            Seg::AllArgs {
                quoted: true,
                joined: false,
            },
        ] = tok.segs.as_slice()
        {
            return Some(
                env.positional
                    .as_ref()?
                    .definite()?
                    .iter()
                    .map(|argument| argument.word.clone())
                    .collect(),
            );
        }
        let mut parts = Vec::new();
        let mut after_colon = false;
        for (index, seg) in tok.segs.iter().enumerate() {
            let fixed_literal = crate::shell::is_fixed_literal_segment_at(
                seg,
                segment_expansions,
                index == 0,
                after_colon,
            );
            after_colon = crate::shell::segment_ends_unquoted_colon(seg);
            match seg {
                Seg::Literal { text, .. } if fixed_literal => {
                    parts.push(WordPart::Literal(text.clone()))
                }
                // The shell keeps PWD as the directory it is in.
                Seg::Env { name, quoted }
                    if name == "PWD"
                        && !env.vars.contains_key(name)
                        && env.cwd_known
                        && env.physical_depth.is_none()
                        && env.cwd.is_some() =>
                {
                    let cwd = env.cwd.clone()?;
                    parts.push(WordPart::Literal(if *quoted {
                        cwd
                    } else {
                        plain_field(cwd, env)?
                    }));
                }
                Seg::Env { name, quoted: true } => {
                    if let Some(entry) = env.vars.get(name) {
                        if let Some(value) = &entry.value {
                            parts.push(WordPart::Literal(value.clone()));
                        } else if let Some(word) = entry.observed_word(builder, &env.chain_held) {
                            parts.extend(word.parts.clone());
                        } else {
                            return None;
                        }
                    } else if !env.unset.contains(name) {
                        parts.push(WordPart::Env(name.clone()));
                    } else {
                        return None;
                    }
                }
                Seg::Env {
                    name,
                    quoted: false,
                } if self.nest.resolver.is_some() => {
                    let value = self.fixed_parameter_text(env, name)?;
                    parts.push(WordPart::Literal(plain_field(value, env)?));
                }
                Seg::Positional {
                    index,
                    quoted: true,
                } => {
                    let word = if *index == 0 {
                        Some(Cow::Borrowed(env.argv0.as_deref()?))
                    } else {
                        env.positional.as_ref()?.argument(*index as usize - 1)
                    };
                    // A parameter past the last argument is empty.
                    match word {
                        Some(word) => parts.extend(word.word.parts.clone()),
                        None => *depends_on_absence = true,
                    }
                }
                // A path with no blank or pattern character is one
                // word whether quoted or not.
                Seg::Positional {
                    index,
                    quoted: false,
                } if self.nest.resolver.is_some() => {
                    let value = self.parameter_literal(env, "", Some(*index))?;
                    parts.push(WordPart::Literal(plain_field(value, env)?));
                }
                Seg::ScriptSource { quoted: false, .. } if self.nest.resolver.is_some() => {
                    let value = self.parameter_literal(env, "BASH_SOURCE", None)?;
                    parts.push(WordPart::Literal(plain_field(value, env)?));
                }
                Seg::Param {
                    name,
                    default: None,
                    transform: Some(transform),
                    quoted,
                    ..
                } if !matches!(transform, lex::ParamTransform::Indirect) => {
                    let value = self
                        .parameter_literal(env, name, name.parse().ok())
                        .and_then(|value| apply_parameter_transform(value, transform, |_| None))?;
                    parts.push(WordPart::Literal(if *quoted {
                        value
                    } else {
                        plain_field(value, env)?
                    }));
                }
                Seg::ScriptSource {
                    quoted: true,
                    indexed,
                } => {
                    if self.nest.resolver.is_none() {
                        if *indexed {
                            parts.push(WordPart::Unknown);
                        } else if let Some(entry) = env.vars.get("BASH_SOURCE") {
                            if let Some(value) = &entry.value {
                                parts.push(WordPart::Literal(value.clone()));
                            } else if let Some(word) = entry.observed_word(builder, &env.chain_held)
                            {
                                parts.extend(word.parts.clone());
                            } else {
                                return None;
                            }
                        } else {
                            parts.push(WordPart::Env("BASH_SOURCE".into()));
                        }
                    } else if let Some(path) = &env.script_source {
                        parts.push(WordPart::Literal(path.clone()));
                    } else {
                        parts.extend(env.argv0.as_ref()?.word.parts.clone());
                    }
                }
                Seg::Special | Seg::ShellPid | Seg::BackgroundPid { .. } => {
                    parts.push(WordPart::Unknown)
                }
                Seg::CommandSub { source, quoted, .. } => {
                    if !quoted && self.nest.resolver.is_none() {
                        return None;
                    }
                    let value = self.substitution_value(
                        builder,
                        env,
                        source,
                        execution,
                        end,
                        end,
                        depth + 1,
                        &mut None,
                        depends_on_absence,
                    );
                    let Some(value) = value else {
                        if *quoted {
                            *opaque_argument = true;
                            parts.push(WordPart::Unknown);
                            continue;
                        }
                        return None;
                    };
                    if !quoted
                        && !matches!(&value, ResourceExpr::Literal { value } if !value.is_empty() && !value.contains(|c: char| c.is_whitespace() || "*?[".contains(c)))
                    {
                        return None;
                    }
                    // Known text joins the literal text around it, so
                    // `"$(dirname "$0")/.."` is one literal word.
                    parts.push(match value {
                        ResourceExpr::Literal { value } => WordPart::Literal(value),
                        value => WordPart::Value(value),
                    });
                }
                // `${NAME:-WORD}` and `${NAME-WORD}`.
                Seg::Param {
                    name,
                    default: Some(default),
                    transform: None,
                    quoted,
                    unwalked_substitution: false,
                } if !default.assign && !default.alternate && !default.error => {
                    let value = self.defaulted_parameter_text(
                        builder,
                        env,
                        name,
                        default,
                        *quoted,
                        tok.span,
                        execution,
                        end,
                        depth,
                        depends_on_absence,
                        opaque_argument,
                    );
                    match value {
                        Some(value) if *quoted => parts.push(WordPart::Literal(value)),
                        Some(value) => parts.push(WordPart::Literal(plain_field(value, env)?)),
                        // A quoted expansion of unknown value is still one
                        // argument.
                        None if *quoted => {
                            *opaque_argument = true;
                            parts.push(WordPart::Unknown);
                        }
                        None => return None,
                    }
                }
                // A quoted parameter still contributes one argument.
                // The walk already expanded it for the modeled effect.
                Seg::Param { quoted: true, .. } => {
                    *opaque_argument = true;
                    parts.push(WordPart::Unknown);
                }
                _ => return None,
            }
        }
        Some(vec![Word::new(parts)])
    }

    /// The text `${NAME:-WORD}` or `${NAME-WORD}` expands to: NAME's value
    /// when it is set (and, with the colon, not empty), else WORD's. `None`
    /// where either is unknown. A `~` in WORD is left unknown: whether the
    /// shell expands it there depends on quoting the lexer does not keep.
    #[allow(clippy::too_many_arguments)]
    fn defaulted_parameter_text(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        name: &str,
        default: &lex::ParamDefault,
        quoted: bool,
        span: ShellSpan,
        execution: ExecutionNodeRef,
        end: u32,
        depth: u64,
        depends_on_absence: &mut bool,
        opaque_argument: &mut bool,
    ) -> Option<String> {
        let positional = name.parse::<u32>().ok();
        if self.parameter_is_set(env, name, positional, default.colon)? {
            return self.parameter_literal(env, name, positional);
        }
        if default.word.contains('~') {
            return None;
        }
        let word = lex::lex_parameter_word(&default.word, quoted, span)?;
        let [word] = <[_; 1]>::try_from(self.printed_argument_words(
            builder,
            env,
            &word,
            WordExpansions::POST_BRACE,
            execution,
            end,
            depth,
            depends_on_absence,
            opaque_argument,
        )?)
        .ok()?;
        Some(word.as_literal()?.to_string())
    }

    /// The generated part of a mktemp name cannot introduce splitting or
    /// pattern bytes. Check the actual arguments and the root the model used.
    fn mktemp_path_stays_one_field(
        &self,
        producer: &effinterp_proto::ExecutionNode,
        path: &ResourceExpr,
    ) -> bool {
        let plain = |text: &str| {
            !text.starts_with('=')
                && !text.contains([
                    ' ', '\t', '\n', '\0', '*', '?', '[', ']', '\\', '(', ')', '|', '#', '^', '~',
                    '<', '>',
                ])
        };
        let single_name_argument = |argument: &ResourceExpr| {
            let ResourceExpr::Literal { value } = argument else {
                return false;
            };
            let spelling = value.strip_prefix("--tmpdir=").unwrap_or(value);
            if spelling.is_empty() || !plain(spelling) {
                return false;
            }
            // BSD -t can print a generated name in addition to a template's
            // name, and BSD --tmpdir need not consume the following word.
            match value.strip_prefix('-') {
                Some("-tmpdir" | "-dry-run") => false,
                Some(flags) if !flags.starts_with('-') => !flags
                    .split('p')
                    .next()
                    .unwrap_or_default()
                    .contains(['t', 'u']),
                _ => true,
            }
        };
        if self.nest.path_platform != effinterp_proto::PathPlatform::Posix
            || !producer.argv.iter().skip(1).all(single_name_argument)
        {
            return false;
        }
        let safe_root = |root: &str| root.is_empty() || root.starts_with('/') && plain(root);
        match path {
            ResourceExpr::Pattern { .. } => true,
            ResourceExpr::Join { parts } if matches!(parts.first(), Some(ResourceExpr::Environment { name }) if name == "TMPDIR") => {
                match producer.environment.get("TMPDIR") {
                    Some(Some(ResourceExpr::Literal { value })) => safe_root(value),
                    Some(None) => true,
                    Some(Some(_)) => false,
                    None => {
                        self.nest.injected_environment_node_for("TMPDIR").is_none()
                            && self.nest.host_environment_context().is_some_and(|context| {
                                context.env.get("TMPDIR").map_or_else(
                                    || context.env_unset.contains("TMPDIR"),
                                    |root| safe_root(root),
                                )
                            })
                    }
                }
            }
            _ => false,
        }
    }

    /// The path a substitution prints when it reads one out of a data file
    /// the call names (`crate::data_file`): the whole of a one-line file
    /// (`cat FILE`, `< FILE`), the string `jq -r .KEY.KEY FILE` selects, or
    /// the exact text a program the substitution launches proves it prints
    /// (`PlanBuilder::record_printed_text`), such as Python printing a JSON
    /// or YAML key. The file is read as the host and the plan's earlier
    /// writes leave it. A `cat FILE` capture preserves bounded text so its
    /// use in a quoted word or assignment can retain embedded whitespace.
    fn written_pid_value(&self, builder: &PlanBuilder, path: &str) -> Option<ResourceExpr> {
        use crate::builder::WrittenSource;
        let retained = self
            .nest
            .resolver
            .is_some_and(|resolver| resolver.retains_pid_file(path));
        if (!retained && !builder.has_written_background_pid)
            || !builder.pid_file_mutations_are_known()
        {
            return None;
        }
        match builder.written_source(path, |resource, path| {
            self.nest.source_mutation_may_alias(resource, path)
        }) {
            WrittenSource::BackgroundPid(launch, _) => Some(ResourceExpr::background_pid(launch)),
            WrittenSource::Host if retained => {
                Some(ResourceExpr::captured_file_bytes(path.to_owned()))
            }
            _ => None,
        }
    }

    fn data_file_value(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        source: &str,
        items: &[ShellItem],
        execution: ExecutionNodeRef,
        depends_on_absence: &mut bool,
    ) -> Option<ResourceExpr> {
        use crate::data_file::{DataFormat, MAX_PATH_BYTES, key_value, one_path_word};
        use crate::shell::captured_file::{
            command_substitution_file_path, external_program, served_text,
        };
        let [
            ShellItem::Pipeline {
                cmds,
                conditional: false,
                short_circuit: None,
            },
        ] = items
        else {
            return None;
        };
        let [cmd] = cmds.as_slice() else {
            return None;
        };
        // The substitution drops the trailing newlines of what it captures.
        let path_text = |text: &str| {
            one_path_word(text.trim_end_matches('\n')).map(|text| ResourceExpr::Literal {
                value: text.to_owned(),
            })
        };
        let cache_program = direct_cache_stdout_program(env, cmd);
        if let Some(text) = builder.printed_text_within(execution, cache_program.as_deref()) {
            return path_text(text);
        }
        if !cmd.assignments.is_empty() {
            return None;
        }
        let resolved = |word: &str| match crate::paths::resolve_fs_word_with_cwd(
            &Word::literal(word),
            env.cwd_resource.clone(),
        ) {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Some(path),
            _ => None,
        };
        // `$(cat FILE)` and `$(< FILE)` hold FILE's bytes.
        if let Some(path) = command_substitution_file_path(env, source) {
            if let Some(value) = self.written_pid_value(builder, &path) {
                return Some(value);
            }
            // The source resolver also returns Missing for undeclared bytes
            // in a replay. Only a path fact proves that cat prints nothing.
            let text =
                match self
                    .nest
                    .resolve_data_file(builder, &path, crate::SourceNamespace::Host)
                {
                    crate::nest::SourceResolution::Source { source, .. } => source,
                    crate::nest::SourceResolution::Refused(crate::SourceRefusal::Unavailable(
                        crate::UnavailableReason::Missing,
                    )) if matches!(builder.budget().observe_path(&path),
                    effinterp_proto::ObservationOutcome::Path(fact)
                        if fact.kind == effinterp_proto::PathKind::Missing) =>
                    {
                        *depends_on_absence = true;
                        String::new()
                    }
                    _ => return None,
                };
            let text = text.trim_end_matches('\n');
            return (text.len() <= MAX_PATH_BYTES && !text.contains('\0')).then(|| {
                ResourceExpr::Literal {
                    value: text.to_owned(),
                }
            });
        }
        let words = literal_command_words(cmd)?;
        let words = words
            .iter()
            .map(Word::as_literal)
            .collect::<Option<Vec<_>>>()?;
        let ["jq", "-r" | "--raw-output", filter, file] = words.as_slice() else {
            return None;
        };
        if !external_program(env, "jq") || file.starts_with('-') {
            return None;
        }
        let keys = jq_key_path(filter)?;
        let text = served_text(&resolved(file)?, self.nest, builder)?;
        path_text(&key_value(&text, DataFormat::Json, &keys)?)
    }

    /// The stdout of a single `sed -n Np FILE`, when the nested invocation
    /// actually modeled that read and the source resolver can supply its bytes.
    fn sed_printed_line(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        script: &Word,
        file: &Word,
        effects: std::ops::Range<u32>,
    ) -> Option<ResourceExpr> {
        let line = script.as_literal()?.strip_suffix('p')?;
        if line.starts_with('0')
            || !line.bytes().all(|byte| byte.is_ascii_digit())
            || file.as_literal()?.starts_with('-')
        {
            return None;
        }
        let index = line.parse::<usize>().ok()?.checked_sub(1)?;
        let resource = crate::paths::resolve_fs_word_with_cwd_on_platform(
            file,
            env.cwd_resource.clone(),
            self.nest.path_platform,
        );
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } = &resource
        else {
            return None;
        };
        if !effects.map(|index| index as usize).any(|index| {
            builder.effect_execution_command(index) == Some("sed")
                && builder.effect_operation(index) == Some("filesystem.read")
                && builder.effect_resource(index) == Some(&resource)
        }) {
            return None;
        }
        let text = super::super::captured_file::served_text(path, self.nest, builder)?;
        let value = text.split_terminator('\n').nth(index)?;
        // The empty argv value cannot select a file. Path consumers can
        // still treat it as the cwd, so leave this capture unresolved.
        if value.is_empty() {
            return None;
        }
        Some(ResourceExpr::Literal {
            value: value.to_owned(),
        })
    }

    /// Where `cd ARGUMENTS` leads a command substitution that then runs `pwd`,
    /// and the physical depth there, as the shell walk's own change finds
    /// them: options and the CDPATH search included, the change assumed to
    /// succeed. `None` where the walk would lose the directory, the host shows
    /// the change fails, or a CDPATH search the output keeps prints the
    /// directory into the capture.
    fn substitution_directory_change(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        cmd: &ShellSimpleCommand,
        arguments: &[Word],
        output_discarded: bool,
    ) -> Option<(ResourceExpr, Option<usize>)> {
        use super::directory_change::{
            DirectoryChange, directory_change, physical_depth_after, searches_cdpath,
        };
        let arguments = arguments
            .iter()
            .map(|word| super::function_output::printed_argument(word, cmd.span))
            .collect::<Vec<_>>();
        let platform = self.nest.path_platform;
        match directory_change("cd", &arguments, env.physical_cd) {
            DirectoryChange::Target(target, physical) if !env.captured_cwd => {
                let text = target.word.as_literal()?;
                let uses_cwd = crate::paths::directory_change_uses_cwd(text, platform);
                if uses_cwd
                    && env
                        .physical_depth
                        .is_some_and(|depth| physical_depth_after(depth, text).is_none())
                {
                    return None;
                }
                // A CDPATH entry the change goes through prints the
                // directory, even `.` naming the lexical one; only an unset
                // or empty CDPATH keeps a searched change silent.
                let mut scratch = env.clone();
                if !output_discarded && searches_cdpath(text) {
                    for assign in &cmd.assignments {
                        self.bind_shell_assignment(
                            builder,
                            &mut scratch,
                            assign,
                            false,
                            false,
                            false,
                        );
                    }
                    let silent = match self.parameter_is_set(&scratch, "CDPATH", None, true) {
                        Some(set) => !set,
                        // With no host channel the walk's own change also
                        // takes an unassigned CDPATH as unset.
                        None => {
                            builder.budget().observations.is_none()
                                && !scratch.vars.contains_key("CDPATH")
                        }
                    };
                    if !silent {
                        return None;
                    }
                    scratch = env.clone();
                }
                let lexical = crate::paths::resolve_fs_word_with_cwd_on_platform(
                    &target.word,
                    env.cwd_resource.clone(),
                    platform,
                );
                let (entered, _) = self.directory_destination(
                    builder,
                    &mut scratch,
                    &cmd.assignments,
                    target,
                    lexical.clone(),
                    true,
                )?;
                let moved = entered != lexical;
                if moved && !output_discarded {
                    return None;
                }
                let depth = if physical {
                    Some(0)
                } else if uses_cwd && !moved {
                    env.physical_depth
                        .and_then(|depth| physical_depth_after(depth, text))
                } else {
                    None
                };
                Some((entered, depth))
            }
            DirectoryChange::Target(target, false) | DirectoryChange::Captured(target) => Some((
                crate::paths::resolve_fs_word_with_cwd_on_platform(
                    &target.word,
                    env.cwd_resource.clone(),
                    platform,
                ),
                None,
            )),
            _ => None,
        }
    }

    /// The path `which NAME`, `env which NAME`, `type -P NAME` or `command -v
    /// NAME` prints: the first PATH candidate the host shows to be an
    /// executable file. `type -P` searches PATH even for a builtin, function
    /// or alias name. A candidate whose executable bit the host did not
    /// report may be the answer or be passed over, so it joins the later
    /// candidates and an unknown result as alternatives. A search that
    /// establishes no candidate recovers nothing.
    fn located_command(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        words: &[Word],
    ) -> Option<ResourceExpr> {
        let words = words
            .iter()
            .map(Word::as_literal)
            .collect::<Option<Vec<_>>>()?;
        let command = match words.as_slice() {
            ["which", command]
            | ["env", "which", command]
            | ["type", "-P", command]
            | ["type", "-P", "--", command] => *command,
            // The shell names a function, alias or builtin instead of a file.
            ["command", "-v", command] | ["command", "-v", "--", command]
                if !crate::shell::shell_builtin(command)
                    && !env.functions.contains_key(*command)
                    && !env.function_alternatives.contains_key(*command)
                    && !env.aliases.contains_key(*command)
                    && !env.alias_alternatives.contains_key(*command) =>
            {
                *command
            }
            _ => return None,
        };
        if command.is_empty() || command.starts_with('-') || command.contains('/') {
            return None;
        }
        self.command_on_path(builder, env, command)
    }

    /// Whether a capture's command `words` runs the program its model
    /// describes by name, so the shape the model states for its output
    /// holds (`CommandModel::printed_shape`): the name is no function,
    /// alias or `hash -p` binding, no unread code ran that could make one,
    /// no shell above the capture read startup code first, a spelled path
    /// is an established program, and where the call changed PATH from the
    /// host's, the search finds the name in an established directory.
    fn runs_named_program(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        words: &[Word],
        execution: ExecutionNodeRef,
    ) -> bool {
        let Some(name) = words.first().and_then(Word::as_literal) else {
            return false;
        };
        if env.unread_source
            || !super::super::captured_file::external_program(env, name)
            || env.hashed.contains_key(name)
            || env.hash_alternatives.contains_key(name)
            || builder.startup_code_ran_above(execution)
        {
            return false;
        }
        if name.contains('/') {
            return crate::exec::established_program(&words[0], self.nest.os_dialect(builder));
        }
        let host_path = self
            .nest
            .host_environment_context()
            .and_then(|context| context.env.get("PATH"));
        let path_changed = match env.vars.get("PATH") {
            None => env.unset.contains("PATH"),
            Some(entry) => {
                entry.script_set || entry.script_may_set || entry.value.as_ref() != host_path
            }
        };
        !path_changed
            || matches!(self.search_command_path(builder, env, name),
                Some(ResourceExpr::Literal { value })
                    if crate::exec::established_program(&Word::literal(value.as_str()), self.nest.os_dialect(builder)))
    }

    /// Exact printed lines require an observed executable and its followed
    /// system identity, for absolute spellings and PATH lookups alike.
    pub(in crate::shell) fn runs_literal_lines_program(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        words: &[Word],
        execution: ExecutionNodeRef,
    ) -> bool {
        use effinterp_proto::{Fact, ObservationOutcome, PathKind};

        if !builder.is_host_realm()
            || self.nest.path_platform != effinterp_proto::PathPlatform::Posix
            || !self.runs_named_program(builder, env, words, execution)
        {
            return false;
        }
        let Some(spelling) = words.first().and_then(Word::as_literal) else {
            return false;
        };
        if env.uncertain_bindings.contains(spelling) || env.uncertain_bindings.contains("PATH") {
            return false;
        }
        let dialect = self.nest.os_dialect(builder);
        let Some(name) = crate::exec::dispatch_program_name(&words[0], dialect) else {
            return false;
        };
        let value = if spelling.contains('/') {
            if self.plan_may_place_program(builder, spelling) {
                return false;
            }
            spelling.to_owned()
        } else {
            let Some(ResourceExpr::Literal { value }) =
                self.search_command_path(builder, env, spelling)
            else {
                return false;
            };
            value
        };
        let system_program = |path: &str| {
            path.starts_with('/')
                && crate::exec::dispatch_program_name(&Word::literal(path), dialect) == Some(name)
        };
        system_program(&value)
            && matches!(builder.budget().observe_path(&value), ObservationOutcome::Path(fact)
                if fact.executable == Some(true)
                    && matches!(&fact.followed, Fact::Known(target)
                    if target.kind == Fact::Known(PathKind::File) && system_program(&target.path)))
    }

    /// The literal argv of a lone capture whose command model knows its
    /// printed lines. The caller must still establish program identity.
    pub(in crate::shell) fn literal_lines_capture(&self, source: &str) -> Option<Vec<Word>> {
        let lexed = lex::lex(source);
        if lexed.error.is_some() {
            return None;
        }
        let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
        let [
            ShellItem::Pipeline {
                cmds,
                conditional: false,
                short_circuit: None,
            },
        ] = items.as_slice()
        else {
            return None;
        };
        let [cmd] = cmds.as_slice() else {
            return None;
        };
        let words = literal_command_words(cmd)?;
        let model = words
            .first()
            // `printed_shape` judges a spelled path by the POSIX program
            // directories; the caller establishes the program on the host.
            .and_then(|word| {
                crate::exec::dispatch_program_name(word, effinterp_proto::OsDialect::Unknown)
            })
            .and_then(|name| self.nest.catalog.find(name))?;
        matches!(
            model.printed_shape(&words),
            Some(PrintedShape::LiteralLines(_))
        )
        .then_some(words)
    }

    pub(super) fn command_on_path(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        command: &str,
    ) -> Option<ResourceExpr> {
        self.search_command_path(builder, env, command)
            .filter(|path| !matches!(path, ResourceExpr::Literal { value } if value.is_empty()))
    }

    /// A known empty answer means every PATH entry was checked and the
    /// lookup finds nothing. An unavailable answer may still name a program.
    pub(super) fn search_command_path(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        command: &str,
    ) -> Option<ResourceExpr> {
        use effinterp_proto::{Fact, ObservationOutcome, PathKind};
        if !builder.is_host_realm() || builder.budget().observations.is_none() {
            return None;
        }
        // The shell's own PATH when the script holds one, else the one the
        // shell was started with.
        let path = match env.vars.get("PATH") {
            _ if env.unset.contains("PATH") => return None,
            Some(entry) => entry.value.clone()?,
            None => match self
                .nest
                .context
                .and_then(|context| context.env.get("PATH"))
            {
                Some(path) => path.clone(),
                // The search reads PATH, so the host is asked for it.
                None => {
                    builder.effect(Effect {
                        id: Default::default(),
                        operation: Operation::new("environment.read"),
                        resource: ResourceExpr::Concrete {
                            identity: ResourceIdentity::EnvironmentVariable {
                                name: "PATH".into(),
                            },
                        },
                        attributes: Default::default(),
                        modality: Modality::May,
                        request_assurance: effinterp_proto::RequestAssurance::Conservative,
                        realm: effinterp_proto::ExecutionRealm::Host,
                        condition: None,
                        execution: ExecutionNodeRef(0),
                        provenance: self.scope.iter().copied().collect(),
                    });
                    return None;
                }
            },
        };
        let literal = |value: String| ResourceExpr::Literal { value };
        let mut candidates = Vec::new();
        let mut complete = true;
        for directory in path.split(':') {
            let candidate = format!("{}/{command}", directory.trim_end_matches('/'));
            // A relative directory, a candidate this plan changed and one the
            // host does not answer end what the search can establish.
            if !directory.starts_with('/') || self.plan_may_place_program(builder, &candidate) {
                complete = false;
                break;
            }
            let ObservationOutcome::Path(fact) = builder.budget().observe_path(&candidate) else {
                complete = false;
                break;
            };
            let file = match &fact.followed {
                Fact::Known(target) => target.kind == Fact::Known(PathKind::File),
                Fact::Unavailable(_) => fact.kind == PathKind::File,
            };
            if fact.kind == PathKind::Symlink
                && !file
                && fact.executable != Some(false)
                && !matches!(fact.followed, Fact::Known(ref target) if matches!(&target.kind, Fact::Known(kind) if *kind != PathKind::File))
            {
                complete = false;
                break;
            }
            match fact.executable {
                Some(true) if file => {
                    if candidates.is_empty() {
                        return Some(literal(candidate));
                    }
                    candidates.push(literal(candidate));
                    return Some(ResourceExpr::Union {
                        alternatives: candidates,
                    });
                }
                None if file => candidates.push(literal(candidate)),
                _ => {}
            }
        }
        if candidates.is_empty() {
            return complete.then(|| literal(String::new()));
        }
        candidates.push(crate::value::unresolved_resource("fs_path"));
        Some(ResourceExpr::Union {
            alternatives: candidates,
        })
    }

    /// The PATH a search reads, when the script or the host states it.
    pub(super) fn known_path(&self, env: &ShellEnv) -> Option<String> {
        match env.vars.get("PATH") {
            _ if env.unset.contains("PATH") => None,
            Some(entry) => entry.value.clone(),
            None => self
                .nest
                .context
                .and_then(|context| context.env.get("PATH").cloned()),
        }
    }

    /// Whether this plan may have put a program at `candidate`: a write the
    /// host cannot vouch for, a link it created there or a mode it changed.
    pub(super) fn plan_may_place_program(&self, builder: &PlanBuilder, candidate: &str) -> bool {
        !matches!(
            builder.written_executable_source(candidate, |entry, path| {
                self.nest.source_mutation_may_alias(entry, path)
            }),
            crate::builder::WrittenSource::Host
        ) || builder.created_alias_path(candidate).is_some()
            || builder
                .written_executable_mode(candidate, &mut Vec::new())
                .is_some()
    }

    /// Parse a single simple `echo`/`printf` stage from `source` and brace-expand
    /// its arguments, returning `(cmd, name, arguments, max_words)`.
    fn parse_printer_process_stage(
        &self,
        env: &ShellEnv,
        source: &str,
    ) -> Option<(parse::ShellSimpleCommand, String, Vec<WordTok>, usize)> {
        let lexed = lex::lex(source);
        if lexed.error.is_some() {
            return None;
        }
        let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
        let [
            ShellItem::Pipeline {
                cmds,
                conditional: false,
                short_circuit: None,
            },
        ] = items.as_slice()
        else {
            return None;
        };
        let [cmd] = cmds.as_slice() else {
            return None;
        };
        if !cmd.assignments.is_empty() || !cmd.redirs.is_empty() {
            return None;
        }
        // Bash performs brace expansion first on command words (before tilde,
        // parameter, and pathname expansion). Expand each token up to
        // `MAX_BRACE_EXPANSIONS` and bound the total word count by
        // `max_shell_words`; overflow or unsupported brace endpoints fail
        // closed (returning `None`). After brace expansion, any remaining
        // unquoted `{` is literal.
        let max_words = usize::try_from(self.nest.limits.max_shell_words).unwrap_or(usize::MAX);
        let brace_cap = max_words.min(crate::shell::MAX_BRACE_EXPANSIONS);
        let mut expanded = Vec::with_capacity(cmd.words.len().min(max_words));
        for tok in &cmd.words {
            let crate::shell::brace::BraceExpansion::Words(words) =
                crate::shell::brace::expand(tok, brace_cap)
            else {
                return None;
            };
            if expanded.len().saturating_add(words.len()) > max_words {
                return None;
            }
            expanded.extend(words);
        }
        let (head, mut rest) = expanded.split_first()?;
        let mut name = self.fixed_word_text(env, head, WordExpansions::POST_BRACE)?;
        let mut skipped_functions = false;
        if name == "builtin"
            && !env.functions.contains_key("builtin")
            && !env.function_alternatives.contains_key("builtin")
            && !env.disabled_builtins.contains("builtin")
            && !(env.expand_aliases
                && (env.aliases.contains_key("builtin")
                    || env.alias_alternatives.contains_key("builtin")))
        {
            if let Some((first, after)) = rest.split_first()
                && self
                    .fixed_word_text(env, first, WordExpansions::POST_BRACE)
                    .as_deref()
                    == Some("--")
            {
                rest = after;
            }
            let (inner, after) = rest.split_first()?;
            let inner_name = self.fixed_word_text(env, inner, WordExpansions::POST_BRACE)?;
            if !crate::shell::shell_builtin(&inner_name) {
                return None;
            }
            name = inner_name;
            rest = after;
            skipped_functions = true;
        }
        if !matches!(
            literal_output::system_twin(&name).unwrap_or(&name),
            "echo" | "printf"
        ) || env.disabled_builtins.contains(&name)
            || !skipped_functions
                && (env.functions.contains_key(&name)
                    || env.function_alternatives.contains_key(&name)
                    || env.expand_aliases
                        && (env.aliases.contains_key(&name)
                            || env.alias_alternatives.contains_key(&name)))
        {
            return None;
        }
        Some((cmd.clone(), name, rest.to_vec(), max_words))
    }

    /// Expand a printer process stage's post-brace arguments when at least one
    /// carries a pathname-expansion pattern (`WordPart::Glob`), rendering plain
    /// arguments with `process_output_word` and bounding total words by `max_words`.
    fn process_output_pattern_arguments(
        &self,
        env: &ShellEnv,
        arguments: &[WordTok],
        max_words: usize,
    ) -> Option<Vec<Word>> {
        let mut rendered = Vec::with_capacity(arguments.len());
        let mut has_glob = false;
        for word in arguments {
            if let Some(patterns) = self.pathname_pattern_words(env, word) {
                if rendered.len().saturating_add(patterns.len()) > max_words {
                    return None;
                }
                has_glob = true;
                rendered.extend(patterns);
            } else {
                let word = self.process_output_word(env, word)?;
                if rendered.len() >= max_words {
                    return None;
                }
                rendered.push(word);
            }
        }
        has_glob.then_some(rendered)
    }

    /// What a `<(…)` body or a pipeline stage feeding a compound command
    /// writes when it is one `echo` or `printf`, so a later read of its
    /// output sees it before the body is analyzed. Fixed words give the exact
    /// bytes; a quoted expansion the shell has not established stays an
    /// unknown part between them, as does an unquoted last argument that
    /// fills a `printf` format's last conversion. The flag says the subject
    /// spells out every byte (`Shell::spells_subject`): `source` is part of
    /// its text, and every word is literal there.
    pub(in crate::shell) fn literal_process_output(
        &self,
        env: &ShellEnv,
        source: &str,
    ) -> Option<(Word, bool)> {
        let (cmd, name, arguments, max_words) = self.parse_printer_process_stage(env, source)?;
        let max_bytes = self.nest.limits.max_source_bytes;
        let fixed = |arguments: &[WordTok]| {
            arguments
                .iter()
                .map(|word| self.process_output_word(env, word))
                .collect::<Option<Vec<_>>>()
        };
        let output = match fixed(&arguments) {
            Some(arguments) => literal_output::render_words(
                Some(&name),
                &arguments.iter().collect::<Vec<_>>(),
                None,
                max_bytes,
            ),
            None => self
                .process_output_pattern_arguments(env, &arguments, max_words)
                .and_then(|arguments| {
                    literal_output::render_pattern_words(
                        Some(&name),
                        &arguments.iter().collect::<Vec<_>>(),
                        None,
                        env.cwd.as_deref(),
                        self.nest.path_platform,
                        max_bytes,
                    )
                })
                // Only the last argument may be unquoted and unestablished.
                .or_else(|| {
                    let (_, before) = arguments.split_last()?;
                    literal_output::render_printf_open_tail(
                        Some(&name),
                        &fixed(before)?.iter().collect::<Vec<_>>(),
                        max_bytes,
                    )
                }),
        };
        let output = output.filter(|output| {
            !output
                .parts
                .iter()
                .any(|part| matches!(part, WordPart::Literal(text) if text.contains('\0')))
        })?;
        let spelled = self.spells_subject()
            && literal_command_words(&cmd).is_some()
            && output.as_literal().is_some();
        Some((output, spelled))
    }

    /// Recover [`crate::models::PrintedPaths`] from a single-stage `echo`/`printf`
    /// process substitution or compound-pipeline producer carrying pathname
    /// expansion patterns (including NUL-delimited `printf '%s\0'`).
    pub(in crate::shell) fn printed_paths_process_output(
        &self,
        env: &ShellEnv,
        source: &str,
    ) -> Option<crate::models::PrintedPaths> {
        let (_, name, arguments, max_words) = self.parse_printer_process_stage(env, source)?;
        let rendered = self.process_output_pattern_arguments(env, &arguments, max_words)?;
        literal_output::render_printed_paths(
            Some(&name),
            &rendered.iter().collect::<Vec<_>>(),
            None,
            self.nest.path_platform,
            self.nest.limits.max_source_bytes,
        )
    }

    /// One argument of a `literal_process_output` producer: its fixed text,
    /// with each quoted expansion of unestablished value as an unknown part.
    fn process_output_word(&self, env: &ShellEnv, word: &WordTok) -> Option<Word> {
        let mut parts = Vec::new();
        let mut after_colon = false;
        for (index, segment) in word.segs.iter().enumerate() {
            if index == 0
                && let Seg::Literal {
                    text,
                    quoted: false,
                } = segment
                && (text.starts_with("~/") || text == "~" && word.segs.len() == 1)
            {
                let tail = &text[1..];
                if !crate::shell::is_fixed_literal_text_at(
                    tail,
                    WordExpansions::POST_BRACE,
                    false,
                    false,
                ) {
                    return None;
                }
                let home = self.resolved_tilde_home(env)?;
                parts.push(WordPart::Literal(format!("{home}{tail}")));
                after_colon = crate::shell::segment_ends_unquoted_colon(segment);
                continue;
            }
            let fixed = self.fixed_segment_text(
                env,
                segment,
                WordExpansions::POST_BRACE,
                index == 0,
                after_colon,
            );
            after_colon = crate::shell::segment_ends_unquoted_colon(segment);
            parts.push(match (fixed, segment) {
                (Some(text), _) => WordPart::Literal(text),
                (None, segment) if one_word_quoted_expansion(segment) => WordPart::Unknown,
                _ => return None,
            });
        }
        Some(Word::new(parts))
    }

    fn fixed_segment_text(
        &self,
        env: &ShellEnv,
        segment: &Seg,
        expansions: WordExpansions,
        at_word_start: bool,
        after_colon: bool,
    ) -> Option<String> {
        match segment {
            Seg::Literal { text, .. }
                if crate::shell::is_fixed_literal_segment_at(
                    segment,
                    expansions,
                    at_word_start,
                    after_colon,
                ) =>
            {
                Some(text.clone())
            }
            // A definite value expands to itself, whether the
            // script assigned it or the shell started with it.
            Seg::Env { name, quoted: true } => self.fixed_parameter_text(env, name),
            _ => None,
        }
    }

    /// A word's text when it is fixed under `expansions`: literal segments free
    /// of active expansion characters, and quoted variables whose value the
    /// shell has already established.
    pub(in crate::shell) fn fixed_word_text(
        &self,
        env: &ShellEnv,
        word: &WordTok,
        expansions: WordExpansions,
    ) -> Option<String> {
        let mut value = String::new();
        let mut after_colon = false;
        for (index, segment) in word.segs.iter().enumerate() {
            value.push_str(&self.fixed_segment_text(
                env,
                segment,
                expansions,
                index == 0,
                after_colon,
            )?);
            after_colon = crate::shell::segment_ends_unquoted_colon(segment);
        }
        Some(value)
    }

    pub(super) fn fixed_parameter_text(&self, env: &ShellEnv, name: &str) -> Option<String> {
        let target = env.reference_target(name)?;
        env.vars
            .get(&target)
            .and_then(|entry| entry.value.clone())
            .or_else(|| self.parameter_literal(env, name, None))
    }

    /// A command substitution whose body has a modeled stdout producer, or
    /// contains reads while captured stdout remains available, becomes a
    /// pending flow stage for the enclosing word.
    pub(super) fn substitution_producer(
        &self,
        builder: &mut PlanBuilder,
        source: &str,
        span: ShellSpan,
        execution: ExecutionNodeRef,
        start: u32,
        end: u32,
    ) -> Option<usize> {
        if end <= start {
            return None;
        }
        let lexed = lex::lex(source);
        if lexed.error.is_some() {
            return None;
        }
        let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
        let single_command = match items.as_slice() {
            [ShellItem::Pipeline { cmds, .. }] => match cmds.as_slice() {
                [cmd] => Some(cmd),
                _ => None,
            },
            _ => None,
        };
        if single_command.is_some_and(|cmd| {
            cmd.assignments.is_empty()
                && cmd.words.is_empty()
                && matches!(cmd.redirs.as_slice(), [redir]
                if redir.kind == RedirKind::In && redir.named_fd.is_none() && redir.fd.unwrap_or(0) == 0)
        }) {
            let bindings = (start..end)
                .filter(|index| {
                    builder.effect_operation(*index as usize) == Some("filesystem.read")
                })
                .map(|read| PortBinding {
assurance: effinterp_proto::CausalAssurance::Exact,
                    from: BindEnd::Effect(read),
                    to: BindEnd::Port(Port::Stdout),
                })
                .collect::<Vec<_>>();
            if bindings.is_empty() {
                return None;
            }
            let node = self.span_node(builder, span);
            return Some(builder.pending_flow_stage(FlowStage {
                execution: Some(execution),
                effects: (start..end).collect(),
                bindings,
                provenance: vec![node],
            }));
        }
        let stdout_redirects = substitution_stdout_redirect_spans(&items);
        let gh_request = |effect: usize| {
            matches!(
                builder.effect_operation(effect),
                Some("network.request" | "network.upload")
            ) && builder.effect_execution_command(effect) == Some("gh")
        };
        let literal_command = single_command.and_then(|cmd| {
            // Literal-only words are enough for the flag checks performed by
            // stdout-producing models. A `command` wrapper is transparent.
            let mut literals: Vec<Option<String>> =
                cmd.words.iter().map(parse::unquoted_literal_text).collect();
            while literals
                .first()
                .is_some_and(|word| word.as_deref() == Some("command"))
            {
                literals.remove(0);
            }
            let name = literals.first()?.clone()?;
            let words = literals
                .into_iter()
                .map(|word| match word {
                    Some(text) => Word::literal(text),
                    None => Word::new(vec![WordPart::Unknown]),
                })
                .collect::<Vec<_>>();
            Some((name, words, cmd.span))
        });
        let mut bindings = literal_command
            .as_ref()
            .filter(|_| stdout_redirects.is_empty())
            .map(|(name, words, command_span)| {
                let gh = name.rsplit('/').next() == Some("gh");
                let model_bindings = self
                    .nest
                    .catalog
                    .find(name)
                    .map(|model| {
                        let mut bindings = model.stdout_value_bindings(words);
                        if gh {
                            // The request names an endpoint. Its reply supplies
                            // the bytes the substitution captures.
                            for reply in model.causal_bindings(words) {
                                let ModelBindingEnd::Effect {
                                    operation,
                                    selection,
                                } = &reply.from
                                else {
                                    continue;
                                };
                                if operation == "network.request"
                                    && reply.to == ModelBindingEnd::Port(Port::Stdout)
                                {
                                    // Use the same output conditions for requests
                                    // with a body. The upload models sent bytes,
                                    // so its connection to the reply is conservative.
                                    bindings.push(ModelCausalBinding {
                                        from: ModelBindingEnd::Effect {
                                            operation: "network.upload".into(),
                                            selection: *selection,
                                        },
                                        to: ModelBindingEnd::Port(Port::Stdout),
                                        assurance: effinterp_proto::CausalAssurance::Conservative,
                                    });
                                    bindings.push(reply);
                                }
                            }
                        }
                        bindings
                    })
                    .unwrap_or_default();
                let mut bindings = crate::flow::stdout_producer_bindings(
                    builder,
                    name,
                    words,
                    start,
                    end,
                    &model_bindings,
                );
                if gh {
                    // Requests inside argument expansions belong to the
                    // commands that made them.
                    bindings.retain(|binding| match binding.from {
                        BindEnd::Effect(effect)
                            if matches!(
                                builder.effect_operation(effect as usize),
                                Some("network.request" | "network.upload")
                            ) =>
                        {
                            gh_request(effect as usize)
                                && builder
                                    .effect_source_span_in_execution(effect as usize, execution)
                                    .is_some_and(|span| span.start == command_span.start)
                        }
                        _ => true,
                    });
                }
                bindings
            })
            .unwrap_or_default();
        // Each OR branch can supply the captured value. Retain the modeled
        // producer edge for that branch, scoped to its own source span.
        if single_command.is_none()
            && items.iter().enumerate().all(|(index, item)| {
                matches!(item, ShellItem::Pipeline { cmds, short_circuit, .. }
                if cmds.len() == 1 && (index == 0 || matches!(short_circuit, Some((_, false)))))
            })
        {
            for item in &items {
                let ShellItem::Pipeline { cmds, .. } = item else {
                    unreachable!()
                };
                let cmd = &cmds[0];
                if stdout_redirects.contains(&cmd.span) {
                    continue;
                }
                let words = cmd
                    .words
                    .iter()
                    .map(|word| {
                        parse::unquoted_literal_text(word)
                            .map(Word::literal)
                            .unwrap_or_else(|| Word::new(vec![WordPart::Unknown]))
                    })
                    .collect::<Vec<_>>();
                let Some(name) = words.first().and_then(Word::as_literal) else {
                    continue;
                };
                if let Some(model) = self.nest.catalog.find(name) {
                    bindings.extend(
                        crate::flow::stdout_producer_bindings(
                            builder,
                            name,
                            &words,
                            start,
                            end,
                            &model.stdout_value_bindings(&words),
                        )
                        .into_iter()
                        .filter(|binding| match binding.from {
                            BindEnd::Effect(effect) => builder
                                .effect_source_span_in_execution(effect as usize, execution)
                                .is_some_and(|span| {
                                    cmd.span.start <= span.start && span.end <= cmd.span.end
                                }),
                            _ => false,
                        }),
                    );
                }
            }
        }
        if bindings.is_empty() {
            // A pipeline can have its own response-to-stdout binding. The
            // reads emitted with gh's request supply its authentication and
            // configuration. Keep those roles when capturing stdout.
            let gh_request_executions = (start as usize..end as usize)
                .filter(|&effect| gh_request(effect))
                .filter_map(|effect| builder.effect_execution(effect))
                .collect::<std::collections::BTreeSet<_>>();
            let gh_authentication = (start as usize..end as usize)
                .filter(|&effect| {
                    builder.effect_string_attribute(effect, "access_purpose")
                        == Some("implicit_authentication")
                        && builder
                            .effect_execution(effect)
                            .is_some_and(|execution| gh_request_executions.contains(&execution))
                })
                .collect::<Vec<_>>();
            bindings.extend(
                (start..end)
                    .filter(|index| {
                        matches!(
                            builder.effect_operation(*index as usize),
                            Some("environment.read" | "filesystem.read")
                        )
                    })
                    .filter(|index| {
                        !gh_authentication.iter().any(|&authentication| {
                            builder.effects_share_argument(*index as usize, authentication)
                        })
                    })
                    .filter(|index| {
                        builder
                            .effect_source_span_in_execution(*index as usize, execution)
                            .is_none_or(|effect_span| {
                                !stdout_redirects.iter().any(|command_span| {
                                    command_span.start <= effect_span.start
                                        && effect_span.end <= command_span.end
                                })
                            })
                    })
                    .map(|read| PortBinding {
                        assurance: effinterp_proto::CausalAssurance::Conservative,
                        from: BindEnd::Effect(read),
                        to: BindEnd::Port(Port::Stdout),
                    }),
            );
        }
        // A command the substitution spawns owns the stdout the substitution
        // captures, whatever the body writes there. The spawn is added next to
        // the modeled producers rather than in place of them, so a body whose
        // stdout is redirected away still contributes nothing.
        bindings.extend(
            (start..end)
                .filter(|index| builder.effect_operation(*index as usize) == Some("process.exec"))
                .filter(|index| {
                    builder
                        .effect_source_span_in_execution(*index as usize, execution)
                        .is_none_or(|effect_span| {
                            !stdout_redirects.iter().any(|command_span| {
                                command_span.start <= effect_span.start
                                    && effect_span.end <= command_span.end
                            })
                        })
                })
                .map(|spawn| PortBinding {
                    assurance: effinterp_proto::CausalAssurance::Conservative,
                    from: BindEnd::Effect(spawn),
                    to: BindEnd::Port(Port::Stdout),
                }),
        );
        if bindings.is_empty() {
            return None;
        }
        let node = self.span_node(builder, span);
        Some(builder.pending_flow_stage(FlowStage {
            execution: Some(execution),
            effects: (start..end).collect(),
            bindings,
            provenance: vec![node],
        }))
    }
}

/// Exact literal lines require the capture's sole effect to be the named
/// program's launch, not additional code. Its selected path is established
/// by `runs_literal_lines_program`; a path the launch itself states must
/// agree, but a nested script can omit that path from its process effect.
fn literal_lines_launch(
    builder: &PlanBuilder,
    dialect: effinterp_proto::OsDialect,
    capture: ExecutionNodeRef,
    effects: std::ops::Range<u32>,
    words: &[Word],
) -> bool {
    let Some(name) = words
        .first()
        .and_then(|word| crate::exec::dispatch_program_name(word, dialect))
    else {
        return false;
    };
    let mut effects = effects.filter_map(|index| builder.effect_at(index as usize));
    let Some(effect) = effects.next() else {
        return false;
    };
    effects.next().is_none()
        && effect.operation.as_str() == "process.exec"
        && effect.realm.is_host()
        && builder.execution_is_within(capture, effect.execution)
        && builder.execution_is_exact(effect.execution)
        && (capture.0 + 1..builder.execution_count() as u32).all(|index| {
            let execution = ExecutionNodeRef(index);
            execution == effect.execution || !builder.execution_is_within(capture, execution)
        })
        && matches!(&effect.resource, ResourceExpr::Concrete {
            identity: ResourceIdentity::Process { executable, path, argv, .. }
        } if executable == name
            && path.as_ref().is_none_or(|path| path.starts_with('/')
                && crate::exec::dispatch_program_name(&Word::literal(path), dialect) == Some(name))
            && argv.len() == words.len() - 1
            && argv.iter().zip(&words[1..]).all(|(arg, word)| {
                matches!(arg, ResourceExpr::Literal { value } if Some(value.as_str()) == word.as_literal())
            }))
}

/// Whether `pwd` with these operands prints the physical directory: `-P`, or
/// by default under `set -P`. `-L` prints PWD, which is physical once a `cd`
/// resolved links.
fn pwd_prints_physical(
    arguments: &[Word],
    physical_cd: bool,
    physical_depth: Option<usize>,
) -> bool {
    match arguments {
        [] => physical_cd || physical_depth.is_some(),
        [option] if option.as_literal() == Some("-P") => true,
        [option] if option.as_literal() == Some("-L") => physical_depth.is_some(),
        _ => false,
    }
}

/// `value` as one unquoted word: unchanged when the default IFS leaves it
/// whole and it holds no pattern character.
fn plain_field(value: String, env: &ShellEnv) -> Option<String> {
    (!value.is_empty()
        && uses_default_ifs(env)
        && !value.contains(|c: char| c.is_whitespace() || "*?[".contains(c)))
    .then_some(value)
}

/// Whether an unquoted heredoc body performs an expansion, i.e. contains an
/// unescaped `$` or backtick. A quoted delimiter makes the whole body literal.
pub(super) fn heredoc_body_expands(heredoc: &lex::HereDoc) -> bool {
    if heredoc.quoted {
        return false;
    }
    let mut escaped = false;
    for character in heredoc.body.chars() {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if matches!(character, '$' | '`') {
            return true;
        }
    }
    false
}

/// The literal text an unquoted heredoc delivers to stdin, undoing the escapes
/// bash applies there (`\$`, backtick, `\\`, and a line-continuation `\` before
/// a newline). A quoted delimiter delivers the body verbatim.
fn heredoc_literal_body(heredoc: &lex::HereDoc) -> String {
    if heredoc.quoted {
        return heredoc.body.clone();
    }
    let mut out = String::new();
    let mut escaped = false;
    for character in heredoc.body.chars() {
        if escaped {
            if !matches!(character, '$' | '`' | '\\' | '\n') {
                out.push('\\');
            }
            if character != '\n' {
                out.push(character);
            }
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else {
            out.push(character);
        }
    }
    if escaped {
        out.push('\\');
    }
    out
}

/// Whether a word begins with an unquoted `~`, which tilde expansion rewrites
/// to a home directory. A quoted `"~"`/`'~'` stays the literal character.
fn tilde_expanding_word(tok: &WordTok) -> bool {
    matches!(
        tok.segs.first(),
        Some(Seg::Literal {
            text,
            quoted: false,
        }) if text.starts_with('~')
    )
}

/// The words of a command without assignments or redirections, when every
/// word is literal text that expands to itself.
pub(in crate::shell) fn literal_command_words(cmd: &ShellSimpleCommand) -> Option<Vec<Word>> {
    if !cmd.assignments.is_empty() || !cmd.redirs.is_empty() {
        return None;
    }
    cmd.words
        .iter()
        .map(|word| spelled_text(word).map(Word::literal))
        .collect()
}

/// The text of a word that is literal text expanding to itself: no
/// parameter, substitution, brace, glob or tilde.
pub(in crate::shell) fn spelled_text(word: &WordTok) -> Option<String> {
    crate::shell::fixed_literal_word_text(word, WordExpansions::COMMAND_WORD)
}

/// The keys of a jq filter that only selects nested object keys by name,
/// `.a.b`: each a bare identifier, as jq spells a key lookup without
/// brackets or quotes.
fn jq_key_path(filter: &str) -> Option<Vec<String>> {
    let keys = filter
        .strip_prefix('.')?
        .split('.')
        .map(str::to_owned)
        .collect::<Vec<_>>();
    keys.iter()
        .all(|key| {
            key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        .then_some(keys)
}
