//! Syntax that prevents proving effect order from shell source spans.

use super::lex::{self, Op, Tok};
use super::parse::{self, ShellGroupKind, ShellItem, ShellSimpleCommand};

/// Reasons the commands in one shell script can run out of source order.
#[derive(Default)]
pub struct ShellCommandOrder {
    /// Constructs that can reorder commands apart from a parsed read loop.
    pub may_repeat_or_defer: bool,
    pub has_background_job: bool,
    pub defines_functions: bool,
    pub first_source: Option<u32>,
    pub pipes: Vec<u32>,
    has_read_loop: bool,
    first_deferred: Option<u32>,
    completions: Vec<CommandCompletion>,
    /// Commands whose dispatch needs evidence from the execution plan.
    pub computed_commands: Vec<effinterp_proto::ByteSpan>,
    /// Lone commands at the top level of the script, in source order.
    top_level_commands: Vec<effinterp_proto::ByteSpan>,
}

struct CommandCompletion {
    start: u32,
    end: u32,
    /// A reader that needs completion of this individual command can only
    /// use it when no enclosing loop can repeat the command.
    pipeline_end: Option<u32>,
    item_end: u32,
}

/// Whether the script negates a status (`! cmd`). A negated command or
/// compound command inverts the status of its whole body, which the
/// syntax-only proofs do not model, so they leave such a script out.
fn negates_status(toks: &[Tok]) -> bool {
    toks.iter().any(|token| {
        matches!(token, Tok::Word(word) if parse::unquoted_literal_text(word).as_deref() == Some("!"))
    })
}

impl ShellCommandOrder {
    /// Whether a successful first command is required to reach the later one.
    pub fn success_precedes(
        source: &str,
        first: effinterp_proto::ByteSpan,
        later: effinterp_proto::ByteSpan,
    ) -> bool {
        let lexed = lex::lex(source);
        lexed.error.is_none()
            && !negates_status(&lexed.toks)
            && super::control::requires_success_before(
                source,
                &parse::parse_shell_items(&lexed.toks, source.len() as u32),
                first,
                later,
            )
    }

    /// Whether no path the script spells to the later command passes
    /// through a successful first command, so the later one runs only where
    /// the first did not run or failed (`a && first || later`). It reads
    /// the spelled structure even where the script sources, `eval`s or
    /// traps code it does not read. A pipeline's last stage does not decide
    /// its status under `pipefail`, so a caller needs a script without
    /// pipes (`pipes`) before it reads the first command's failure as the
    /// pipeline's.
    pub fn success_excludes(
        source: &str,
        first: effinterp_proto::ByteSpan,
        later: effinterp_proto::ByteSpan,
    ) -> bool {
        let lexed = lex::lex(source);
        lexed.error.is_none()
            && !negates_status(&lexed.toks)
            && super::control::success_excludes(
                source,
                &parse::parse_shell_items(&lexed.toks, source.len() as u32),
                first,
                later,
            )
    }

    /// The metadata change requires clone success, an exit on clone failure,
    /// or a preceding exit if the destination is present.
    /// The caller checks the observed destination and the commands' effects.
    pub fn clone_precedes_change(
        source: &str,
        clone: effinterp_proto::ByteSpan,
        change: effinterp_proto::ByteSpan,
    ) -> bool {
        let lexed = lex::lex(source);
        if lexed.error.is_some() {
            return false;
        }
        let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
        if !negates_status(&lexed.toks)
            && super::control::requires_success_before(source, &items, clone, change)
        {
            return true;
        }
        fn simple(
            item: &ShellItem,
        ) -> Option<(&ShellSimpleCommand, Option<(lex::ShellSpan, bool)>)> {
            match item {
                ShellItem::Pipeline {
                    cmds,
                    short_circuit,
                    ..
                } if cmds.len() == 1 => Some((&cmds[0], *short_circuit)),
                _ => None,
            }
        }
        let exit = |cmd: &ShellSimpleCommand| {
            cmd.assignments.is_empty()
                && cmd.redirs.is_empty()
                && match cmd.words.as_slice() {
                    [head, rest @ ..]
                        if parse::unquoted_literal_text(head).as_deref() == Some("exit") =>
                    {
                        rest.is_empty()
                            || matches!(rest, [status] if parse::unquoted_literal_text(status)
                        .is_some_and(|status| status.parse::<u8>().is_ok()))
                    }
                    _ => false,
                }
        };
        let selects = |selection: Option<(lex::ShellSpan, bool)>, cmd: &ShellSimpleCommand, on| {
            selection.is_some_and(|(span, polarity)| span == cmd.span && polarity == on)
        };
        let spelling =
            |word: &lex::WordTok| source.get(word.span.start as usize..word.span.end as usize);
        let Some(index) = items.iter().position(|item| {
            simple(item).is_some_and(|(cmd, selection)| {
                selection.is_none() && cmd.span.start == clone.start && cmd.span.end == clone.end
            })
        }) else {
            return false;
        };
        let (clone, _) = simple(&items[index]).unwrap();
        let is_change =
            |cmd: &ShellSimpleCommand| cmd.span.start == change.start && cmd.span.end == change.end;
        let Some((next, selection)) = items.get(index + 1).and_then(simple) else {
            return false;
        };
        if selects(selection, clone, false) && exit(next) {
            return items
                .get(index + 2)
                .and_then(simple)
                .is_some_and(|(cmd, selection)| selection.is_none() && is_change(cmd));
        }
        if !is_change(next) {
            return false;
        }
        let Some([test, stop]) = index
            .checked_sub(2)
            .and_then(|start| items.get(start..index))
        else {
            return false;
        };
        let (Some((test, None)), Some((stop, exit_selection))) = (simple(test), simple(stop))
        else {
            return false;
        };
        selection.is_none()
            && test.assignments.is_empty()
            && test.redirs.is_empty()
            && selects(exit_selection, test, true)
            && exit(stop)
            && matches!(test.words.as_slice(), [head, flag, path, close]
                if parse::unquoted_literal_text(head).as_deref() == Some("[")
                    && parse::unquoted_literal_text(flag).as_deref() == Some("-d")
                    && parse::unquoted_literal_text(close).as_deref() == Some("]")
                    && spelling(path) == clone.words.last().and_then(spelling))
    }

    pub fn runs_indirectly(&self) -> bool {
        self.defines_functions || self.first_source.is_some()
    }

    pub fn may_repeat_or_defer(&self) -> bool {
        self.may_repeat_or_defer || self.has_read_loop
    }

    /// The end of the foreground command or pipeline containing `command`.
    /// A later construct cannot race it unless a preceding operation can
    /// defer work or change how the shell dispatches commands.
    /// A checkout consuming a read loop can wait for its whole foreground
    /// list item, including all iterations, to finish.
    pub fn foreground_completion(
        &self,
        command: effinterp_proto::ByteSpan,
        whole_item: bool,
    ) -> Option<u32> {
        if self.defines_functions
            || self.first_source.is_some_and(|start| start < command.end)
            || self.first_deferred.is_some_and(|start| start < command.end)
        {
            return None;
        }
        let index = self
            .completions
            .partition_point(|item| item.start <= command.start)
            .checked_sub(1)?;
        let item = self.completions.get(index)?;
        if item.start != command.start {
            return None;
        }
        let end = if whole_item {
            item.item_end
        } else {
            item.pipeline_end?
        };
        Some(end.max(command.end))
    }

    /// The end of the foreground command or pipeline whose simple command
    /// spans `position`, such as the target of one of its redirections,
    /// under the conditions of `foreground_completion`.
    pub fn completion_of_command_at(&self, position: u32) -> Option<u32> {
        let index = self
            .completions
            .partition_point(|item| item.start <= position)
            .checked_sub(1)?;
        let item = self.completions.get(index)?;
        if position >= item.end {
            return None;
        }
        self.foreground_completion(
            effinterp_proto::ByteSpan {
                start: item.start,
                end: item.end,
            },
            false,
        )
    }

    /// The span of the lone command at the top level of the script that
    /// spans `position`, such as the target of one of its redirections: one
    /// outside every group, subshell, pipeline, loop and function body. It is
    /// the span [`Self::success_precedes`] takes for that command.
    pub fn top_level_command_at(&self, position: u32) -> Option<effinterp_proto::ByteSpan> {
        let index = self
            .top_level_commands
            .partition_point(|span| span.start <= position)
            .checked_sub(1)?;
        self.top_level_commands
            .get(index)
            .filter(|span| position < span.end)
            .copied()
    }

    pub fn note_deferred_at(&mut self, start: u32) {
        self.first_deferred = Some(self.first_deferred.map_or(start, |first| first.min(start)));
        self.may_repeat_or_defer = true;
    }

    /// Read the script's structure. Unparsed regions cannot prove order.
    pub fn parse(source: &str) -> Option<Self> {
        let end = source.len().try_into().ok()?;
        let lexed = lex::lex(source);
        if lexed.error.is_some() {
            return None;
        }
        let mut order = Self::default();
        // Keep pipe token positions even for redirected compound pipelines,
        // whose stages the parser rewrites into a group.
        order.pipes.extend(lexed.toks.iter().filter_map(|token| {
            if let Tok::Op(Op::Pipe | Op::PipeBoth, span) = token {
                Some(span.start)
            } else {
                None
            }
        }));
        let items = parse::parse_shell_items(&lexed.toks, end);
        for item in &items {
            if let ShellItem::Pipeline { cmds, .. } = item
                && let [cmd] = cmds.as_slice()
            {
                order.top_level_commands.push(effinterp_proto::ByteSpan {
                    start: cmd.span.start,
                    end: cmd.span.end,
                });
            }
            let item = std::slice::from_ref(item);
            let item_end = parse::shell_items_span(item).map_or(0, |span| span.end);
            order.visit(item, &lexed.toks, Some(0), item_end, false)?;
        }
        order
            .completions
            .sort_unstable_by_key(|item| (item.start, item.pipeline_end, item.item_end));
        Some(order)
    }

    fn visit(
        &mut self,
        items: &[ShellItem],
        tokens: &[Tok],
        enclosing_end: Option<u32>,
        item_end: u32,
        inside_read_loop: bool,
    ) -> Option<()> {
        for item in items {
            match item {
                ShellItem::Pipeline { cmds, .. } => {
                    if let (Some(enclosing_end), Some(last)) = (enclosing_end, cmds.last()) {
                        let end = enclosing_end.max(last.span.end);
                        self.completions
                            .extend(cmds.iter().map(|cmd| CommandCompletion {
                                start: cmd.span.start,
                                end: cmd.span.end,
                                pipeline_end: (!inside_read_loop).then_some(end),
                                item_end,
                            }));
                    }
                    for cmd in cmds {
                        self.visit_command(cmd, tokens);
                    }
                }
                ShellItem::Group { kind, items } => {
                    let read_loop = matches!(
                        kind,
                        ShellGroupKind::Conditional {
                            read_condition: true,
                            ..
                        }
                    );
                    self.has_read_loop |= read_loop;
                    let end = match kind {
                        ShellGroupKind::Background => {
                            self.has_background_job = true;
                            let start = parse::shell_items_span(items).map_or(0, |span| span.start);
                            self.first_deferred =
                                Some(self.first_deferred.map_or(start, |first| first.min(start)));
                            None
                        }
                        ShellGroupKind::Conditional { .. } if read_loop => enclosing_end,
                        ShellGroupKind::Conditional { .. } => {
                            self.may_repeat_or_defer = true;
                            None
                        }
                        ShellGroupKind::Coprocess { span, .. } => {
                            self.note_deferred_at(span.start);
                            None
                        }
                        ShellGroupKind::CompoundPipeline | ShellGroupKind::Redirected => {
                            // Trailing redirections are applied before the
                            // compound command even though spelled after it.
                            enclosing_end
                                .zip(parse::shell_items_span(items))
                                .map(|(end, span)| end.max(span.end))
                        }
                        _ => enclosing_end,
                    };
                    self.visit(items, tokens, end, item_end, inside_read_loop || read_loop)?;
                }
                ShellItem::For { items, .. } => {
                    self.may_repeat_or_defer = true;
                    self.visit(items, tokens, None, item_end, inside_read_loop)?;
                }
                ShellItem::Function { body, .. } => {
                    self.defines_functions = true;
                    self.visit(body, tokens, None, item_end, inside_read_loop)?;
                }
                ShellItem::Alternatives { arms, .. } => {
                    for arm in arms {
                        self.visit(arm, tokens, enclosing_end, item_end, inside_read_loop)?;
                    }
                }
                ShellItem::UnboundedSpawn { span, .. } => self.note_deferred_at(span.start),
                ShellItem::Unsupported { .. }
                | ShellItem::ParseError { .. }
                | ShellItem::UnwalkedExpansion { .. } => return None,
                ShellItem::CaseMatch { .. } => {}
            }
        }
        Some(())
    }

    fn visit_command(&mut self, cmd: &ShellSimpleCommand, tokens: &[Tok]) {
        // The simple command parser strips prefixes such as `time` and a
        // `coproc` that follows it. Its execution may still be asynchronous.
        let prefix = tokens.partition_point(|token| match token {
            Tok::Word(word) => word.span.start < cmd.span.start,
            Tok::Op(_, span) | Tok::Redir { span, .. } => span.start < cmd.span.start,
        });
        if tokens[prefix..]
            .iter()
            .map_while(|token| match token {
                Tok::Word(word) => parse::unquoted_literal_text(word),
                _ => None,
            })
            .take_while(|word| matches!(word.as_str(), "!" | "time" | "coproc"))
            .any(|word| word == "coproc")
        {
            self.note_deferred_at(cmd.span.start);
        }

        let mut names = cmd.words.iter().map(parse::command_name_text).peekable();
        while let Some(name) = names.next() {
            match name.as_deref() {
                Some("command") => {
                    while matches!(names.peek(), Some(Some(option)) if option == "-p") {
                        names.next();
                    }
                    if matches!(names.peek(), Some(Some(option)) if option == "--") {
                        names.next();
                    }
                }
                Some("builtin") => {
                    if matches!(names.peek(), Some(Some(option)) if option == "--") {
                        names.next();
                    }
                }
                Some("trap" | "eval") => {
                    self.note_deferred_at(cmd.span.start);
                    break;
                }
                Some("alias") => {
                    // Listing aliases leaves dispatch unchanged.
                    if names.any(|name| name.is_none_or(|name| name.contains('='))) {
                        self.note_deferred_at(cmd.span.start);
                    }
                    break;
                }
                None => {
                    self.computed_commands.push(effinterp_proto::ByteSpan {
                        start: cmd.span.start,
                        end: cmd.span.end,
                    });
                    break;
                }
                Some("source" | ".") => {
                    self.first_source = Some(
                        self.first_source
                            .map_or(cmd.span.start, |first| first.min(cmd.span.start)),
                    );
                    break;
                }
                _ => break,
            }
        }
    }
}
