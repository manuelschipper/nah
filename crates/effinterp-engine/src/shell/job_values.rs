//! Values owned by a shell's asynchronous list, and the bytes that report
//! those values on the entry shell's stdout.

use std::rc::Rc;

use effinterp_proto::{BackgroundPidOutput, ExecutionNodeRef, ResourceExpr};

use crate::word::{Word, WordPart};

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct JobValues {
    pub(super) last: Option<ExecutionNodeRef>,
    table: Option<Rc<Vec<Job>>>,
    unknown: bool,
    numbering_uncertain: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct Job {
    execution: ExecutionNodeRef,
    command_words: Option<Vec<String>>,
}

impl JobValues {
    pub(super) fn launch(
        &mut self,
        launch: Option<ExecutionNodeRef>,
        command: Option<&super::ShellSimpleCommand>,
    ) {
        self.last = launch;
        self.numbering_uncertain |= self.table.is_some();
        if let Some(launch) = launch
            && !self.unknown
        {
            let table = Rc::make_mut(self.table.get_or_insert_with(Rc::default));
            if table.len() < 32 {
                // Bash names the parsed command, so expanded argv cannot
                // prove what a job prefix or substring matches.
                let command_words =
                    command
                        .filter(|cmd| cmd.assignments.is_empty())
                        .and_then(|cmd| {
                            cmd.words
                                .iter()
                                .map(super::parse::unquoted_literal_text)
                                .collect()
                        });
                table.push(Job {
                    execution: launch,
                    command_words,
                });
                return;
            }
        }
        self.forget_table();
    }

    pub(super) fn forget_table(&mut self) {
        self.table = None;
        self.unknown = true;
    }

    pub(super) fn join(&mut self, other: &Self) {
        if self.last != other.last {
            self.last = None;
        }
        if self.table != other.table || other.unknown {
            self.forget_table();
        }
        self.numbering_uncertain |= other.numbering_uncertain;
    }

    pub(super) fn select(&self, word: &Word) -> Option<ExecutionNodeRef> {
        if let [WordPart::Value(value)] = word.parts.as_slice() {
            return value.background_launch();
        }
        let spec = word.as_literal()?.strip_prefix('%')?;
        let table = self.table.as_deref()?;
        match spec {
            "" | "%" | "+" | "-" => match table.as_slice() {
                [only] => Some(only.execution),
                _ => None,
            },
            "1" if !self.numbering_uncertain => Some(table.first()?.execution),
            digits if digits.bytes().all(|byte| byte.is_ascii_digit()) => None,
            pattern => {
                let mut selected = None;
                for job in table {
                    let words = job.command_words.as_deref()?;
                    let matched = if let Some(needle) = pattern.strip_prefix('?') {
                        // Redirects may also match a substring. With only one
                        // candidate, a match inside one literal word suffices.
                        if table.len() != 1 {
                            return None;
                        }
                        !needle.is_empty() && words.iter().any(|word| word.contains(needle))
                    } else {
                        words.first().is_some_and(|head| head.starts_with(pattern))
                    };
                    if matched && selected.replace(job.execution).is_some() {
                        return None;
                    }
                }
                selected
            }
        }
    }
}

pub(super) enum WaitOutput<'a> {
    Named(&'a str),
    Unknown,
}

pub(super) fn wait_operands(argv: &[super::Converted]) -> Option<(usize, Option<WaitOutput<'_>>)> {
    let mut start = 1;
    let mut output = None;
    while let Some(flags) = argv.get(start).and_then(|arg| arg.word.as_literal()) {
        if flags == "--" {
            return Some((start + 1, output));
        }
        let Some(flags) = flags.strip_prefix('-').filter(|flags| !flags.is_empty()) else {
            break;
        };
        if let Some((leading, target)) = flags.split_once('p') {
            if !leading.bytes().all(|flag| matches!(flag, b'n' | b'f')) {
                return None;
            }
            let target = if target.is_empty() {
                start += 1;
                argv.get(start)?.word.as_literal()
            } else {
                Some(target)
            };
            output = Some(match target {
                Some(name)
                    if name.starts_with(super::lex::is_name_start)
                        && name.chars().all(super::lex::is_name_char) =>
                {
                    WaitOutput::Named(name)
                }
                _ => WaitOutput::Unknown,
            });
        } else if !flags.bytes().all(|flag| matches!(flag, b'n' | b'f')) {
            return None;
        }
        start += 1;
    }
    Some((start, output))
}

pub(super) fn fixed_output_redirections(command: &super::ShellSimpleCommand) -> bool {
    use super::lex::{RedirKind, Seg};
    command.redirs.iter().all(|redir| {
        redir.named_fd.is_none()
            && match redir.kind {
                RedirKind::Dup => redir.dup.is_some(),
                RedirKind::Out | RedirKind::Append | RedirKind::ReadWrite => {
                    redir.target.as_ref().is_some_and(|target| {
                        target.segs.iter().all(|segment| {
                            matches!(segment, Seg::Literal { text, quoted }
                            if *quoted || !text.contains(['*', '?', '[', '{', '~']))
                        })
                    })
                }
                _ => true,
            }
    })
}

/// A bounded output shape. Any command that can insert unknown bytes into
/// the PID's line invalidates it.
#[derive(Clone, Default)]
pub(super) struct PidOutput {
    disabled: bool,
    leading_line: bool,
    requires_stdout: bool,
    bytes: usize,
    parts: Option<Vec<WordPart>>,
}

impl PidOutput {
    pub(super) fn disabled() -> Self {
        Self {
            disabled: true,
            ..Self::default()
        }
    }

    pub(super) fn disable(&mut self) {
        *self = Self::disabled();
    }

    pub(super) fn active(&self) -> bool {
        !self.disabled
    }

    pub(super) fn captures(&self, redirects: &[crate::flow::Redirection]) -> bool {
        use crate::flow::{Descriptor, RedirRole};
        self.active()
            && redirects.last().is_some_and(|redirect| {
                matches!(&redirect.role, RedirRole::Inherited(Descriptor::Number(1)))
                    && redirect.fd == Descriptor::Number(1)
            })
    }

    pub(super) fn line(&mut self) {
        if self.parts.is_none() && !self.leading_line {
            self.leading_line = true;
        } else {
            self.disable();
        }
    }

    pub(super) fn append(&mut self, word: &Word) {
        if word.parts.iter().any(|part| match part {
            WordPart::Literal(_) => false,
            WordPart::Value(value) => value.background_launch().is_none(),
            _ => true,
        }) {
            self.disable();
            return;
        }
        self.bytes = self.bytes.saturating_add(
            word.parts
                .iter()
                .map(|part| match part {
                    WordPart::Literal(text) => text.len(),
                    _ => 0,
                })
                .sum::<usize>(),
        );
        let parts = self.parts.get_or_insert_with(Vec::new);
        if self.bytes > 4096 || parts.len().saturating_add(word.parts.len()) > 64 {
            self.disable();
        } else {
            parts.extend(word.parts.iter().cloned());
        }
    }

    pub(super) fn finish_capture(&mut self) -> Option<ExecutionNodeRef> {
        let output = self.finish()?;
        if output.leading_line {
            return None;
        }
        let (pid, tail) = output.parts.split_first()?;
        let launch = pid.background_launch()?;
        tail.iter()
            .all(|part| {
                matches!(part, ResourceExpr::Literal { value }
            if value.bytes().all(|byte| byte == b'\n'))
            })
            .then_some(launch)
    }

    pub(super) fn finish(&mut self) -> Option<BackgroundPidOutput> {
        let parts = self.parts.take()?;
        if !parts.iter().any(|part| matches!(part, WordPart::Value(_))) {
            return None;
        }
        Some(BackgroundPidOutput {
            leading_line: self.leading_line,
            requires_stdout: self.requires_stdout,
            parts: Word::new(parts)
                .parts
                .into_iter()
                .map(|part| match part {
                    WordPart::Literal(value) => ResourceExpr::Literal { value },
                    WordPart::Value(value) => value,
                    _ => unreachable!(),
                })
                .collect(),
        })
    }
}

impl super::shell_env::ShellEnv {
    #[inline(never)]
    pub(super) fn record_background_job(
        &mut self,
        builder: &crate::builder::PlanBuilder,
        first_execution: ExecutionNodeRef,
        items: &[super::ShellItem],
    ) {
        let command = match items {
            [
                super::ShellItem::Pipeline {
                    cmds,
                    conditional: false,
                    ..
                },
            ] => match cmds.as_slice() {
                [cmd] => Some(cmd),
                _ => None,
            },
            _ => None,
        };
        let launch = command.and_then(|cmd| {
            let offset = builder.current_source_span_offset();
            builder.background_launch_since(
                first_execution,
                effinterp_proto::ByteSpan {
                    start: cmd.span.start.saturating_add(offset),
                    end: cmd.span.end.saturating_add(offset),
                },
            )
        });
        self.jobs.launch(launch, command);
        let fixed_redirections = command.is_some_and(fixed_output_redirections);
        if self.pid_output.active()
            && (!fixed_redirections
                || launch.is_none_or(|launch| {
                    builder.execution_at(launch).is_none_or(|node| {
                        node.streams.stdout.is_some() || node.streams.stderr.is_some()
                    })
                }))
        {
            self.pid_output.disable();
        }
    }
    #[inline(never)]
    pub(super) fn record_pid_output(
        &mut self,
        builder: &crate::builder::PlanBuilder,
        cmd: &super::ShellSimpleCommand,
        outcome: &super::StageOutcome,
        conditional_or_piped: bool,
    ) {
        use crate::flow::{StdoutDestination, stdout_destination};
        if !conditional_or_piped
            && (self.redirections.is_empty() || self.pid_output.captures(&self.redirections))
        {
            let redirects = &outcome.redirs.flows;
            let destination = stdout_destination(&self.redirections, redirects);
            if let Some(stdout) = &outcome.stdout
                && destination == StdoutDestination::Stdout
            {
                self.pid_output.append(&stdout.word);
            } else if outcome.model_eligible
                && outcome.words.len() == 1
                && outcome.words[0].as_literal() == Some("date")
                && cmd.assignments.is_empty()
                && cmd.redirs.is_empty()
            {
                // The modeled date report is one complete line.
                self.pid_output.line();
            } else if !(cmd.words.is_empty() && cmd.redirs.is_empty()
                || !self.may_redefine(outcome.name.as_deref().unwrap_or_default())
                    && matches!(outcome.name.as_deref(), Some(":" | "true" | "false"))
                    && cmd.redirs.is_empty()
                || outcome.name.as_deref().is_some_and(|name| {
                    matches!(name, "echo" | "printf")
                        && !self.may_redefine(name)
                        && fixed_output_redirections(cmd)
                        && match destination {
                            StdoutDestination::File => true,
                            StdoutDestination::Stderr => {
                                self.pid_output.requires_stdout = true;
                                true
                            }
                            _ => false,
                        }
                })
                || outcome.execution.is_some_and(|execution| {
                    builder.execution_at(execution).is_some_and(|node| {
                        node.streams.stdout.is_none() && node.streams.stderr.is_none()
                    })
                }))
            {
                self.pid_output.disable();
            }
        } else {
            self.pid_output.disable();
        }
    }
}
