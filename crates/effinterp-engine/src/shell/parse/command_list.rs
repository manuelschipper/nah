use crate::shell::lex::{Op, RedirKind, ShellDupTarget, ShellSpan, Tok};

use super::compound_pipeline::{attach_compound_redirects, isolate_compound_pipeline};
use super::simple_command::INNER_KEYWORDS;
use super::{
    ShellDialect, ShellGroupKind, ShellItem, ShellParser, ShellRedirection, ShellSimpleCommand,
    shell_items_span, unquoted_literal_text,
};

/// Why a command list stopped: end of input, a terminator keyword now under
/// the cursor (unconsumed), or a subshell-closing `)`.
pub(super) enum CommandListStop {
    Eof,
    Keyword(String),
    RParen,
    /// `;;` at the end of a `case` arm.
    DSemi,
    /// A [`ListShape::Sublist`] ended before a separator or a closer, or a
    /// [`ListShape::ZshCondition`] before a command no separator divides
    /// from the one ahead of it. The token is left under the cursor.
    Unseparated,
}

/// How much a command list takes before it stops.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ListShape {
    /// Commands up to the list's terminator.
    Whole,
    /// One zsh sublist, the body of a short loop: pipelines joined by `&&`
    /// and `||`, up to the first `;`, `&`, newline or closing keyword, which
    /// belongs to the list around the loop.
    Sublist,
    /// The test of a zsh `if`, `while` or `until`, which also ends at a word
    /// right after a delimited command (`[[ ... ]]`, `(( ... ))`, a closed
    /// group) with no separator between them: the `{` of a brace body or the
    /// first word of a short one.
    ZshCondition,
}

impl ShellParser<'_> {
    /// Parse a command list until a terminator keyword in `terms`, a closing
    /// `)` (when `paren_terminates`), `;;` in a case arm (`esac` in `terms`),
    /// or end of input. The terminator token is left under the cursor for
    /// the caller to consume.
    pub(super) fn parse_command_list(
        &mut self,
        terms: &[&str],
        paren_terminates: bool,
        depth: u32,
    ) -> (Vec<ShellItem>, CommandListStop) {
        self.parse_list(terms, paren_terminates, depth, ListShape::Whole)
    }

    /// [`Self::parse_command_list`] taking as much as `shape` allows.
    pub(super) fn parse_list(
        &mut self,
        terms: &[&str],
        paren_terminates: bool,
        depth: u32,
        shape: ListShape,
    ) -> (Vec<ShellItem>, CommandListStop) {
        let zsh_brace = self.dialect == ShellDialect::Zsh && terms.contains(&"}");
        self.zsh_brace_lists += u32::from(zsh_brace);
        let listed = self.parse_list_items(terms, paren_terminates, depth, shape);
        self.zsh_brace_lists -= u32::from(zsh_brace);
        listed
    }

    fn parse_list_items(
        &mut self,
        terms: &[&str],
        paren_terminates: bool,
        depth: u32,
        shape: ListShape,
    ) -> (Vec<ShellItem>, CommandListStop) {
        let opener = self.pos.saturating_sub(1);
        let mut items = Vec::new();
        // Whether the next pipeline is guarded by a preceding `&&`/`||`.
        let mut conditional = false;
        let mut short_circuit = None;
        let mut chain_start = None;
        let mut job_start = 0;
        let mut pipeline_start = 0;
        let mut compound_pipeline = false;
        let mut unfinished_heredoc_header = None;
        let stop = loop {
            let Some(tok) = self.peek() else {
                break CommandListStop::Eof;
            };
            if let Tok::Op(Op::LParen, span) = tok
                && !compound_pipeline
                && let Some(header_start) = unfinished_heredoc_header
                && matches!(items.get(pipeline_start), Some(ShellItem::Pipeline { cmds, .. })
                    if cmds.last().is_some_and(|cmd| !cmd.words.is_empty()))
            {
                // A bare `(` cannot follow this simple command. Drop
                // the malformed header, including any pipelines that
                // semicolons split out before the unexpected operator.
                let span = ShellSpan {
                    start: span.start,
                    end: self.src_end,
                };
                self.pos = self.toks.len();
                items.retain(|item| {
                    shell_items_span(std::slice::from_ref(item))
                        .is_none_or(|span| span.end <= header_start)
                });
                items.push(ShellItem::ParseError {
                    message: "unexpected operator in unterminated heredoc header".into(),
                    span,
                });
                break CommandListStop::Eof;
            }
            let first_new_item = items.len();
            if shape == ListShape::Sublist
                && matches!(
                    tok,
                    Tok::Op(
                        Op::Semi
                            | Op::Amp
                            | Op::Newline
                            | Op::RParen
                            | Op::DSemi
                            | Op::SemiAmp
                            | Op::DSemiAmp,
                        _
                    )
                )
            {
                break CommandListStop::Unseparated;
            }
            match tok {
                Tok::Op(op @ (Op::AndIf | Op::OrIf), _) => {
                    isolate_compound_pipeline(&mut items, pipeline_start, compound_pipeline);
                    pipeline_start = items.len();
                    compound_pipeline = false;
                    short_circuit = items
                        .last()
                        .and_then(|item| shell_items_span(std::slice::from_ref(item)))
                        .map(|span| {
                            let start = *chain_start.get_or_insert(span.start);
                            (
                                ShellSpan {
                                    start,
                                    end: self.prev_end(),
                                },
                                *op == Op::AndIf,
                            )
                        });
                    conditional = true;
                    self.pos += 1;
                    while matches!(self.peek(), Some(Tok::Op(Op::Newline, _))) {
                        self.pos += 1;
                    }
                }
                Tok::Op(op @ (Op::Semi | Op::Amp | Op::Newline), _) => {
                    isolate_compound_pipeline(&mut items, pipeline_start, compound_pipeline);
                    if *op == Op::Amp && job_start < items.len() {
                        // The entire asynchronous AND/OR list runs in a child shell.
                        let job = items.split_off(job_start);
                        items.push(ShellItem::Group {
                            kind: ShellGroupKind::Background,
                            items: job,
                        });
                    }
                    job_start = items.len();
                    pipeline_start = items.len();
                    compound_pipeline = false;
                    conditional = false;
                    short_circuit = None;
                    chain_start = None;
                    self.pos += 1;
                }
                Tok::Op(Op::DSemi | Op::SemiAmp | Op::DSemiAmp, _) if terms.contains(&"esac") => {
                    break CommandListStop::DSemi;
                }
                Tok::Op(Op::LParen, _)
                    if self.arithmetic_assignment().is_none()
                        && self.arithmetic_command().is_some() =>
                {
                    let (command, tokens) = self.arithmetic_command().unwrap();
                    self.pos += tokens;
                    items.push(ShellItem::Pipeline {
                        cmds: vec![command],
                        conditional,
                        short_circuit,
                    });
                }
                Tok::Op(Op::LParen, _) if self.arithmetic_assignment().is_some() => {
                    let assign = self.arithmetic_assignment().unwrap();
                    self.pos += 5;
                    let span = assign.span;
                    items.push(ShellItem::Pipeline {
                        cmds: vec![ShellSimpleCommand {
                            assignments: vec![assign],
                            words: Vec::new(),
                            redirs: Vec::new(),
                            compound_redirects: false,
                            span,
                        }],
                        conditional,
                        short_circuit,
                    });
                }
                Tok::Op(Op::LParen, span) => {
                    let start = span.start;
                    if self.past_nest(depth) {
                        let end = self.skip_parens();
                        items.push(ShellItem::Unsupported {
                            construct: self.skipped_construct(depth, "nested subshell"),
                            span: ShellSpan { start, end },
                        });
                    } else {
                        self.pos += 1;
                        let (inner, stop) = self.parse_command_list(&[], true, depth + 1);
                        if matches!(stop, CommandListStop::RParen) {
                            self.pos += 1;
                        }
                        let item = ShellItem::Group {
                            kind: ShellGroupKind::Subshell,
                            items: inner,
                        };
                        items.push(if conditional {
                            ShellItem::Group {
                                kind: ShellGroupKind::ShortCircuit(short_circuit),
                                items: vec![item],
                            }
                        } else {
                            item
                        });
                    }
                }
                Tok::Op(Op::RParen, span) => {
                    if paren_terminates {
                        break CommandListStop::RParen;
                    }
                    let span = *span;
                    self.pos += 1;
                    items.push(ShellItem::ParseError {
                        message: "unexpected operator".into(),
                        span,
                    });
                }
                Tok::Op(
                    op @ (Op::DSemi | Op::SemiAmp | Op::DSemiAmp | Op::Pipe | Op::PipeBoth),
                    span,
                ) => {
                    let pipe = matches!(op, Op::Pipe | Op::PipeBoth);
                    let span = *span;
                    // `{ ...; } | consumer`: a compound command that starts
                    // the pipeline feeds its consumer the way a redirected
                    // one does, with no redirections of its own beyond the
                    // `2>&1` that `|&` adds.
                    if pipe
                        && !compound_pipeline
                        && items.len() == pipeline_start + 1
                        && self.follows_compound(&items)
                        && let Some(consumer) =
                            self.compound_consumer(conditional, short_circuit, depth)
                    {
                        let start = items.len();
                        items.push(consumer);
                        if let Some(ShellItem::Pipeline { cmds, .. }) = items.get_mut(start) {
                            cmds.insert(
                                0,
                                ShellSimpleCommand {
                                    assignments: Vec::new(),
                                    words: Vec::new(),
                                    redirs: (*op == Op::PipeBoth)
                                        .then_some(ShellRedirection {
                                            kind: RedirKind::Dup,
                                            fd: Some(2),
                                            named_fd: None,
                                            dup: Some(ShellDupTarget::Fd(1)),
                                            force: false,
                                            both: false,
                                            target: None,
                                            heredoc: None,
                                            span,
                                        })
                                        .into_iter()
                                        .collect(),
                                    compound_redirects: true,
                                    span,
                                },
                            );
                        }
                        attach_compound_redirects(&mut items, start);
                        continue;
                    }
                    compound_pipeline |= pipe;
                    self.pos += 1;
                    if pipe {
                        while matches!(self.peek(), Some(Tok::Op(Op::Newline, _))) {
                            self.pos += 1;
                        }
                    }
                    items.push(ShellItem::ParseError {
                        message: "unexpected operator".into(),
                        span,
                    });
                }
                Tok::Word(w) => {
                    if let Some(text) = unquoted_literal_text(w) {
                        if terms.contains(&text.as_str()) {
                            break CommandListStop::Keyword(text);
                        }
                        // A word that closes a construct around a short
                        // loop ends its sublist.
                        if shape == ListShape::Sublist
                            && (INNER_KEYWORDS.contains(&text.as_str())
                                || matches!(text.as_str(), "}" | "end"))
                        {
                            break CommandListStop::Unseparated;
                        }
                    }
                    if shape == ListShape::ZshCondition
                        && !items.is_empty()
                        && matches!(
                            self.toks.get(self.pos.wrapping_sub(1)),
                            Some(Tok::Word(_) | Tok::Op(Op::RParen, _))
                        )
                    {
                        self.zsh_forms = true;
                        break CommandListStop::Unseparated;
                    }
                    if let Some(text) = unquoted_literal_text(w) {
                        let span = w.span;
                        if text == "coproc" && !self.past_nest(depth) {
                            self.pos += 1;
                            let name = if matches!(self.toks.get(self.pos + 1), Some(Tok::Word(word)) if unquoted_literal_text(word).as_deref() == Some("{"))
                            {
                                let name = match self.peek() {
                                    Some(Tok::Word(word)) => unquoted_literal_text(word),
                                    _ => None,
                                };
                                self.pos += 1;
                                name
                            } else {
                                Some("COPROC".into())
                            };
                            let start = self
                                .peek()
                                .map(|token| match token {
                                    Tok::Word(word) => word.span.start,
                                    Tok::Op(_, span) | Tok::Redir { span, .. } => span.start,
                                })
                                .unwrap_or(span.end);
                            let body = self.parse_function_body(depth + 1);
                            let item = ShellItem::Group {
                                kind: ShellGroupKind::Coprocess {
                                    name,
                                    span: ShellSpan {
                                        start,
                                        end: self.prev_end(),
                                    },
                                },
                                items: body,
                            };
                            items.push(if conditional {
                                ShellItem::Group {
                                    kind: ShellGroupKind::ShortCircuit(short_circuit),
                                    items: vec![item],
                                }
                            } else {
                                item
                            });
                            continue;
                        }
                        if let Some(item) = self.parse_compound_command(&text, span, depth) {
                            items.push(if conditional {
                                ShellItem::Group {
                                    kind: ShellGroupKind::ShortCircuit(short_circuit),
                                    items: vec![item],
                                }
                            } else {
                                item
                            });
                            continue;
                        }
                    }
                    // A pipeline of several commands that stops at a compound
                    // stage (`a | b | while ...`) feeds that stage, as one
                    // command does.
                    compound_pipeline |=
                        self.parse_pipeline(&mut items, conditional, short_circuit, depth)
                            && (self.at_compound_stage()
                                || !matches!(&items[pipeline_start..],
                                    [ShellItem::Pipeline { cmds, .. }] if cmds.len() > 1));
                }
                Tok::Redir { .. } => {
                    let compound = self.follows_compound(&items);
                    let start = items.len();
                    compound_pipeline |=
                        self.parse_pipeline(&mut items, conditional, short_circuit, depth)
                            && !matches!(&items[pipeline_start..],
                                [ShellItem::Pipeline { cmds, .. }] if cmds.len() > 1);
                    if compound
                        && let Some(ShellItem::Pipeline { cmds, .. }) = items.get_mut(start)
                        && let Some(cmd) = cmds.first_mut()
                    {
                        cmd.compound_redirects = cmd.words.is_empty();
                    }
                    // A redirected compound command feeding its consumer is one
                    // wired pipeline, so the caller keeps its AND/OR selection.
                    if compound
                        && attach_compound_redirects(&mut items, start)
                        && items.len() == pipeline_start + 1
                    {
                        compound_pipeline = false;
                    }
                }
            }
            if unfinished_heredoc_header.is_none() {
                unfinished_heredoc_header = items.iter().skip(first_new_item).find_map(|item| {
                    let ShellItem::Pipeline { cmds, .. } = item else {
                        return None;
                    };
                    // The body span still touches the redirect if the lexer
                    // never saw a logical newline to start the body.
                    cmds.iter()
                        .any(|cmd| {
                            cmd.redirs.iter().any(|redir| {
                                redir.heredoc.as_ref().is_some_and(|doc| {
                                    doc.terminator_span.is_none()
                                        && doc.body_span.start == redir.span.end
                                })
                            })
                        })
                        .then(|| cmds[0].span.start)
                });
            }
        };
        isolate_compound_pipeline(&mut items, pipeline_start, compound_pipeline);
        if matches!(stop, CommandListStop::Eof) && (!terms.is_empty() || paren_terminates) {
            self.retain_unterminated_construct(opener);
        }
        (items, stop)
    }

    /// If `text` opens a construct we walk (`if`/`case`/`for`/`while`/`until`/`select`
    /// or a brace group), parse it into a group. Beyond the nesting bound a
    /// brace group is resumed from a fresh stack; other constructs are a
    /// nesting-limit refusal, so their bodies are not treated as unseen.
    fn parse_compound_command(
        &mut self,
        text: &str,
        span: ShellSpan,
        depth: u32,
    ) -> Option<ShellItem> {
        let opens = matches!(
            text,
            "if" | "for" | "while" | "until" | "select" | "case" | "{"
        ) || self.zsh_compound_word(text);
        if !opens {
            return None;
        }
        if self.past_nest(depth) {
            self.pos += 1;
            let (construct, end) = if text == "{" {
                (
                    self.skipped_construct(depth, "nested brace group"),
                    self.skip_braces(),
                )
            } else {
                ("nesting limit", self.skip_construct())
            };
            return Some(ShellItem::Unsupported {
                construct,
                span: ShellSpan {
                    start: span.start,
                    end,
                },
            });
        }
        Some(match text {
            "if" if self.dialect == ShellDialect::Zsh => {
                self.parse_zsh_if_command(depth, span.start)
            }
            "if" => self.parse_if_command(depth, span.start),
            "for" => self.parse_for_or_select(depth, false, span.start, false),
            "foreach" => {
                self.zsh_forms = true;
                self.parse_for_or_select(depth, false, span.start, true)
            }
            "select" => self.parse_for_or_select(depth, true, span.start, false),
            "repeat" => self.parse_zsh_repeat(depth, span.start),
            "while" | "until" => self.parse_while_or_until(depth, text == "until", span.start),
            "case" => self.parse_case_command(depth, span.start),
            "{" => self.parse_brace_group(depth),
            _ => unreachable!(),
        })
    }

    fn parse_brace_group(&mut self, depth: u32) -> ShellItem {
        self.pos += 1; // `{`
        let (items, stop) = self.parse_command_list(&["}"], false, depth + 1);
        self.eat_keyword(&stop);
        ShellItem::Group {
            kind: ShellGroupKind::Brace,
            items,
        }
    }

    /// Consume the terminator keyword a sub-list stopped on, if any.
    pub(super) fn eat_keyword(&mut self, stop: &CommandListStop) {
        if matches!(stop, CommandListStop::Keyword(_)) {
            self.pos += 1;
        }
    }
}
