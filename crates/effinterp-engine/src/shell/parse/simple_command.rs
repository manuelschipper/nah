use crate::shell::lex::{Op, RedirKind, ShellSpan, Tok, WordTok};

use super::skipped_construct::OPENERS;
use super::{
    ShellItem, ShellParser, ShellRedirection, ShellSimpleCommand, split_shell_assignment,
    unquoted_literal_text,
};

/// Keywords that only appear inside constructs; loose ones are misplaced.
pub(super) const INNER_KEYWORDS: [&str; 8] =
    ["then", "else", "elif", "do", "done", "fi", "esac", "in"];

pub(super) enum SimpleCommandParse {
    Cmd(ShellSimpleCommand),
    Function {
        name: String,
        body: Vec<ShellItem>,
        span: ShellSpan,
    },
    Unsupported {
        construct: &'static str,
        span: ShellSpan,
    },
    Empty,
}

fn needs_target(kind: RedirKind) -> bool {
    !matches!(kind, RedirKind::Dup | RedirKind::HereDoc)
}

impl ShellParser<'_> {
    /// Collect prefix assignments and ordered redirections, stopping before a list operator.
    pub(super) fn parse_simple_command(&mut self, depth: u32) -> SimpleCommandParse {
        let mut assignments = Vec::new();
        let mut words: Vec<WordTok> = Vec::new();
        let mut redirs = Vec::new();
        let mut named_fd = None;
        let mut start: Option<u32> = None;
        let mut end: u32 = 0;

        loop {
            match self.peek() {
                // zsh reads `}` as a reserved word in any position, so in a
                // brace body it closes the body after this command.
                Some(Tok::Word(w)) if start.is_some() && self.closes_zsh_brace(w) => {
                    self.zsh_forms = true;
                    break;
                }
                Some(Tok::Word(w)) => {
                    let w = w.clone();
                    start.get_or_insert(w.span.start);
                    end = w.span.end;
                    if let Some(text) = unquoted_literal_text(&w)
                        && let Some(name) = text.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && matches!(self.toks.get(self.pos + 1), Some(Tok::Redir { span, .. }) if span.start == w.span.end)
                    {
                        named_fd = Some(name.to_string());
                        self.pos += 1;
                        continue;
                    }
                    if words.is_empty() {
                        if let Some(assign) = split_shell_assignment(&w) {
                            self.pos += 1;
                            assignments.push(assign);
                            continue;
                        }
                        if let Some(text) = unquoted_literal_text(&w) {
                            if let Some(out) = self.parse_reserved_word(&text, w.span, depth) {
                                return out;
                            }
                            // `!` negates, `time` reports, and `coproc` runs the
                            // simple command that follows as a coprocess: none of
                            // them changes which command runs.
                            if text == "!" || text == "time" || text == "coproc" {
                                self.pos += 1;
                                continue;
                            }
                        }
                    }
                    self.pos += 1;
                    // name() function definition.
                    if words.is_empty()
                        && assignments.is_empty()
                        && matches!(self.peek(), Some(Tok::Op(Op::LParen, _)))
                        && matches!(self.toks.get(self.pos + 1), Some(Tok::Op(Op::RParen, _)))
                    {
                        self.pos += 2;
                        if let Some(name) = unquoted_literal_text(&w) {
                            let body = self.parse_function_body(depth);
                            return SimpleCommandParse::Function {
                                name,
                                body,
                                span: ShellSpan {
                                    start: w.span.start,
                                    end: self.prev_end(),
                                },
                            };
                        }
                        let fn_end = self.skip_function_body();
                        return SimpleCommandParse::Unsupported {
                            construct: "function definition",
                            span: ShellSpan {
                                start: w.span.start,
                                end: fn_end,
                            },
                        };
                    }
                    words.push(w);
                }
                Some(Tok::Redir {
                    kind,
                    fd,
                    dup,
                    both,
                    force,
                    heredoc,
                    span,
                }) => {
                    let (kind, fd, dup, both, force, heredoc, span) =
                        (*kind, *fd, *dup, *both, *force, heredoc.clone(), *span);
                    start.get_or_insert(span.start);
                    end = span.end;
                    self.pos += 1;
                    let target = if needs_target(kind) || (kind == RedirKind::Dup && dup.is_none())
                    {
                        match self.peek() {
                            Some(Tok::Word(w)) => {
                                let w = w.clone();
                                end = w.span.end;
                                self.pos += 1;
                                Some(w)
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    redirs.push(ShellRedirection {
                        kind,
                        fd,
                        named_fd: named_fd.take(),
                        dup,
                        both,
                        force,
                        target,
                        heredoc,
                        span,
                    });
                }
                _ => break,
            }
        }

        let Some(start) = start else {
            return SimpleCommandParse::Empty;
        };
        SimpleCommandParse::Cmd(ShellSimpleCommand {
            assignments,
            words,
            redirs,
            compound_redirects: false,
            span: ShellSpan { start, end },
        })
    }

    /// Handle a reserved word in command position that the list layer did not
    /// intercept: constructs that reach here (as a later pipeline stage, or
    /// ones we do not walk) are skipped to their closer.
    fn parse_reserved_word(
        &mut self,
        text: &str,
        span: ShellSpan,
        depth: u32,
    ) -> Option<SimpleCommandParse> {
        if OPENERS.contains(&text) {
            self.pos += 1;
            let end = self.skip_construct();
            return Some(SimpleCommandParse::Unsupported {
                construct: "control-flow construct",
                span: ShellSpan {
                    start: span.start,
                    end,
                },
            });
        }
        match text {
            "function" => Some(self.parse_keyword_function_definition(span, depth)),
            "{" => {
                self.pos += 1;
                let end = self.skip_braces();
                Some(SimpleCommandParse::Unsupported {
                    construct: "brace group",
                    span: ShellSpan {
                        start: span.start,
                        end,
                    },
                })
            }
            "[[" => Some(SimpleCommandParse::Cmd(
                self.parse_double_bracket_condition(span),
            )),
            t if INNER_KEYWORDS.contains(&t) || t == "}" => {
                self.pos += 1;
                Some(SimpleCommandParse::Unsupported {
                    construct: "misplaced keyword",
                    span,
                })
            }
            _ => None,
        }
    }
}
