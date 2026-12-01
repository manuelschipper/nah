use crate::shell::lex::{Op, Seg, ShellSpan, Tok, WordTok};

use super::{ShellItem, ShellParser, ShellSimpleCommand, tok_end, unquoted_literal_text};

impl ShellParser<'_> {
    /// Retain a double-bracket condition's words for expansion, even on a syntax error.
    pub(super) fn parse_double_bracket_condition(&mut self, span: ShellSpan) -> ShellSimpleCommand {
        self.pos += 1;
        let mut words = vec![WordTok {
            segs: vec![Seg::Literal {
                text: "[[".into(),
                quoted: false,
            }],
            span,
        }];
        let mut end = span.end;
        let mut terminated = false;
        let mut invalid_separator = false;
        let mut newline_allowed = true;
        let mut regex_next = false;
        let mut regex_end = None;
        while let Some(tok) = self.peek() {
            if matches!(tok, Tok::Op(Op::Newline, _)) {
                // Newlines continue an expression at its start or after a
                // logical operator, or before a logical operator or closer.
                while let Some(Tok::Op(Op::Newline, span)) = self.peek() {
                    end = span.end;
                    self.pos += 1;
                }
                invalid_separator |= !newline_allowed
                    && !matches!(
                        self.peek(),
                        Some(Tok::Op(Op::AndIf | Op::OrIf | Op::RParen, _))
                    )
                    && !matches!(self.peek(), Some(Tok::Word(w))
                        if unquoted_literal_text(w).as_deref() == Some("]]"));
                regex_next = false;
                regex_end = None;
                continue;
            }
            end = tok_end(tok);
            let start = match tok {
                Tok::Word(w) => w.span.start,
                Tok::Op(_, span) | Tok::Redir { span, .. } => span.start,
            };
            // A pipe within the contiguous operand of `=~` is regex alternation.
            let in_regex = regex_next || regex_end == Some(start);
            regex_next = false;
            regex_end = in_regex.then_some(end);
            if let Tok::Word(w) = tok {
                let text = unquoted_literal_text(w);
                if text.as_deref() == Some("]]") {
                    self.pos += 1;
                    terminated = true;
                    break;
                }
                regex_next = !in_regex && text.as_deref() == Some("=~");
                newline_allowed &= text.as_deref() == Some("!");
                words.push(w.clone());
            } else {
                newline_allowed =
                    !in_regex && matches!(tok, Tok::Op(Op::AndIf | Op::OrIf | Op::LParen, _));
            }
            invalid_separator |= matches!(
                tok,
                Tok::Op(
                    Op::Semi | Op::DSemi | Op::SemiAmp | Op::DSemiAmp | Op::Amp | Op::PipeBoth,
                    _
                )
            ) || matches!(tok, Tok::Op(Op::Pipe, _)) && !in_regex;
            self.pos += 1;
        }
        if !terminated || invalid_separator {
            self.errors.push(ShellItem::ParseError {
                message: "invalid or unterminated double-bracket condition".into(),
                span: ShellSpan {
                    start: span.start,
                    end: if terminated { end } else { self.src_end },
                },
            });
        }
        ShellSimpleCommand {
            assignments: Vec::new(),
            words,
            redirs: Vec::new(),
            compound_redirects: false,
            span: ShellSpan {
                start: span.start,
                end,
            },
        }
    }
}
