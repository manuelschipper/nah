use crate::shell::eval::arithmetic;
use crate::shell::lex::{Op, Seg, ShellSpan, Tok, WordTok};

use super::{ShellAssignment, ShellParser, ShellSimpleCommand, split_shell_assignment};

impl ShellParser<'_> {
    /// `((NAME=EXPR))` under the cursor, a lone arithmetic assignment, as the
    /// assignment it makes in the current shell. Its value is EXPR evaluated
    /// as arithmetic, the way `$((EXPR))` evaluates it.
    pub(super) fn arithmetic_assignment(&self) -> Option<ShellAssignment> {
        let [
            Tok::Op(Op::LParen, open),
            Tok::Op(Op::LParen, inner_open),
            Tok::Word(word),
            Tok::Op(Op::RParen, inner_close),
            Tok::Op(Op::RParen, close),
        ] = self.toks.get(self.pos..self.pos + 5)?
        else {
            return None;
        };
        if open.end != inner_open.start || inner_close.end != close.start {
            return None;
        }
        let [
            Seg::Literal {
                text,
                quoted: false,
            },
        ] = word.segs.as_slice()
        else {
            return None;
        };
        if text.len() as u32 != word.span.end - word.span.start {
            return None;
        }
        let mut assign = split_shell_assignment(word).filter(|assign| !assign.append)?;
        let value = word.span.start + text.find('=')? as u32 + 1;
        if value == word.span.end {
            return None;
        }
        assign.value = WordTok {
            segs: vec![Seg::Arith {
                span: ShellSpan {
                    start: value,
                    end: word.span.end,
                },
            }],
            span: ShellSpan {
                start: value,
                end: word.span.end,
            },
        };
        assign.span = ShellSpan {
            start: open.start,
            end: close.end,
        };
        Some(assign)
    }

    /// `((EXPR))` under the cursor where EXPR may assign a variable (`i++`,
    /// `i = 3`, `i += 2`), as the command `(( EXPR` the walk evaluates the
    /// way `let "EXPR"` does, and the number of tokens it spans. Only an
    /// EXPR of plain words and parentheses is read so: one that holds an
    /// expansion, a quote or an operator the lexer takes for a redirection
    /// or a list keeps the nested-subshell reading, as does a test that
    /// assigns nothing, such as `((1))`.
    pub(super) fn arithmetic_command(&self) -> Option<(ShellSimpleCommand, usize)> {
        let [Tok::Op(Op::LParen, open), Tok::Op(Op::LParen, inner_open)] =
            self.toks.get(self.pos..self.pos + 2)?
        else {
            return None;
        };
        if open.end != inner_open.start {
            return None;
        }
        let mut text = String::new();
        let mut end = inner_open.end;
        let mut depth = 0u32;
        let mut index = self.pos + 2;
        let (inner_close, close) = loop {
            let token = self.toks.get(index)?;
            let span = match token {
                Tok::Word(word) => {
                    let [
                        Seg::Literal {
                            text: literal,
                            quoted: false,
                        },
                    ] = word.segs.as_slice()
                    else {
                        return None;
                    };
                    if literal.len() as u32 != word.span.end - word.span.start {
                        return None;
                    }
                    word.span
                }
                Tok::Op(Op::LParen, span) => {
                    depth += 1;
                    *span
                }
                Tok::Op(Op::RParen, span) if depth > 0 => {
                    depth -= 1;
                    *span
                }
                Tok::Op(Op::RParen, span) => match self.toks.get(index + 1)? {
                    Tok::Op(Op::RParen, close) if close.start == span.end => break (*span, *close),
                    _ => return None,
                },
                _ => return None,
            };
            text.extend(std::iter::repeat_n(' ', (span.start - end) as usize));
            text.push_str(match token {
                Tok::Word(word) => match &word.segs[0] {
                    Seg::Literal { text, .. } => text,
                    _ => unreachable!("checked above"),
                },
                Tok::Op(Op::LParen, _) => "(",
                _ => ")",
            });
            end = span.end;
            index += 1;
        };
        if !arithmetic::may_assign(&text) {
            return None;
        }
        let word = |text: String, quoted, start, end| WordTok {
            segs: vec![Seg::Literal { text, quoted }],
            span: ShellSpan { start, end },
        };
        let command = ShellSimpleCommand {
            assignments: Vec::new(),
            words: vec![
                word("((".into(), false, open.start, inner_open.end),
                word(text, true, inner_open.end, inner_close.start),
            ],
            redirs: Vec::new(),
            compound_redirects: false,
            span: ShellSpan {
                start: open.start,
                end: close.end,
            },
        };
        Some((command, index + 2 - self.pos))
    }
}
