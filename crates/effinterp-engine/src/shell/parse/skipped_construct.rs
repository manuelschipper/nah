use crate::shell::lex::{Op, ShellSpan, Tok};

use super::{ShellItem, ShellParser, tok_end, unquoted_literal_text};

/// Reserved words that open a construct we skip to its closer.
pub(super) const OPENERS: [&str; 6] = ["if", "for", "while", "until", "case", "select"];
const CLOSERS: [&str; 3] = ["fi", "done", "esac"];

impl ShellParser<'_> {
    /// Keep an unterminated shell construct's error at source scope, even inside an uncalled function.
    pub(super) fn retain_unterminated_construct(&mut self, opener: usize) {
        let start = match &self.toks[opener] {
            Tok::Word(word) => word.span.start,
            Tok::Op(_, span) | Tok::Redir { span, .. } => span.start,
        };
        self.errors.push(ShellItem::ParseError {
            message: "unterminated shell construct".into(),
            span: ShellSpan {
                start,
                end: self.src_end,
            },
        });
    }

    /// Skip to the closer matching an already-consumed opener, counting
    /// nested openers/closers by literal word text. This is approximate:
    /// a closer word used as a plain argument inside the construct ends the
    /// skip early, which can only over-report commands (safe direction for
    /// may-effects), never hide them.
    pub(super) fn skip_construct(&mut self) -> u32 {
        let opener = self.pos - 1;
        let mut depth = 1u32;
        while let Some(tok) = self.peek() {
            let end = tok_end(tok);
            if let Tok::Word(w) = tok
                && let Some(text) = unquoted_literal_text(w)
            {
                if OPENERS.contains(&text.as_str()) {
                    depth += 1;
                } else if CLOSERS.contains(&text.as_str()) {
                    depth -= 1;
                    if depth == 0 {
                        self.pos += 1;
                        return end;
                    }
                }
            }
            self.pos += 1;
        }
        self.retain_unterminated_construct(opener);
        self.src_end
    }

    pub(super) fn skip_braces(&mut self) -> u32 {
        let opener = self.pos - 1;
        let mut depth = 1u32;
        while let Some(tok) = self.peek() {
            let end = tok_end(tok);
            if let Tok::Word(w) = tok
                && let Some(text) = unquoted_literal_text(w)
            {
                if text == "{" {
                    depth += 1;
                } else if text == "}" {
                    depth -= 1;
                    if depth == 0 {
                        self.pos += 1;
                        return end;
                    }
                }
            }
            self.pos += 1;
        }
        self.retain_unterminated_construct(opener);
        self.src_end
    }

    pub(super) fn skip_parens(&mut self) -> u32 {
        let opener = self.pos;
        let mut depth = 0u32;
        while let Some(tok) = self.peek() {
            let end = tok_end(tok);
            match tok {
                Tok::Op(Op::LParen, _) => depth += 1,
                Tok::Op(Op::RParen, _) => {
                    depth -= 1;
                    if depth == 0 {
                        self.pos += 1;
                        return end;
                    }
                }
                _ => {}
            }
            self.pos += 1;
        }
        self.retain_unterminated_construct(opener);
        self.src_end
    }
}
