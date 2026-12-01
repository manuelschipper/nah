use crate::shell::lex::{Op, ShellSpan, Tok};

use super::simple_command::SimpleCommandParse;
use super::{ShellItem, ShellParser, tok_end, tok_span, unquoted_literal_text};

impl ShellParser<'_> {
    /// A `function` definition needs a literal name and may omit the parentheses.
    pub(super) fn parse_keyword_function_definition(
        &mut self,
        span: ShellSpan,
        depth: u32,
    ) -> SimpleCommandParse {
        self.pos += 1;
        let name = match self.peek() {
            Some(Tok::Word(w)) => {
                let n = unquoted_literal_text(w);
                self.pos += 1;
                n
            }
            _ => None,
        };
        if matches!(self.peek(), Some(Tok::Op(Op::LParen, _)))
            && matches!(self.toks.get(self.pos + 1), Some(Tok::Op(Op::RParen, _)))
        {
            self.pos += 2;
        }
        if let Some(name) = name {
            let body = self.parse_function_body(depth);
            SimpleCommandParse::Function {
                name,
                body,
                span: ShellSpan {
                    start: span.start,
                    end: self.prev_end(),
                },
            }
        } else {
            let end = self.skip_function_body();
            SimpleCommandParse::Unsupported {
                construct: "function definition",
                span: ShellSpan {
                    start: span.start,
                    end,
                },
            }
        }
    }

    /// After `name()` / `function name`: parse a brace-group body, or one command.
    pub(super) fn parse_function_body(&mut self, depth: u32) -> Vec<ShellItem> {
        while matches!(self.peek(), Some(Tok::Op(Op::Newline, _))) {
            self.pos += 1;
        }
        if self.past_nest(depth) {
            let start = self
                .peek()
                .map(tok_span)
                .map(|span| span.start)
                .unwrap_or(self.src_end);
            let end = self.skip_function_body();
            return vec![ShellItem::Unsupported {
                construct: "nesting limit",
                span: ShellSpan { start, end },
            }];
        }
        if let Some(Tok::Word(w)) = self.peek()
            && unquoted_literal_text(w).as_deref() == Some("{")
        {
            self.pos += 1;
            let (items, stop) = self.parse_command_list(&["}"], false, depth + 1);
            self.eat_keyword(&stop);
            return items;
        }
        let mut items = Vec::new();
        self.parse_pipeline(&mut items, false, None, depth + 1);
        items
    }

    /// After `name()`: skip an optional brace-group body, or one command.
    pub(super) fn skip_function_body(&mut self) -> u32 {
        while matches!(self.peek(), Some(Tok::Op(Op::Newline, _))) {
            self.pos += 1;
        }
        if let Some(Tok::Word(w)) = self.peek()
            && unquoted_literal_text(w).as_deref() == Some("{")
        {
            self.pos += 1;
            return self.skip_braces();
        }
        // Single-command body: skip to a separator.
        let mut end = self.src_end;
        while let Some(tok) = self.peek() {
            if matches!(tok, Tok::Op(Op::Semi | Op::Amp | Op::Newline, _)) {
                break;
            }
            end = tok_end(tok);
            self.pos += 1;
        }
        end
    }
}
