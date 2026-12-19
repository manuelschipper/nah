use crate::shell::lex::{Op, Seg, ShellSpan, Tok, WordTok};
use crate::shell::{jobs, loop_values};

use super::command_list::{CommandListStop, ListShape};
use super::header_expansion::{retain_header_expansion, unwalked_header_seg};
use super::{ShellDialect, ShellGroupKind, ShellItem, ShellParser, unquoted_literal_text};

impl ShellParser<'_> {
    /// A constant while or until condition marks which loop body can be entered.
    pub(super) fn parse_while_or_until(
        &mut self,
        depth: u32,
        until: bool,
        start: u32,
    ) -> ShellItem {
        self.pos += 1; // `while`/`until`
        let zsh = self.dialect == ShellDialect::Zsh;
        let shape = if zsh {
            ListShape::ZshCondition
        } else {
            ListShape::Whole
        };
        let (cond, stop) = self.parse_list(&["do"], false, depth + 1, shape);
        // zsh's `while [[ c ]] { ... }` and `while [[ c ]] cmd`.
        let body = if zsh && matches!(stop, CommandListStop::Unseparated) {
            self.parse_zsh_body(depth, None, start)
        } else {
            self.eat_keyword(&stop);
            let (body, stop) = self.parse_command_list(&["done"], false, depth + 1);
            self.eat_keyword(&stop);
            body
        };
        let body = if jobs::constant_status(&cond) == Some(until) {
            unreachable_body(jobs::condition_head(&cond), body)
        } else {
            loop_body(body)
        };
        let unbounded =
            jobs::unbounded_loop(&cond, &body, until).then(|| jobs::condition_head(&cond));
        let entry = (jobs::constant_status(&cond) == Some(!until)
            && loop_values::body_runs_every_iteration(&body))
        .then(|| jobs::condition_head(&cond));
        let read_condition = !until
            && matches!(cond.as_slice(), [ShellItem::Pipeline { cmds, .. }]
                if matches!(cmds.as_slice(), [cmd]
                    if cmd.words.first().and_then(unquoted_literal_text).as_deref() == Some("read")));
        let mut items = cond;
        items.extend(body);
        if let Some(condition) = unbounded {
            items.push(ShellItem::UnboundedSpawn {
                condition,
                span: ShellSpan {
                    start,
                    end: self.prev_end(),
                },
            });
        }
        ShellItem::Group {
            kind: ShellGroupKind::Conditional {
                entry,
                read_condition,
            },
            items,
        }
    }

    /// Preserve for and select values for the walker, using positional arguments when the list is omitted.
    /// In zsh, `foreach` names the same loop with a body that ends at `end`.
    pub(super) fn parse_for_or_select(
        &mut self,
        depth: u32,
        select: bool,
        start: u32,
        foreach: bool,
    ) -> ShellItem {
        self.pos += 1; // `for`/`select`/`foreach`
        let zsh = self.dialect == ShellDialect::Zsh;
        let var = match self.peek() {
            Some(Tok::Word(w)) => unquoted_literal_text(w).map(|name| (name, w.span)),
            _ => None,
        };
        self.pos += usize::from(var.is_some());
        while matches!(self.peek(), Some(Tok::Op(Op::Newline, _))) {
            self.pos += 1;
        }
        let mut values = match self.peek() {
            Some(Tok::Word(w)) if unquoted_literal_text(w).as_deref() == Some("in") => {
                self.pos += 1;
                Some(Vec::new())
            }
            _ => None,
        };
        let mut items = Vec::new();
        let mut found_body = false;
        let mut invalid_header = false;
        let mut redirect_in_list = false;
        let mut header_ended = false;
        // zsh's `for NAME ( WORD ... )`: the list, newlines allowed, in
        // parentheses, and no separator needed before the body.
        if zsh
            && var.is_some()
            && values.is_none()
            && matches!(self.peek(), Some(Tok::Op(Op::LParen, _)))
        {
            self.zsh_forms = true;
            self.pos += 1;
            let mut listed = Vec::new();
            loop {
                match self.peek() {
                    Some(tok @ Tok::Word(word)) => {
                        if word.segs.iter().any(unwalked_header_seg) {
                            retain_header_expansion(tok, &mut items);
                        }
                        listed.push(word.clone());
                    }
                    Some(Tok::Op(Op::Newline, _)) => {}
                    Some(Tok::Op(Op::RParen, _)) => {
                        self.pos += 1;
                        break;
                    }
                    _ => {
                        invalid_header = true;
                        redirect_in_list = true;
                        break;
                    }
                }
                self.pos += 1;
            }
            values = Some(listed);
            header_ended = true;
        }
        let mut parens = 0u32;
        let arithmetic = var.is_none()
            && matches!(self.peek(), Some(Tok::Op(Op::LParen, _)))
            && matches!(self.toks.get(self.pos + 1), Some(Tok::Op(Op::LParen, _)));
        let mut arithmetic_closed = false;
        // A zsh body that is not `do ... done`: `{ ... }`, `... end` after
        // `foreach`, or a short loop's sublist.
        let mut zsh_body = false;
        // Token count per `;`-separated section of a `(( INIT; COND; POST ))`
        // header. An empty COND is the loop that never ends.
        let mut sections = vec![0usize];
        let mut header = ShellSpan { start: 0, end: 0 };
        // The `NAME in WORDS` header is not a command list; preserve its
        // words for bounded loop-variable binding, then skip it to `do`.
        while let Some(tok) = self.peek() {
            let is_do = parens == 0
                && matches!(tok, Tok::Word(w) if unquoted_literal_text(w).as_deref() == Some("do"));
            // In zsh, past a complete header whatever is not `do` (or a
            // separator before it) starts the body.
            if zsh
                && !redirect_in_list
                && parens == 0
                && !is_do
                && !matches!(tok, Tok::Op(Op::Semi | Op::Newline, _))
                && (header_ended || arithmetic_closed || var.is_some() && values.is_none())
            {
                self.zsh_forms = true;
                zsh_body = true;
                break;
            }
            // The walker expands a `for` list's command substitutions itself.
            let walked = values.is_some()
                && !header_ended
                && matches!(tok, Tok::Word(word) if !word.segs.iter().any(unwalked_header_seg));
            if !walked {
                retain_header_expansion(tok, &mut items);
            }
            if !is_do {
                match tok {
                    Tok::Op(Op::LParen, span) if arithmetic && !header_ended => {
                        parens += 1;
                        if parens == 2 {
                            header.start = span.end;
                        }
                    }
                    Tok::Op(Op::RParen, span) if parens > 0 => {
                        if parens == 2 {
                            header.end = span.start;
                        }
                        parens -= 1;
                        arithmetic_closed |= arithmetic && parens == 0;
                    }
                    // `;;` in `for ((;;))` lexes as one token but separates
                    // two empty header sections.
                    Tok::Op(Op::Semi | Op::DSemi, _) if arithmetic && parens == 2 => {
                        sections.push(0);
                        if matches!(tok, Tok::Op(Op::DSemi, _)) {
                            sections.push(0);
                        }
                    }
                    _ if parens > 0 => {
                        if arithmetic && parens == 2 {
                            *sections.last_mut().unwrap() += 1;
                        }
                    }
                    Tok::Op(Op::Semi | Op::Newline, _) => header_ended = true,
                    Tok::Word(word) if !header_ended && values.is_some() => {
                        values.as_mut().unwrap().push(word.clone());
                    }
                    Tok::Redir { .. } if !header_ended && values.is_some() => {
                        invalid_header = true;
                        redirect_in_list = true;
                    }
                    _ => invalid_header = true,
                }
            }
            self.pos += 1;
            if is_do {
                found_body = true;
                break;
            }
        }
        let body = if zsh_body {
            found_body = true;
            self.parse_zsh_body(depth, foreach.then_some("end"), start)
        } else {
            let (body, stop) = self.parse_command_list(&["done"], false, depth + 1);
            self.eat_keyword(&stop);
            body
        };
        if !found_body || invalid_header {
            let error = ShellItem::ParseError {
                message: if found_body {
                    "unexpected tokens before loop do"
                } else {
                    "loop header is missing do"
                }
                .into(),
                span: ShellSpan {
                    start,
                    end: if redirect_in_list {
                        self.prev_end()
                    } else {
                        self.src_end
                    },
                },
            };
            // A for-word list cannot contain a redirect. Its words do not
            // bind executable iterations, even if recovery finds `do`.
            if redirect_in_list {
                return error;
            }
            items.push(error);
        }
        // `for NAME in; do` has no value to run its body for.
        let mut body = if var.is_some() && values.as_ref().is_some_and(Vec::is_empty) {
            unreachable_body(None, body)
        } else {
            loop_body(body)
        };
        if items.is_empty()
            && matches!(sections.as_slice(), [_, 0, _])
            && jobs::unbounded_body(&body)
        {
            body.push(ShellItem::UnboundedSpawn {
                condition: None,
                span: ShellSpan {
                    start,
                    end: self.prev_end(),
                },
            });
        }
        // `for NAME; do` iterates the positional parameters, as `in "$@"`,
        // and `select NAME; do` offers them.
        let values = match (&var, values) {
            (Some((_, span)), None) => Some(vec![WordTok {
                segs: vec![Seg::AllArgs {
                    quoted: true,
                    joined: false,
                }],
                span: *span,
            }]),
            (_, values) => values,
        };
        let body = ShellItem::For {
            var,
            values,
            arithmetic: (arithmetic && !invalid_header && header.end > header.start)
                .then_some(header),
            select,
            items: body,
        };
        if items.is_empty() {
            body
        } else {
            items.push(body);
            ShellItem::Group {
                kind: ShellGroupKind::Brace,
                items,
            }
        }
    }
}

/// `items` as a body nothing enters unless `head` is redefined.
pub(super) fn unreachable_body(head: Option<String>, items: Vec<ShellItem>) -> Vec<ShellItem> {
    if items.is_empty() {
        return items;
    }
    vec![ShellItem::Group {
        kind: ShellGroupKind::Unreachable { head },
        items,
    }]
}

/// A loop body whose commands after its first unconditional `break` or
/// `continue` never run. Only a bare stop or one with a single decimal loop
/// count of at least one qualifies: bash runs on past `--help`, zsh past
/// extra operands, and other operands mean different things per shell.
pub(super) fn loop_body(mut items: Vec<ShellItem>) -> Vec<ShellItem> {
    let stop = items.iter().position(|item| {
        matches!(item, ShellItem::Pipeline { cmds, conditional: false, .. }
        if cmds.len() == 1
            && cmds[0].redirs.is_empty()
            && cmds[0].assignments.is_empty()
            && cmds[0].words.iter().map(unquoted_literal_text).collect::<Option<Vec<_>>>()
                .is_some_and(|words| match words.as_slice() {
                    [stop] => stop == "break" || stop == "continue",
                    [stop, count] => {
                        (stop == "break" || stop == "continue")
                            && count.bytes().all(|byte| byte.is_ascii_digit())
                            && count.parse::<u32>().is_ok_and(|count| count >= 1)
                    }
                    _ => false,
                }))
    });
    let Some(stop) = stop else {
        return items;
    };
    let tail = items.split_off(stop + 1);
    let ShellItem::Pipeline { cmds, .. } = &items[stop] else {
        unreachable!()
    };
    let head = cmds[0].words.first().and_then(unquoted_literal_text);
    items.extend(unreachable_body(head, tail));
    items
}
