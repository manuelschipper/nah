//! zsh's alternate forms of complex commands (zshmisc, "Alternate Forms For
//! Complex Commands"), with SHORT_LOOPS on as zsh starts. Each form becomes
//! the item its long form does, so the walker runs its body the same way:
//! `repeat` a loop whose count is its condition, a brace or short `if` an
//! `if`'s alternatives. The `for` and `while` headers that lead here are
//! parsed in `loop_command.rs`.

use crate::shell::lex::{Op, Seg, ShellSpan, Tok, WordTok};
use crate::shell::{jobs, loop_values};

use super::command_list::{CommandListStop, ListShape};
use super::header_expansion::{retain_header_expansion, unwalked_header_seg};
use super::loop_command::{loop_body, unreachable_body};
use super::{
    ShellDialect, ShellGroupKind, ShellItem, ShellParser, ShellSimpleCommand, unquoted_literal_text,
};

impl ShellParser<'_> {
    /// Whether `text` opens a construct only zsh has.
    pub(super) fn zsh_compound_word(&self, text: &str) -> bool {
        self.dialect == ShellDialect::Zsh && matches!(text, "repeat" | "foreach")
    }

    /// Whether `word` is a `}` that closes a zsh brace body around the
    /// cursor. zsh reads `}` as a reserved word in any position while
    /// neither IGNORE_BRACES nor IGNORE_CLOSE_BRACES is set, so
    /// `{ rm -rf ./build }` needs no `;` before it.
    pub(super) fn closes_zsh_brace(&self, word: &WordTok) -> bool {
        self.zsh_brace_lists > 0 && unquoted_literal_text(word).as_deref() == Some("}")
    }

    /// The body of a zsh loop or `if` arm after its header and separators:
    /// `do LIST done`, `{ LIST }`, `LIST CLOSER` (`end` after `foreach`), or
    /// one sublist, the short form. A missing body is a parse error at
    /// `start`, the construct's first byte.
    pub(super) fn parse_zsh_body(
        &mut self,
        depth: u32,
        closer: Option<&str>,
        start: u32,
    ) -> Vec<ShellItem> {
        while matches!(self.peek(), Some(Tok::Op(Op::Semi | Op::Newline, _))) {
            self.pos += 1;
        }
        let opener = match self.peek() {
            Some(Tok::Word(word)) => unquoted_literal_text(word),
            _ => None,
        };
        let terminator = match opener.as_deref() {
            Some("do") => Some("done"),
            Some("{") => Some("}"),
            _ => None,
        };
        if let Some(terminator) = terminator {
            self.pos += 1;
            let (body, stop) = self.parse_command_list(&[terminator], false, depth + 1);
            self.eat_keyword(&stop);
            return body;
        }
        if let Some(closer) = closer {
            let (body, stop) = self.parse_command_list(&[closer], false, depth + 1);
            self.eat_keyword(&stop);
            return body;
        }
        let (body, _) = self.parse_list(&[], false, depth + 1, ListShape::Sublist);
        if body.is_empty() {
            self.errors.push(ShellItem::ParseError {
                message: "zsh short form is missing its body".into(),
                span: ShellSpan {
                    start,
                    end: self.src_end,
                },
            });
        }
        body
    }

    /// `repeat WORD` and its body: the body runs WORD times, an arithmetic
    /// count. A decimal count of at least one runs it at least once, zero
    /// never; any other count may run it any number of times.
    pub(super) fn parse_zsh_repeat(&mut self, depth: u32, start: u32) -> ShellItem {
        self.zsh_forms = true;
        self.pos += 1; // `repeat`
        let mut items = Vec::new();
        let count = match self.peek() {
            Some(tok @ Tok::Word(word)) => {
                if word.segs.iter().any(unwalked_header_seg) {
                    retain_header_expansion(tok, &mut items);
                } else if !word
                    .segs
                    .iter()
                    .all(|seg| matches!(seg, Seg::Literal { .. }))
                {
                    items.push(count_expansion(word, start));
                }
                let count = unquoted_literal_text(word)
                    .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
                    .and_then(|text| text.parse::<u64>().ok());
                self.pos += 1;
                Ok(count)
            }
            _ => Err(()),
        };
        let body = self.parse_zsh_body(depth, None, start);
        let Ok(count) = count else {
            items.push(ShellItem::ParseError {
                message: "repeat is missing its count".into(),
                span: ShellSpan {
                    start,
                    end: self.prev_end(),
                },
            });
            items.push(ShellItem::Group {
                kind: ShellGroupKind::Conditional {
                    entry: None,
                    read_condition: false,
                },
                items: loop_body(body),
            });
            return ShellItem::Group {
                kind: ShellGroupKind::Brace,
                items,
            };
        };
        let body = if count == Some(0) {
            unreachable_body(None, body)
        } else {
            loop_body(body)
        };
        let entry = (count.is_some_and(|count| count >= 1)
            && loop_values::body_runs_every_iteration(&body))
        .then_some(None);
        let unbounded = count.is_none() && jobs::unbounded_body(&body);
        let mut body = body;
        if unbounded {
            body.push(ShellItem::UnboundedSpawn {
                condition: None,
                span: ShellSpan {
                    start,
                    end: self.prev_end(),
                },
            });
        }
        let repeat = ShellItem::Group {
            kind: ShellGroupKind::Conditional {
                entry,
                read_condition: false,
            },
            items: body,
        };
        if items.is_empty() {
            repeat
        } else {
            items.push(repeat);
            ShellItem::Group {
                kind: ShellGroupKind::Brace,
                items,
            }
        }
    }

    /// A zsh `if`, whose arms may each take the long form (`then ...`), a
    /// brace body (`{ ... }`) or, as the last arm, a short sublist. A brace
    /// arm is followed directly by `elif`, `else` or `fi`, or the `if` ends
    /// there; an `else` after a brace arm takes a brace body too.
    pub(super) fn parse_zsh_if_command(&mut self, depth: u32, group: u32) -> ShellItem {
        self.pos += 1; // `if`
        let (cond, mut stop) =
            self.parse_list(&["then"], false, depth + 1, ListShape::ZshCondition);
        let mut bodies = Vec::new();
        let mut elifs: Vec<(u32, Vec<ShellItem>)> = Vec::new();
        let mut otherwise = None;
        let mut brace_arm;
        loop {
            let after_arm = if matches!(&stop, CommandListStop::Keyword(k) if k == "then") {
                brace_arm = false;
                self.pos += 1;
                let (body, stop) =
                    self.parse_command_list(&["elif", "else", "fi"], false, depth + 1);
                bodies.push(body);
                match stop {
                    CommandListStop::Keyword(keyword) => keyword,
                    _ => break,
                }
            } else if matches!(self.peek(), Some(Tok::Word(word))
                if unquoted_literal_text(word).as_deref() == Some("{"))
            {
                brace_arm = true;
                self.pos += 1;
                let (body, stop) = self.parse_command_list(&["}"], false, depth + 1);
                self.eat_keyword(&stop);
                bodies.push(body);
                match self.peek() {
                    Some(Tok::Word(word)) => match unquoted_literal_text(word).as_deref() {
                        Some(keyword @ ("elif" | "else" | "fi")) => keyword.to_string(),
                        _ => break,
                    },
                    _ => break,
                }
            } else {
                bodies.push(self.parse_zsh_body(depth, None, group));
                break;
            };
            let keyword_start = match self.peek() {
                Some(Tok::Word(word)) => word.span.start,
                _ => group,
            };
            self.pos += 1; // `elif`, `else` or `fi`
            match after_arm.as_str() {
                "elif" => {
                    let (test, next) =
                        self.parse_list(&["then"], false, depth + 1, ListShape::ZshCondition);
                    elifs.push((keyword_start, test));
                    stop = next;
                }
                "else" => {
                    while matches!(self.peek(), Some(Tok::Op(Op::Semi | Op::Newline, _))) {
                        self.pos += 1;
                    }
                    let brace = brace_arm
                        && matches!(self.peek(), Some(Tok::Word(word))
                            if unquoted_literal_text(word).as_deref() == Some("{"));
                    self.pos += usize::from(brace);
                    let (body, stop) = self.parse_command_list(
                        &[if brace { "}" } else { "fi" }],
                        false,
                        depth + 1,
                    );
                    self.eat_keyword(&stop);
                    otherwise = Some(body);
                    break;
                }
                _ => break, // `fi`
            }
        }
        self.nest_if_arms(group, cond, bodies, elifs, otherwise)
    }
}

/// `repeat`'s count expanded once before the loop, as the null command
/// `: COUNT` at the keyword: its command substitutions run and its variables
/// are read there, as a `for` list's words are.
fn count_expansion(count: &WordTok, start: u32) -> ShellItem {
    let keyword = ShellSpan {
        start,
        end: start + "repeat".len() as u32,
    };
    ShellItem::Pipeline {
        cmds: vec![ShellSimpleCommand {
            assignments: Vec::new(),
            words: vec![
                WordTok {
                    segs: vec![Seg::Literal {
                        text: ":".into(),
                        quoted: false,
                    }],
                    span: keyword,
                },
                count.clone(),
            ],
            redirs: Vec::new(),
            compound_redirects: false,
            span: ShellSpan {
                start,
                end: count.span.end,
            },
        }],
        conditional: false,
        short_circuit: None,
    }
}
