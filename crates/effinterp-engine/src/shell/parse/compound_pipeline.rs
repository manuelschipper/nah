use crate::shell::lex::{Op, ShellSpan, Tok};

use super::{ShellGroupKind, ShellItem, ShellParser, unquoted_literal_text};

/// Preserve each unwired compound pipeline stage as a separate child shell.
pub(super) fn isolate_compound_pipeline(items: &mut Vec<ShellItem>, start: usize, piped: bool) {
    if piped {
        let stages = items.split_off(start);
        items.push(ShellItem::Group {
            kind: ShellGroupKind::CompoundPipeline,
            items: stages
                .into_iter()
                .map(|item| ShellItem::Group {
                    kind: ShellGroupKind::Subshell,
                    items: vec![item],
                })
                .collect(),
        });
    }
}

/// Move a compound command's trailing redirections, parsed as the null
/// command at `redirects`, into a `Redirected` group around the compound
/// command before it. When the redirections start a pipeline, the later
/// stages follow as the group's consumer and the whole pipeline runs in a
/// subshell. Returns whether a consumer was attached.
pub(super) fn attach_compound_redirects(items: &mut Vec<ShellItem>, redirects: usize) -> bool {
    if redirects == 0
        || items.len() != redirects + 1
        || !matches!(&items[redirects], ShellItem::Pipeline { cmds, .. }
            if cmds.first().is_some_and(|cmd| cmd.compound_redirects))
    {
        return false;
    }
    let Some(ShellItem::Pipeline { mut cmds, .. }) = items.pop() else {
        unreachable!()
    };
    let consumer = cmds.split_off(1);
    let redirect = ShellItem::Pipeline {
        cmds,
        conditional: false,
        short_circuit: None,
    };
    let mut redirected = vec![redirect];
    let consumer = (!consumer.is_empty()).then_some(ShellItem::Pipeline {
        cmds: consumer,
        conditional: false,
        short_circuit: None,
    });
    let piped = consumer.is_some();
    // A short-circuit operand keeps its guard around the redirected command.
    let target = match items.last_mut() {
        Some(ShellItem::Group {
            kind: ShellGroupKind::ShortCircuit(_),
            items: inner,
        }) if inner.len() == 1 => inner,
        _ => items,
    };
    let compound = target.pop().unwrap();
    target.push(match compound {
        // A subshell expands and applies its redirections in the child.
        ShellItem::Group {
            kind: ShellGroupKind::Subshell,
            items,
        } => ShellItem::Group {
            kind: ShellGroupKind::Subshell,
            items: vec![ShellItem::Group {
                kind: ShellGroupKind::Redirected,
                items: {
                    redirected.push(ShellItem::Group {
                        kind: ShellGroupKind::Brace,
                        items,
                    });
                    redirected.extend(consumer);
                    redirected
                },
            }],
        },
        compound => {
            redirected.push(compound);
            redirected.extend(consumer);
            let redirected = ShellItem::Group {
                kind: ShellGroupKind::Redirected,
                items: redirected,
            };
            if piped {
                ShellItem::Group {
                    kind: ShellGroupKind::Subshell,
                    items: vec![redirected],
                }
            } else {
                redirected
            }
        }
    });
    piped
}

impl ShellParser<'_> {
    /// Whether the token before the cursor closes the compound command that
    /// `items` ends with: a `}`, `done`, `fi` or `esac` keyword, or the `)` of
    /// a subshell group.
    pub(super) fn follows_compound(&self, items: &[ShellItem]) -> bool {
        match self
            .pos
            .checked_sub(1)
            .and_then(|index| self.toks.get(index))
        {
            Some(Tok::Word(word)) => unquoted_literal_text(word).is_some_and(|text| {
                matches!(text.as_str(), "}" | "done" | "fi" | "esac")
                    || text == "end" && self.dialect == super::ShellDialect::Zsh
            }),
            Some(Tok::Op(Op::RParen, _)) => matches!(
                items.last(),
                Some(ShellItem::Group {
                    kind: ShellGroupKind::Subshell,
                    ..
                }) | Some(ShellItem::Group {
                    kind: ShellGroupKind::ShortCircuit(_),
                    ..
                })
            ),
            _ => false,
        }
    }

    /// The simple-command stages after the `|` under the cursor, as one
    /// pipeline, consuming them. `None`, with nothing consumed, when a stage
    /// is a compound command: that chain stays an unwired compound pipeline.
    pub(super) fn compound_consumer(
        &mut self,
        conditional: bool,
        short_circuit: Option<(ShellSpan, bool)>,
        depth: u32,
    ) -> Option<ShellItem> {
        let saved = (self.pos, self.errors.len());
        self.pos += 1;
        while matches!(self.peek(), Some(Tok::Op(Op::Newline, _))) {
            self.pos += 1;
        }
        let opens_compound = |parser: &Self| {
            matches!(parser.peek(), Some(Tok::Op(Op::LParen, _)))
                || matches!(parser.peek(), Some(Tok::Word(word)) if unquoted_literal_text(word).is_some_and(|text|
                    matches!(text.as_str(), "{" | "if" | "for" | "select" | "while" | "until" | "case" | "coproc")
                        || parser.zsh_compound_word(&text)))
        };
        let mut consumer = Vec::new();
        if !opens_compound(self) {
            self.parse_pipeline(&mut consumer, conditional, short_circuit, depth);
        }
        // `pipeline` stops after a `|` (and its newlines) at a compound stage.
        let ends_in_compound = matches!(
            self.toks[..self.pos]
                .iter()
                .rev()
                .find(|token| !matches!(token, Tok::Op(Op::Newline, _))),
            Some(Tok::Op(Op::Pipe | Op::PipeBoth, _))
        );
        match consumer.as_slice() {
            [ShellItem::Pipeline { .. }] if !ends_in_compound => consumer.pop(),
            _ => {
                (self.pos, _) = saved;
                self.errors.truncate(saved.1);
                None
            }
        }
    }

    /// Whether the next token opens a compound command, which `parse_pipeline`
    /// leaves to the list parser when it follows a `|`.
    pub(super) fn at_compound_stage(&self) -> bool {
        matches!(self.peek(), Some(Tok::Op(Op::LParen, _)))
            || matches!(self.peek(), Some(Tok::Word(word))
                if unquoted_literal_text(word).is_some_and(|text|
                    matches!(text.as_str(), "{" | "if" | "for" | "select" | "while" | "until" | "case")
                        || self.zsh_compound_word(&text)))
    }
}
