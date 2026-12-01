use std::cell::OnceCell;
use std::rc::Rc;

use crate::shell::lex::{Op, RedirKind, ShellDupTarget, ShellSpan, Tok};

use super::simple_command::SimpleCommandParse;
use super::{ShellGroupKind, ShellItem, ShellParser, ShellRedirection};

impl ShellParser<'_> {
    /// Consume a pipeline of simple commands, leaving compound stages to the command list.
    pub(super) fn parse_pipeline(
        &mut self,
        items: &mut Vec<ShellItem>,
        conditional: bool,
        short_circuit: Option<(ShellSpan, bool)>,
        depth: u32,
    ) -> bool {
        let mut cmds = Vec::new();
        let mut piped = false;
        loop {
            // Let the list parser retain a compound stage's body and group it
            // with the preceding stages instead of consuming it as command words.
            if piped && self.at_compound_stage() {
                break;
            }
            match self.parse_simple_command(depth) {
                SimpleCommandParse::Cmd(cmd) => cmds.push(cmd),
                SimpleCommandParse::Empty => {}
                SimpleCommandParse::Function { name, body, span } => {
                    if !cmds.is_empty() {
                        items.push(ShellItem::Pipeline {
                            cmds: std::mem::take(&mut cmds),
                            conditional,
                            short_circuit,
                        });
                    }
                    let redirs = if matches!(self.peek(), Some(Tok::Redir { .. })) {
                        match self.parse_simple_command(depth) {
                            SimpleCommandParse::Cmd(cmd) => cmd.redirs,
                            _ => Vec::new(),
                        }
                    } else {
                        Vec::new()
                    };
                    let function = ShellItem::Function {
                        redirs,
                        name,
                        body: Rc::new(body),
                        inputs: Rc::new(OnceCell::new()),
                        saturated_inputs: Rc::new(OnceCell::new()),
                        span,
                    };
                    // `false && f(){ ...; }` never defines `f`: the definition
                    // is an AND/OR operand like any command.
                    items.push(if conditional {
                        ShellItem::Group {
                            kind: ShellGroupKind::ShortCircuit(short_circuit),
                            items: vec![function],
                        }
                    } else {
                        function
                    });
                    return piped;
                }
                SimpleCommandParse::Unsupported { construct, span } => {
                    if !cmds.is_empty() {
                        items.push(ShellItem::Pipeline {
                            cmds: std::mem::take(&mut cmds),
                            conditional,
                            short_circuit,
                        });
                    }
                    items.push(ShellItem::Unsupported { construct, span });
                }
            }
            match self.peek() {
                Some(Tok::Op(Op::Pipe, _)) => {
                    piped = true;
                    self.pos += 1;
                }
                Some(Tok::Op(Op::PipeBoth, _)) => {
                    piped = true;
                    self.pos += 1;
                    // `|&` routes the left command's stderr into the pipe too,
                    // as if `2>&1` were appended after its own redirects.
                    if let Some(cmd) = cmds.last_mut() {
                        cmd.redirs.push(ShellRedirection {
                            kind: RedirKind::Dup,
                            fd: Some(2),
                            named_fd: None,
                            dup: Some(ShellDupTarget::Fd(1)),
                            force: false,
                            both: false,
                            target: None,
                            heredoc: None,
                            span: cmd.span,
                        });
                    }
                }
                _ => break,
            }
            while matches!(self.peek(), Some(Tok::Op(Op::Newline, _))) {
                self.pos += 1;
            }
        }
        if !cmds.is_empty() {
            items.push(ShellItem::Pipeline {
                cmds,
                conditional,
                short_circuit,
            });
        }
        piped
    }
}
