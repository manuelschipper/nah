use crate::shell::lex::Tok;

use super::command_list::CommandListStop;
use super::{ShellGroupKind, ShellItem, ShellParser};

impl ShellParser<'_> {
    /// Each elif condition runs on the path where all earlier arms were skipped.
    pub(super) fn parse_if_command(&mut self, depth: u32, group: u32) -> ShellItem {
        self.pos += 1; // `if`
        // The first condition list always runs, so it is not a may-path;
        // bodies, elif conditions, and else branches are.
        let (cond, stop) = self.parse_command_list(&["then"], false, depth + 1);
        self.eat_keyword(&stop);
        // An `elif` test runs exactly when every earlier arm was skipped, so
        // it belongs to the alternative of the arms before it, not to the arm
        // it guards. Collect the chain first, then nest it from the inside
        // out so each test is exclusive with the preceding body only.
        let mut bodies = Vec::new();
        let mut elifs: Vec<(u32, Vec<ShellItem>)> = Vec::new();
        let mut otherwise = None;
        loop {
            let (body, stop) = self.parse_command_list(&["elif", "else", "fi"], false, depth + 1);
            bodies.push(body);
            match &stop {
                CommandListStop::Keyword(k) if k == "elif" => {
                    let elif_group = match self.peek() {
                        Some(Tok::Word(w)) => w.span.start,
                        _ => group,
                    };
                    self.pos += 1;
                    let (test, s) = self.parse_command_list(&["then"], false, depth + 1);
                    self.eat_keyword(&s);
                    elifs.push((elif_group, test));
                }
                CommandListStop::Keyword(k) if k == "else" => {
                    self.pos += 1;
                    let (body, stop) = self.parse_command_list(&["fi"], false, depth + 1);
                    otherwise = Some(body);
                    self.eat_keyword(&stop);
                    break;
                }
                CommandListStop::Keyword(_) => {
                    self.pos += 1; // `fi`
                    break;
                }
                _ => break,
            }
        }
        self.nest_if_arms(group, cond, bodies, elifs, otherwise)
    }

    /// The `if` item: `cond`, then the arms nested from the inside out so
    /// each `elif` test is exclusive with the bodies before it only. `bodies`
    /// holds one body per test, the first condition's and then each of
    /// `elifs`, whose entries pair a test with the offset of its `elif`.
    pub(super) fn nest_if_arms(
        &self,
        group: u32,
        cond: Vec<ShellItem>,
        mut bodies: Vec<Vec<ShellItem>>,
        mut elifs: Vec<(u32, Vec<ShellItem>)>,
        mut otherwise: Option<Vec<ShellItem>>,
    ) -> ShellItem {
        let mut nested: Option<ShellItem> = None;
        while let Some(body) = bodies.pop() {
            let mut arms = vec![body];
            match nested.take() {
                // An inner `elif` level: its test runs on the alternative
                // path, ahead of the nested alternatives it guards.
                Some(inner) => {
                    let (_, mut test) = elifs.pop().unwrap_or((group, Vec::new()));
                    test.push(inner);
                    arms.push(test);
                }
                // The innermost level. Without an `else`, the implicit empty
                // alternative is still an arm: it makes the arm set cover
                // every path, which consumers rely on to reason about state.
                None => arms.push(otherwise.take().unwrap_or_default()),
            }
            let level = elifs
                .last()
                .map(|(elif_group, _)| *elif_group)
                .unwrap_or(group);
            nested = Some(ShellItem::Alternatives {
                group: level,
                end: self.prev_end(),
                arms,
                case_patterns: Vec::new(),
            });
        }
        let mut items = cond;
        if let Some(alternatives) = nested {
            items.push(alternatives);
        }
        ShellItem::Group {
            kind: ShellGroupKind::Brace,
            items,
        }
    }
}
