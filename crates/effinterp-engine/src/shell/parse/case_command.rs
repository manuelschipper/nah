use crate::shell::lex::{Op, Seg, ShellSpan, Tok, WordTok};

use super::command_list::CommandListStop;
use super::header_expansion::retain_header_expansion;
use super::{
    CaseLocalePattern, MAX_NARROWED_CASE_PATTERNS, ShellGroupKind, ShellItem, ShellParser,
    unquoted_literal_text,
};

/// How many arms of one `case` may end in `;;&`; each copies the arms
/// after it.
const MAX_CONTINUED_CASE_ARMS: usize = 4;

impl ShellParser<'_> {
    /// Keep every possible case arm, including the no-match path when needed.
    pub(super) fn parse_case_command(&mut self, depth: u32, group: u32) -> ShellItem {
        self.pos += 1; // `case`
        let mut items = Vec::new();
        let mut found_in = false;
        let mut invalid_header = false;
        let mut subject = None;
        let mut subject_variable = None;
        // Only the subject word and newlines may precede `in`.
        if let Some(tok @ Tok::Word(word)) = self.peek() {
            subject = literal_word(word).map(|(text, _)| text);
            if let [Seg::Env { name, .. }] = word.segs.as_slice() {
                subject_variable = Some((name.clone(), word.span));
            }
            retain_header_expansion(tok, &mut items);
            self.pos += 1;
        }
        while let Some(tok) = self.peek() {
            retain_header_expansion(tok, &mut items);
            let is_in =
                matches!(tok, Tok::Word(w) if unquoted_literal_text(w).as_deref() == Some("in"));
            invalid_header |= !is_in && !matches!(tok, Tok::Op(Op::Newline, _));
            self.pos += 1;
            if is_in {
                found_in = true;
                break;
            }
        }
        if !found_in || invalid_header {
            items.push(ShellItem::ParseError {
                message: if found_in {
                    "unexpected tokens before case in"
                } else {
                    "case header is missing in"
                }
                .into(),
                span: ShellSpan {
                    start: group,
                    end: self.src_end,
                },
            });
        }
        let mut arms = Vec::new();
        let mut arm_starts = Vec::new();
        let mut patterns = Vec::new();
        let mut case_patterns = Vec::new();
        let mut terminators = Vec::new();
        // Without a `*)` pattern the match may fall through; that no-match
        // path is an arm too, so the arm set covers every path.
        let mut matched_everything = false;
        loop {
            self.skip_separators();
            if matches!(self.peek(), Some(Tok::Word(w)) if unquoted_literal_text(w).as_deref() == Some("esac"))
            {
                self.pos += 1;
                break;
            }
            if self.peek().is_none() {
                break;
            }
            arm_starts.push(match &self.toks[self.pos] {
                Tok::Word(word) => word.span.start,
                Tok::Op(_, span) | Tok::Redir { span, .. } => span.start,
            });
            let pattern_start = self.pos;
            let (catch_all, arm_patterns) = self.parse_case_pattern(&mut items);
            case_patterns.push(CaseLocalePattern {
                span: ShellSpan {
                    start: *arm_starts.last().unwrap(),
                    end: self.prev_end(),
                },
                words: self.toks[pattern_start..self.pos]
                    .iter()
                    .filter_map(|tok| match tok {
                        Tok::Word(word) => Some(word.clone()),
                        _ => None,
                    })
                    .collect(),
            });
            let (body, stop) = self.parse_command_list(&["esac"], false, depth + 1);
            arms.push(body);
            patterns.push(arm_patterns);
            matched_everything |= catch_all;
            match stop {
                CommandListStop::DSemi => {
                    terminators.push(match self.peek() {
                        Some(Tok::Op(Op::SemiAmp, _)) => Op::SemiAmp,
                        Some(Tok::Op(Op::DSemiAmp, _)) => Op::DSemiAmp,
                        _ => Op::DSemi,
                    });
                    self.pos += 1;
                }
                CommandListStop::Keyword(_) => {
                    terminators.push(Op::DSemi);
                    self.pos += 1; // `esac`
                    break;
                }
                _ => {
                    terminators.push(Op::DSemi);
                    break;
                }
            }
        }
        // A literal subject matched against literal patterns selects its
        // arms before the script runs.
        if items.is_empty()
            && let Some(subject) = subject
            && let Some(selected) = select_case_arms(&subject, &patterns, &terminators)
        {
            return ShellItem::Group {
                kind: ShellGroupKind::Case {
                    patterns: case_patterns,
                },
                items: selected
                    .into_iter()
                    .flat_map(|arm| arms[arm].clone())
                    .collect(),
            };
        }
        // `;&` runs the next arm's body too, so that arm's path continues
        // into it. `;;&` goes on testing the later patterns: after the arm,
        // the first later arm that matches runs, or none does, a choice of
        // its own that starts at the next arm. Each such arm copies the
        // paths after it, so past a few of them the case is not walked.
        let end = self.prev_end();
        if terminators
            .iter()
            .filter(|terminator| **terminator == Op::DSemiAmp)
            .count()
            > MAX_CONTINUED_CASE_ARMS
        {
            items.push(ShellItem::Unsupported {
                construct: "case arms continued with ;;&",
                span: ShellSpan { start: group, end },
            });
            return ShellItem::Group {
                kind: ShellGroupKind::Brace,
                items,
            };
        }
        for arm in (0..arms.len().saturating_sub(1)).rev() {
            match terminators[arm] {
                Op::SemiAmp => {
                    let next = arms[arm + 1].clone();
                    arms[arm].extend(next);
                }
                Op::DSemiAmp => {
                    let mut later = arms[arm + 1..].to_vec();
                    later.push(Vec::new());
                    arms[arm].push(ShellItem::Alternatives {
                        group: arm_starts[arm + 1],
                        end,
                        arms: later,
                        case_patterns: Vec::new(),
                    });
                }
                _ => {}
            }
        }
        // An arm whose patterns are all literal runs only when a lone
        // variable subject equals one of them, so it is walked once per
        // pattern with the variable holding that pattern. Each copy clones
        // the arm, so an arm that already holds a narrowed `case` keeps one
        // body: no item is copied by more than one enclosing arm, and the
        // copies stay within `MAX_NARROWED_CASE_PATTERNS` times the parsed
        // script however deeply cases nest.
        if let Some((name, span)) = subject_variable {
            arms = arms
                .into_iter()
                .zip(&patterns)
                .flat_map(|(arm, patterns)| match patterns {
                    Some(patterns)
                        if !arm.is_empty()
                            && !patterns.is_empty()
                            && patterns.len() <= MAX_NARROWED_CASE_PATTERNS
                            && patterns.iter().all(|(_, glob)| !glob)
                            && !holds_case_match(&arm) =>
                    {
                        patterns
                            .iter()
                            .map(|(value, _)| {
                                let mut narrowed = vec![ShellItem::CaseMatch {
                                    name: name.clone(),
                                    value: value.clone(),
                                    span,
                                }];
                                narrowed.extend(arm.iter().cloned());
                                narrowed
                            })
                            .collect()
                    }
                    _ => vec![arm],
                })
                .collect();
        }
        if !matched_everything {
            arms.push(Vec::new());
        }
        let alternatives = ShellItem::Alternatives {
            group,
            end,
            arms,
            case_patterns,
        };
        if items.is_empty() {
            alternatives
        } else {
            items.push(alternatives);
            ShellItem::Group {
                kind: ShellGroupKind::Brace,
                items,
            }
        }
    }

    fn skip_separators(&mut self) {
        while matches!(
            self.peek(),
            Some(Tok::Op(Op::Semi | Op::Amp | Op::Newline, _))
        ) {
            self.pos += 1;
        }
    }

    /// Consume a `case` pattern up to and including its closing `)`, and
    /// report whether that pattern is the `*` catch-all, and its
    /// alternatives when every one is literal text (`true` for a glob).
    fn parse_case_pattern(
        &mut self,
        items: &mut Vec<ShellItem>,
    ) -> (bool, Option<Vec<(String, bool)>>) {
        let start = self.pos;
        let mut depth = 0u32;
        let mut catch_all = false;
        let mut patterns = Some(Vec::new());
        let mut closed = false;
        let mut invalid_pattern = false;
        let mut previous_word_end = None;
        // The optional opening parenthesis belongs to the pattern terminator.
        if matches!(self.peek(), Some(Tok::Op(Op::LParen, _))) {
            self.pos += 1;
        }
        while let Some(tok) = self.peek() {
            if let Tok::Word(word) = tok {
                invalid_pattern |= previous_word_end.is_some_and(|end| end < word.span.start);
                previous_word_end = Some(word.span.end);
            } else {
                previous_word_end = None;
            }
            match tok {
                Tok::Word(w)
                    if depth == 0 && unquoted_literal_text(w).as_deref() == Some("esac") =>
                {
                    break;
                }
                // A parenthesis inside a pattern opens extglob syntax
                // (`@(a|b)`), whose words are not literal patterns.
                Tok::Op(Op::LParen, _) => {
                    depth += 1;
                    patterns = None;
                    self.pos += 1;
                }
                Tok::Op(Op::RParen, _) => {
                    self.pos += 1;
                    if depth == 0 {
                        closed = true;
                        break;
                    }
                    depth -= 1;
                }
                tok => {
                    invalid_pattern |= matches!(
                        tok,
                        Tok::Op(
                            Op::Semi
                                | Op::DSemi
                                | Op::SemiAmp
                                | Op::DSemiAmp
                                | Op::Amp
                                | Op::Newline,
                            _
                        )
                    );
                    retain_header_expansion(tok, items);
                    match tok {
                        Tok::Word(w) => {
                            catch_all |= unquoted_literal_text(w).as_deref() == Some("*");
                            match (literal_word(w), &mut patterns) {
                                (Some(pattern), Some(patterns)) => patterns.push(pattern),
                                _ => patterns = None,
                            }
                        }
                        Tok::Op(Op::Pipe, _) => {}
                        _ => patterns = None,
                    }
                    self.pos += 1;
                }
            }
        }
        if !closed || invalid_pattern {
            let span = match &self.toks[start] {
                Tok::Word(word) => word.span,
                Tok::Op(_, span) | Tok::Redir { span, .. } => *span,
            };
            items.push(ShellItem::ParseError {
                message: "invalid or unterminated case pattern".into(),
                span: ShellSpan {
                    start: span.start,
                    end: self.src_end,
                },
            });
        }
        (catch_all, patterns.filter(|_| depth == 0))
    }
}

/// The text of a word made only of literal segments, and whether an
/// unquoted segment holds a glob character.
fn literal_word(w: &WordTok) -> Option<(String, bool)> {
    let mut text = String::new();
    let mut glob = false;
    for seg in &w.segs {
        let Seg::Literal { text: part, quoted } = seg else {
            return None;
        };
        glob |= !quoted && part.contains(['*', '?', '[']);
        text.push_str(part);
    }
    Some((text, glob))
}

/// The arms a literal `case` subject runs, in order, when every pattern
/// tested along the way is literal text or the `*` catch-all.
fn select_case_arms(
    subject: &str,
    patterns: &[Option<Vec<(String, bool)>>],
    terminators: &[Op],
) -> Option<Vec<usize>> {
    let mut selected = Vec::new();
    let mut arm = 0;
    let mut testing = true;
    while arm < patterns.len() {
        if testing {
            let mut matched = false;
            for (pattern, glob) in patterns[arm].as_ref()? {
                match (glob, pattern.as_str()) {
                    (false, pattern) => matched |= pattern == subject,
                    (true, "*") => matched = true,
                    (true, _) => return None,
                }
            }
            if !matched {
                arm += 1;
                continue;
            }
        }
        selected.push(arm);
        match terminators[arm] {
            Op::SemiAmp => testing = false,
            Op::DSemiAmp => testing = true,
            _ => break,
        }
        arm += 1;
    }
    Some(selected)
}

/// Whether `items` hold a `case` arm narrowed to one of its patterns
/// (`ShellItem::CaseMatch`), outside function bodies, which are shared
/// rather than copied.
fn holds_case_match(items: &[ShellItem]) -> bool {
    items.iter().any(|item| match item {
        ShellItem::CaseMatch { .. } => true,
        ShellItem::Group { items, .. } | ShellItem::For { items, .. } => holds_case_match(items),
        ShellItem::Alternatives { arms, .. } => arms.iter().any(|arm| holds_case_match(arm)),
        ShellItem::Pipeline { .. }
        | ShellItem::Unsupported { .. }
        | ShellItem::UnboundedSpawn { .. }
        | ShellItem::UnwalkedExpansion { .. }
        | ShellItem::ParseError { .. }
        | ShellItem::Function { .. } => false,
    })
}

#[cfg(test)]
mod tests {
    use super::super::parse_source;
    use super::ShellItem;

    /// Narrowing copies an arm once per literal pattern, so nested cases
    /// must not copy copies: three nested eight-pattern cases keep the
    /// innermost command's eight copies, not 8^3.
    #[test]
    fn nested_case_narrowing_copies_each_command_once_per_pattern() {
        fn pipelines(items: &[ShellItem]) -> usize {
            items
                .iter()
                .map(|item| match item {
                    ShellItem::Pipeline { .. } => 1,
                    ShellItem::Group { items, .. } | ShellItem::For { items, .. } => {
                        pipelines(items)
                    }
                    ShellItem::Alternatives { arms, .. } => {
                        arms.iter().map(|arm| pipelines(arm)).sum()
                    }
                    _ => 0,
                })
                .sum()
        }
        let patterns = "a|b|c|d|e|f|g|h";
        let mut source = "run \"$z\"".to_string();
        for name in ["z", "y", "x"] {
            source = format!("case \"${name}\" in {patterns}) {source};; esac");
        }
        assert_eq!(pipelines(&parse_source(&source)), 8);
    }
}
