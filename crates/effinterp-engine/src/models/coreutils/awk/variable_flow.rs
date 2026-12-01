use super::tokens::{AwkToken, awk_after_closing_delimiter};

/// Which write of an awk variable a later use may read. A write reaches a
/// use after it unless a definite overwrite comes between: a statement-level
/// `NAME = …` in the use's own block, which runs whenever the use does.
/// Inside a loop a write also reaches the uses before it, on the next
/// iteration.
pub(super) struct AwkVariableFlow {
    /// The brace depth before each token.
    depth: Vec<usize>,
    /// Each loop's tokens, from its keyword to the end of its body.
    loops: Vec<std::ops::Range<usize>>,
    /// Each name's statement-level assignments, by the name's token.
    writes: std::collections::BTreeMap<String, Vec<usize>>,
    /// Each function's body tokens and its parameters, which are local to
    /// it and hide a global of the same name.
    functions: Vec<(std::ops::Range<usize>, Vec<String>)>,
}

impl AwkVariableFlow {
    /// Index statement-level writes, loop back edges and function parameter scopes.
    pub(super) fn new(tokens: &[AwkToken]) -> Self {
        let mut depth = Vec::with_capacity(tokens.len());
        let mut current = 0usize;
        for token in tokens {
            depth.push(current);
            match token {
                AwkToken::Punct("{") => current += 1,
                AwkToken::Punct("}") => current = current.saturating_sub(1),
                _ => {}
            }
        }
        // The index just past the brace that closes the one at `open`.
        let block_end = |open: usize| {
            (open + 1..tokens.len())
                .find(|&at| tokens[at] == AwkToken::Punct("}") && depth[at] == depth[open] + 1)
                .map_or(tokens.len(), |at| at + 1)
        };
        let skip_newlines = |mut at: usize| {
            while tokens.get(at) == Some(&AwkToken::Newline) {
                at += 1;
            }
            at
        };
        let mut loops = Vec::new();
        for (at, token) in tokens.iter().enumerate() {
            let AwkToken::Name(keyword) = token else {
                continue;
            };
            match keyword.as_str() {
                "while" | "for" if tokens.get(at + 1) == Some(&AwkToken::Punct("(")) => {
                    let header = awk_after_closing_delimiter(tokens, at + 1);
                    let body = skip_newlines(header);
                    let end = match tokens.get(body) {
                        Some(AwkToken::Punct("{")) => block_end(body),
                        // `do … while (…)` ends here, and an empty body
                        // repeats only its header.
                        None | Some(AwkToken::Punct(";" | "}")) => header,
                        // A body without braces is taken to run to the end
                        // of the enclosing block.
                        Some(_) => (body..tokens.len())
                            .find(|&end| depth[end] < depth[body])
                            .unwrap_or(tokens.len()),
                    };
                    loops.push(at..end);
                }
                "do" if tokens.get(skip_newlines(at + 1)) == Some(&AwkToken::Punct("{")) => {
                    let mut end = block_end(skip_newlines(at + 1));
                    let tail = skip_newlines(end);
                    if matches!(tokens.get(tail), Some(AwkToken::Name(name)) if name == "while")
                        && tokens.get(tail + 1) == Some(&AwkToken::Punct("("))
                    {
                        end = awk_after_closing_delimiter(tokens, tail + 1);
                    }
                    loops.push(at..end);
                }
                _ => {}
            }
        }
        // A statement-level assignment follows a statement end or a brace,
        // not the header of a brace-less `if`, loop or `else` body.
        let mut writes = std::collections::BTreeMap::<String, Vec<usize>>::new();
        for (at, window) in tokens.windows(2).enumerate() {
            let [AwkToken::Name(name), AwkToken::Punct("=")] = window else {
                continue;
            };
            let mut before = at;
            let mut newline = false;
            while before > 0 && tokens[before - 1] == AwkToken::Newline {
                before -= 1;
                newline = true;
            }
            let statement = match before.checked_sub(1).map(|before| &tokens[before]) {
                None | Some(AwkToken::Punct(";" | "{" | "}")) => true,
                Some(AwkToken::Punct(")")) => false,
                Some(AwkToken::Name(name)) if name == "else" || name == "do" => false,
                Some(_) => newline,
            };
            if statement {
                writes.entry(name.clone()).or_default().push(at);
            }
        }
        let mut functions = Vec::new();
        for (at, token) in tokens.iter().enumerate() {
            if !matches!(token, AwkToken::Name(keyword) if keyword == "function" || keyword == "func")
                || !matches!(tokens.get(at + 1), Some(AwkToken::Name(_)))
                || tokens.get(at + 2) != Some(&AwkToken::Punct("("))
            {
                continue;
            }
            let header = awk_after_closing_delimiter(tokens, at + 2);
            let parameters = tokens[at + 3..header.saturating_sub(1).max(at + 3)]
                .iter()
                .filter_map(|token| match token {
                    AwkToken::Name(name) => Some(name.clone()),
                    _ => None,
                })
                .collect();
            let body = skip_newlines(header);
            if tokens.get(body) == Some(&AwkToken::Punct("{")) {
                functions.push((body..block_end(body), parameters));
            }
        }
        Self {
            depth,
            loops,
            writes,
            functions,
        }
    }

    /// The function whose parameter `name` is at `at`, or `None` where
    /// `name` is the global.
    fn scope(&self, at: usize, name: &str) -> Option<usize> {
        self.functions.iter().position(|(body, parameters)| {
            body.contains(&at) && parameters.iter().any(|parameter| parameter == name)
        })
    }

    /// Whether the token at `write` runs before `use_at` whenever it does:
    /// both in one block, with no brace closing it between them.
    fn same_block(&self, write: usize, use_at: usize) -> bool {
        self.depth[write] == self.depth[use_at]
            && self.depth[write..=use_at]
                .iter()
                .all(|depth| *depth >= self.depth[write])
    }

    /// Whether the value `name` took at `from` may be its value at `to`:
    /// never across a function parameter that hides the global, or the
    /// parameters of two calls.
    pub(super) fn write_reaches_use(&self, from: usize, to: usize, name: &str) -> bool {
        if self.scope(from, name) != self.scope(to, name) {
            return false;
        }
        let overwritten = |after: usize| {
            self.writes.get(name).into_iter().flatten().any(|&write| {
                write != from
                    && write > after
                    && write < to
                    && self.same_block(write, to)
                    && self.scope(write, name) == self.scope(to, name)
            })
        };
        from < to && !overwritten(from)
            || from > to
                && self.loops.iter().any(|body| {
                    body.contains(&to) && body.contains(&from) && !overwritten(body.start)
                })
    }
}
