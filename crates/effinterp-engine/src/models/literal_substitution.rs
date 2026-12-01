//! The shared literal `s/pattern/replacement/[g]` subset of sed and Perl.
//! Regex syntax and replacement expansions never establish output bytes.

pub(crate) struct LiteralSubstitution<'a> {
    pattern: &'a str,
    replacement: &'a str,
    occurrence: usize,
    global: bool,
}

pub(crate) fn parse(script: &str) -> Option<LiteralSubstitution<'_>> {
    let rest = script.trim().strip_prefix('s')?;
    let delimiter = rest.chars().next()?;
    if delimiter == '\\' || delimiter.is_alphanumeric() || delimiter.is_whitespace() {
        return None;
    }
    let mut parts = rest[delimiter.len_utf8()..].split(delimiter);
    let pattern = parts.next()?;
    let replacement = parts.next()?;
    let flags = parts.next()?.trim();
    let flags = flags.strip_suffix(';').unwrap_or(flags).trim_end();
    if parts.next().is_some() || !matches!(flags, "" | "g") {
        return None;
    }
    LiteralSubstitution::new(pattern, replacement, 1, flags == "g")
}

impl<'a> LiteralSubstitution<'a> {
    pub(crate) fn new(
        pattern: &'a str,
        replacement: &'a str,
        occurrence: usize,
        global: bool,
    ) -> Option<Self> {
        if pattern.is_empty()
            || pattern.contains([
                '.', '[', ']', '*', '^', '$', '\\', '\n', '(', ')', '+', '?', '{', '}', '|',
            ])
            || replacement.contains(['&', '\\', '\n'])
        {
            return None;
        }
        Some(Self {
            pattern,
            replacement,
            occurrence,
            global,
        })
    }

    pub(crate) fn apply_line(&self, line: &str, max_bytes: u64) -> Option<String> {
        let replaced = self.selected_matches(line).count();
        let kept = line.len() - replaced * self.pattern.len();
        let bytes = kept.saturating_add(replaced.saturating_mul(self.replacement.len()));
        if bytes as u64 > max_bytes {
            return None;
        }
        Some(self.replace_line(line))
    }

    fn selected_matches<'line>(
        &self,
        line: &'line str,
    ) -> impl Iterator<Item = (usize, &'line str)> {
        line.match_indices(self.pattern)
            .skip(self.occurrence - 1)
            .take(if self.global { usize::MAX } else { 1 })
    }

    fn replace_line(&self, line: &str) -> String {
        let mut output = String::with_capacity(line.len());
        let mut copied = 0;
        for (start, matched) in self.selected_matches(line) {
            output.push_str(&line[copied..start]);
            output.push_str(self.replacement);
            copied = start + matched.len();
        }
        output.push_str(&line[copied..]);
        output
    }

    pub(crate) fn apply(&self, source: &str, max_bytes: u64) -> Option<String> {
        let matches = source.matches(self.pattern).count();
        let bytes = source
            .len()
            .saturating_add(matches.saturating_mul(self.replacement.len()));
        if bytes as u64 > max_bytes {
            return None;
        }
        Some(
            source
                .split_inclusive('\n')
                .map(|line| self.replace_line(line))
                .collect(),
        )
    }
}
