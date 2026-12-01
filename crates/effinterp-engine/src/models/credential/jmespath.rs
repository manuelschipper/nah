//! The JMESPath recognizer certifies output only for its audited subset of paths and multiselects.

use super::JMESPATH_QUERY_DEPTH_LIMIT;

/// A step on the path from a CLI response's root to the secret value: an
/// object key, or every element of a list, with the most elements the list can
/// hold when the request bounds it.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum JmespathValuePathStep {
    Key(&'static str),
    Each(Option<usize>),
}

/// Whether a JMESPath `--query` prints the value found at `path`: it selects
/// the value itself or an object or list containing it, directly or inside a
/// multiselect list or hash. Only key paths, `[]`/`[*]`/`[N]` list steps and
/// multiselects are recognized; any other query proves nothing. An index past a
/// bounded list selects null, which contains no value.
pub(super) fn jmespath_query_prints(query: &str, path: &[JmespathValuePathStep]) -> bool {
    let mut query = Query {
        text: query.as_bytes(),
        at: 0,
    };
    query
        .expression(path, Some(0), 0)
        .is_some_and(|reached| reached.is_some() && query.end())
}

struct Query<'a> {
    text: &'a [u8],
    at: usize,
}
impl<'a> Query<'a> {
    fn space(&mut self) {
        while self.text.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            self.at += 1;
        }
    }
    fn end(&mut self) -> bool {
        self.space();
        self.at == self.text.len()
    }
    fn eat(&mut self, byte: u8) -> bool {
        self.space();
        let hit = self.text.get(self.at) == Some(&byte);
        self.at += usize::from(hit);
        hit
    }
    fn identifier(&mut self) -> Option<&'a str> {
        self.space();
        let start = self.at;
        while self
            .text
            .get(self.at)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            self.at += 1;
        }
        (self.at > start && !self.text[start].is_ascii_digit())
            .then(|| std::str::from_utf8(&self.text[start..self.at]).unwrap())
    }
    // `[]`, `[*]` or `[N]`: a step into a list's elements, `Some(None)` for
    // every element and `Some(Some(N))` for index N.
    fn list_step(&mut self) -> Option<Option<usize>> {
        let start = self.at;
        if self.eat(b'[') {
            let step = if self.eat(b'*') {
                Some(None)
            } else {
                self.space();
                let digits = self.at;
                while self.text.get(self.at).is_some_and(u8::is_ascii_digit) {
                    self.at += 1;
                }
                if self.at == digits {
                    Some(None)
                } else {
                    std::str::from_utf8(&self.text[digits..self.at])
                        .unwrap()
                        .parse()
                        .ok()
                        .map(Some)
                }
            };
            if step.is_some() && self.eat(b']') {
                return step;
            }
        }
        self.at = start;
        None
    }
    // Follows one expression from `at`, the step reached on `path`, and
    // returns the step its result stands at: `Some(None)` once it selects
    // something that does not contain the value, `None` for an unrecognized
    // query.
    fn expression(
        &mut self,
        path: &[JmespathValuePathStep],
        mut at: Option<usize>,
        depth: usize,
    ) -> Option<Option<usize>> {
        if depth > JMESPATH_QUERY_DEPTH_LIMIT {
            return None;
        }
        let advance = |at: Option<usize>, index: Option<usize>| {
            at.filter(|&at| match path.get(at) {
                Some(JmespathValuePathStep::Each(Some(bound))) => {
                    index.is_none_or(|index| index < *bound)
                }
                Some(JmespathValuePathStep::Each(None)) => true,
                _ => false,
            })
            .map(|at| at + 1)
        };
        let mut first = true;
        loop {
            let first_step = if first { self.list_step() } else { None };
            if let Some(index) = first_step {
                at = advance(at, index);
            } else if self.eat(b'[') {
                return self.multiselect(path, at, b']', false, depth);
            } else if self.eat(b'{') {
                return self.multiselect(path, at, b'}', true, depth);
            } else {
                let key = self.identifier()?;
                at = at
                    .filter(|&at| matches!(path.get(at), Some(JmespathValuePathStep::Key(name)) if *name == key))
                    .map(|at| at + 1);
            }
            first = false;
            while let Some(index) = self.list_step() {
                at = advance(at, index);
            }
            if !self.eat(b'.') {
                return Some(at);
            }
        }
    }
    fn multiselect(
        &mut self,
        path: &[JmespathValuePathStep],
        at: Option<usize>,
        close: u8,
        hash: bool,
        depth: usize,
    ) -> Option<Option<usize>> {
        let mut prints = false;
        loop {
            if hash && (self.identifier().is_none() || !self.eat(b':')) {
                return None;
            }
            prints |= self.expression(path, at, depth + 1)?.is_some();
            if self.eat(close) {
                return Some(prints.then_some(path.len()));
            }
            if !self.eat(b',') {
                return None;
            }
        }
    }
}
