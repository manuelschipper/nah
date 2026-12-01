use effinterp_proto::ProvenanceKind;

use super::PlanBuilder;

impl PlanBuilder {
    /// Add library API attribution only to effects from a matching call in the current execution.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_library_api(
        &mut self,
        first_effect: usize,
        source: &str,
        targets: &[String],
        operation: &str,
        model: &str,
        slash_comments: bool,
        hash_comments: bool,
        rust_lifetimes: bool,
    ) {
        let calls = exact_call_ranges(
            source,
            targets,
            slash_comments,
            hash_comments,
            rust_lifetimes,
        );
        if calls.is_empty() {
            return;
        }
        let execution = self.current_execution();
        let offset = self.source_span_offsets.last().copied().unwrap_or_default() as usize;
        let matches = (first_effect..self.effects.len())
            .filter(|index| {
                let effect = &self.effects[*index];
                effect.operation.0 == operation
                    && effect.execution == execution
                    && self.source_span(&effect.provenance).is_some_and(|span| {
                        calls.iter().any(|call| {
                            call.matches(span.start as usize, span.end as usize, offset)
                        })
                    })
            })
            .collect::<Vec<_>>();
        for index in matches {
            let antecedents = self.effects[index].provenance.clone();
            let model = self.node(
                ProvenanceKind::ModelApplication {
                    model: model.to_string(),
                },
                &antecedents,
            );
            self.effects[index].provenance.push(model);
        }
    }
}

/// Find exact call ranges in source byte offsets, ignoring comments and quoted text.
pub(crate) fn exact_call_ranges(
    source: &str,
    targets: &[String],
    slash_comments: bool,
    hash_comments: bool,
    rust_lifetimes: bool,
) -> Vec<ExactCallRange> {
    let code = mask_non_code(source, slash_comments, hash_comments, rust_lifetimes);
    let text = std::str::from_utf8(&code).expect("mask preserves UTF-8 code bytes");
    let mut ranges = Vec::new();
    for target in targets {
        ranges.extend(source.match_indices(target).filter_map(|(start, _)| {
            if text.as_bytes().get(start) != source.as_bytes().get(start) {
                return None;
            }
            let before = text[..start].chars().next_back();
            if before.is_some_and(|character| {
                character.is_alphanumeric() || character == '_' || character == '.'
            }) {
                return None;
            }
            call_range(text, start, start + target.len())
        }));
    }
    ranges.sort_by_key(|range| (range.start, range.end));
    ranges.dedup();
    ranges
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExactCallRange {
    pub(crate) start: usize,
    pub(crate) open: usize,
    pub(crate) end: usize,
}

impl ExactCallRange {
    fn matches(self, start: usize, end: usize, offset: usize) -> bool {
        (start == self.start + offset && end == self.end + offset)
            || (start == self.open + offset && end + 1 == self.end + offset)
    }
}

fn call_range(source: &str, start: usize, mut open: usize) -> Option<ExactCallRange> {
    while source
        .as_bytes()
        .get(open)
        .is_some_and(u8::is_ascii_whitespace)
    {
        open += 1;
    }
    if source.as_bytes().get(open) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(ExactCallRange {
                        start,
                        open,
                        end: open + offset + 1,
                    });
                }
            }
            _ => {}
        }
    }
    Some(ExactCallRange {
        start,
        open,
        end: source.len(),
    })
}

fn mask_non_code(
    source: &str,
    slash_comments: bool,
    hash_comments: bool,
    rust_lifetimes: bool,
) -> Vec<u8> {
    #[derive(Clone, Copy)]
    enum Mask {
        Code,
        LineComment,
        BlockComment,
        Quoted { quote: u8, triple: bool },
        Raw { hashes: usize },
    }

    let bytes = source.as_bytes();
    let mut masked = bytes.to_vec();
    let mut state = Mask::Code;
    let mut index = 0;
    while index < bytes.len() {
        match state {
            Mask::Code if slash_comments && bytes[index..].starts_with(b"//") => {
                masked[index] = b' ';
                masked[index + 1] = b' ';
                index += 2;
                state = Mask::LineComment;
            }
            Mask::Code if bytes[index..].starts_with(b"/*") => {
                masked[index] = b' ';
                masked[index + 1] = b' ';
                index += 2;
                state = Mask::BlockComment;
            }
            Mask::Code if hash_comments && bytes[index] == b'#' => {
                masked[index] = b' ';
                index += 1;
                state = Mask::LineComment;
            }
            Mask::Code if bytes[index] == b'r' => {
                let mut quote = index + 1;
                while bytes.get(quote) == Some(&b'#') {
                    quote += 1;
                }
                if bytes.get(quote) == Some(&b'"') {
                    let hashes = quote - index - 1;
                    for byte in &mut masked[index..=quote] {
                        *byte = b' ';
                    }
                    index = quote + 1;
                    state = Mask::Raw { hashes };
                } else {
                    index += 1;
                }
            }
            Mask::Code
                if bytes[index] == b'\'' && rust_lifetimes && rust_lifetime_at(bytes, index) =>
            {
                index += 1;
            }
            Mask::Code if matches!(bytes[index], b'\'' | b'"' | b'`') => {
                let quote = bytes[index];
                let triple = bytes[index..].starts_with(&[quote, quote, quote]);
                let width = if triple { 3 } else { 1 };
                for byte in &mut masked[index..index + width] {
                    *byte = b' ';
                }
                index += width;
                state = Mask::Quoted { quote, triple };
            }
            Mask::Code => index += 1,
            Mask::LineComment if bytes[index] == b'\n' => {
                index += 1;
                state = Mask::Code;
            }
            Mask::LineComment => {
                masked[index] = b' ';
                index += 1;
            }
            Mask::BlockComment if bytes[index..].starts_with(b"*/") => {
                masked[index] = b' ';
                masked[index + 1] = b' ';
                index += 2;
                state = Mask::Code;
            }
            Mask::BlockComment => {
                masked[index] = b' ';
                index += 1;
            }
            Mask::Quoted { quote, triple }
                if triple && bytes[index..].starts_with(&[quote, quote, quote]) =>
            {
                for byte in &mut masked[index..index + 3] {
                    *byte = b' ';
                }
                index += 3;
                state = Mask::Code;
            }
            Mask::Quoted {
                quote,
                triple: false,
            } if bytes[index] == quote => {
                masked[index] = b' ';
                index += 1;
                state = Mask::Code;
            }
            Mask::Quoted { triple: false, .. } if bytes[index] == b'\\' => {
                masked[index] = b' ';
                if index + 1 < bytes.len() {
                    masked[index + 1] = b' ';
                }
                index += 2;
            }
            Mask::Quoted { .. } => {
                masked[index] = b' ';
                index += 1;
            }
            Mask::Raw { hashes } if bytes[index] == b'"' => {
                let end = index + hashes + 1;
                if end <= bytes.len() && bytes[index + 1..end].iter().all(|byte| *byte == b'#') {
                    for byte in &mut masked[index..end] {
                        *byte = b' ';
                    }
                    index = end;
                    state = Mask::Code;
                } else {
                    masked[index] = b' ';
                    index += 1;
                }
            }
            Mask::Raw { .. } => {
                masked[index] = b' ';
                index += 1;
            }
        }
    }
    masked
}

fn rust_lifetime_at(source: &[u8], quote: usize) -> bool {
    let mut end = quote + 1;
    if !source
        .get(end)
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
    {
        return false;
    }
    end += 1;
    while source
        .get(end)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        end += 1;
    }
    source.get(end) != Some(&b'\'')
}
