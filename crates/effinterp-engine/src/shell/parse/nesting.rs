use std::rc::Rc;

use crate::shell::lex::{ShellSpan, Tok};

use super::{
    MAX_NEST, NEST_WALK_CAP, ParseReading, ShellItem, ShellParser, parse_limited, tok_span,
};

impl ShellParser<'_> {
    /// True when another recursive group would overflow this stack frame or
    /// the walker's frame bound.
    pub(super) fn past_nest(&self, depth: u32) -> bool {
        depth >= MAX_NEST || self.depth_base.saturating_add(depth) >= NEST_WALK_CAP
    }

    /// `name` while the group can still be resumed from a fresh stack.
    /// Past the walk cap the interior is a refusal, not an empty command.
    pub(super) fn skipped_construct(&self, depth: u32, name: &'static str) -> &'static str {
        if self.depth_base.saturating_add(depth) >= NEST_WALK_CAP {
            "nesting limit"
        } else {
            name
        }
    }
}

/// Tokens whose spans lie inside `span`, including the opener and closer.
/// Tokens are in source order, so the ends of the slice are binary searches.
fn tokens_covering(toks: &[Tok], span: ShellSpan) -> &[Tok] {
    let start = toks.partition_point(|tok| tok_span(tok).start < span.start);
    let end = toks.partition_point(|tok| tok_span(tok).end <= span.end);
    if start >= end { &[] } else { &toks[start..end] }
}

/// Resume every group the stack bound skipped, in this list and inside it.
/// A group past the walk cap becomes a nesting-limit refusal instead of
/// being parsed again. One call finishes the tree: each skipped group is
/// parsed from its own tokens and then resumed, without walking the whole
/// script again from the root.
pub(super) fn resume_skipped(
    items: &mut Vec<ShellItem>,
    depth: u32,
    toks: &[Tok],
    src_end: u32,
    reading: &mut ParseReading,
) {
    resume_range(items, 0, items.len(), depth, toks, src_end, reading);
}

/// Resume `items[start..end]`, which may grow as skipped groups are parsed.
/// Returns the index just after the resumed region.
fn resume_range(
    items: &mut Vec<ShellItem>,
    start: usize,
    mut end: usize,
    depth: u32,
    toks: &[Tok],
    src_end: u32,
    reading: &mut ParseReading,
) -> usize {
    let mut index = start;
    while index < end && index < items.len() {
        resume_inside(&mut items[index], depth, toks, src_end, reading);
        if let ShellItem::Unsupported { construct, span } = &items[index]
            && matches!(*construct, "nested subshell" | "nested brace group")
        {
            let span = *span;
            if depth >= NEST_WALK_CAP || tokens_covering(toks, span).is_empty() {
                if let ShellItem::Unsupported { construct, .. } = &mut items[index] {
                    *construct = "nesting limit";
                }
                index += 1;
                continue;
            }
            let parsed = parse_limited(tokens_covering(toks, span), src_end, depth, reading);
            let stalled = parsed.is_empty()
                || matches!(
                    parsed.as_slice(),
                    [ShellItem::Unsupported {
                        construct,
                        span: again,
                    }] if matches!(*construct, "nested subshell" | "nested brace group")
                        && *again == span
                );
            if stalled {
                if let ShellItem::Unsupported { construct, .. } = &mut items[index] {
                    *construct = "nesting limit";
                }
                index += 1;
                continue;
            }
            let count = parsed.len();
            items.splice(index..index + 1, parsed);
            end = end.saturating_add(count.saturating_sub(1));
            // The fresh parse may itself have stopped at the stack bound.
            // Its own growth has to move this range's end too.
            let range_end = index + count;
            let after = resume_range(items, index, range_end, depth, toks, src_end, reading);
            end = end.saturating_add(after.saturating_sub(range_end));
            index = after;
            continue;
        }
        index += 1;
    }
    end
}

fn resume_inside(
    item: &mut ShellItem,
    depth: u32,
    toks: &[Tok],
    src_end: u32,
    reading: &mut ParseReading,
) {
    match item {
        ShellItem::Group { items, .. } | ShellItem::For { items, .. } => {
            resume_skipped(items, depth + 1, toks, src_end, reading);
        }
        ShellItem::Alternatives { arms, .. } => {
            for arm in arms {
                resume_skipped(arm, depth + 1, toks, src_end, reading);
            }
        }
        ShellItem::Function { body, .. } => {
            resume_skipped(Rc::make_mut(body), depth + 1, toks, src_end, reading);
        }
        _ => {}
    }
}
