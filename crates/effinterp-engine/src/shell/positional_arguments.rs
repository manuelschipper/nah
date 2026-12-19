//! Positional parameters established by a shell entry or `set`. A `shift`
//! with several possible counts selects suffixes of the same argument list.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::rc::Rc;

use crate::word::{Word, WordPart};

use super::Converted;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct PositionalArguments {
    arguments: Rc<[Converted]>,
    offsets: PositionalOffsets,
}

#[derive(Clone, PartialEq, Eq)]
enum PositionalOffsets {
    Exact(usize),
    Alternatives(Box<[usize]>),
}

impl PositionalArguments {
    pub(super) fn new(arguments: Vec<Converted>) -> Self {
        Self {
            arguments: arguments.into(),
            offsets: PositionalOffsets::Exact(0),
        }
    }

    fn offsets(&self) -> &[usize] {
        match &self.offsets {
            PositionalOffsets::Exact(offset) => std::slice::from_ref(offset),
            PositionalOffsets::Alternatives(offsets) => offsets,
        }
    }

    /// Every possible current argument list, in positional order.
    pub(super) fn lists(&self) -> impl ExactSizeIterator<Item = &[Converted]> {
        self.offsets()
            .iter()
            .map(|offset| &self.arguments[*offset..])
    }

    pub(super) fn definite(&self) -> Option<&[Converted]> {
        match self.offsets {
            PositionalOffsets::Exact(offset) => Some(&self.arguments[offset..]),
            PositionalOffsets::Alternatives(_) => None,
        }
    }

    /// Compare list values without comparing their producer and source sites.
    pub(super) fn same_words(&self, other: &Self) -> bool {
        self.lists()
            .map(|args| args.iter().map(|arg| &arg.word))
            .zip(other.lists().map(|args| args.iter().map(|arg| &arg.word)))
            .all(|(left, right)| left.eq(right))
            && self.offsets().len() == other.offsets().len()
    }

    /// A failed shift leaves the list intact. A skip also keeps each incoming
    /// list. Return false if the new set of offsets exceeds the argv bound.
    pub(super) fn shift_counts(&mut self, counts: &[usize], may_skip: bool, max: usize) -> bool {
        if let (PositionalOffsets::Exact(offset), [count], false) =
            (&mut self.offsets, counts, may_skip)
        {
            if *count <= self.arguments.len() - *offset {
                *offset += count;
            }
            return true;
        }
        let mut offsets = BTreeSet::new();
        for &offset in self.offsets() {
            if may_skip {
                offsets.insert(offset);
            }
            for &count in counts {
                offsets.insert(if count <= self.arguments.len() - offset {
                    offset + count
                } else {
                    offset
                });
            }
        }
        self.offsets = match offsets.len() {
            1 => PositionalOffsets::Exact(offsets.pop_first().unwrap()),
            len if len <= max => PositionalOffsets::Alternatives(offsets.into_iter().collect()),
            _ => return false,
        };
        true
    }

    /// Read one positional value across the legal lists. An absent position
    /// expands to an empty word on that path.
    pub(super) fn argument(&self, index: usize) -> Option<Cow<'_, Converted>> {
        if let Some(args) = self.definite() {
            return args.get(index).map(Cow::Borrowed);
        }
        let mut arg = self.lists().find_map(|args| args.get(index))?.clone();
        let mut words = Vec::new();
        for candidate in self.lists().map(|args| args.get(index)) {
            let mut word = if let Some(candidate) = candidate {
                arg.assign_nodes.extend(&candidate.assign_nodes);
                arg.producers.extend(candidate.producers.iter().cloned());
                arg.alts.extend(candidate.alts.iter().cloned());
                arg.unresolved_default_override |= candidate.unresolved_default_override;
                if candidate.captured_name != arg.captured_name {
                    arg.captured_name = super::CapturedName::Hidden;
                }
                candidate.word.clone()
            } else {
                Word::literal("")
            };
            word.model_argument_choice = true;
            Word::push_alternative(&mut words, word);
        }
        arg.assign_nodes.sort_unstable();
        arg.assign_nodes.dedup();
        arg.producers.sort_unstable();
        arg.producers.dedup();
        arg.alts.sort_unstable();
        arg.alts.dedup();
        arg.word = if words.len() == 1 {
            words.pop().unwrap()
        } else {
            Word::new(vec![WordPart::Union(words)])
        };
        arg.raw = arg.word.render_raw();
        Some(Cow::Owned(arg))
    }

    /// Whether the argument is set on every reading (and nonempty for a colon test).
    pub(super) fn argument_is_set(&self, index: usize, colon: bool) -> Option<bool> {
        let mut states = self.lists().map(|args| match args.get(index) {
            None => Some(false),
            Some(_) if !colon => Some(true),
            Some(arg) => arg.word.as_literal().map(|value| !value.is_empty()),
        });
        let first = states.next()??;
        states.all(|state| state == Some(first)).then_some(first)
    }
}
