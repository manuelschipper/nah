//! cmd's `%` references. On a command line `%NAME%` names an environment
//! variable; in a batch file `%0` to `%9` also name the batch's own arguments,
//! `%0` being the batch file as it was started, and `%%` is one literal `%`.
//! A `%` that starts no reference stays a literal percent. cmd expands them
//! over a whole line before it reads quotes, carets or separators.

use std::ops::Range;

use effinterp_proto::{
    Effect, Modality, Operation, RequestAssurance, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;

use super::{CmdWalk, CmdWordPart};

/// One `%` reference read at the text after its opening `%`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum PercentReference<'s> {
    /// No reference: the `%` is literal text.
    Percent,
    /// `%%` in a batch file: one literal `%`.
    EscapedPercent,
    /// `%NAME%`: the environment variable NAME.
    Variable(&'s str),
    /// `%0` to `%9` in a batch file.
    BatchArgument(usize),
    /// `%*` or a `%~` modifier form in a batch file, which this walk does not
    /// read.
    UnreadBatchArgument,
}

impl PercentReference<'_> {
    /// Bytes of the text after the opening `%` the reference takes.
    pub(super) fn consumed(&self, rest: &str) -> usize {
        match self {
            PercentReference::Percent => 0,
            PercentReference::EscapedPercent | PercentReference::BatchArgument(_) => 1,
            PercentReference::Variable(name) => name.len() + 1,
            PercentReference::UnreadBatchArgument => match rest.strip_prefix('~') {
                Some(modifiers) => {
                    1 + modifiers
                        .char_indices()
                        .find(|(_, character)| character.is_ascii_digit())
                        .map_or(modifiers.len(), |(index, _)| index + 1)
                }
                None => 1,
            },
        }
    }
}

/// Read the reference that `rest`, the text after a `%`, starts.
pub(super) fn percent_reference(rest: &str, batch: bool) -> PercentReference<'_> {
    if batch {
        match rest.as_bytes().first() {
            Some(b'%') => return PercentReference::EscapedPercent,
            Some(digit @ b'0'..=b'9') => {
                return PercentReference::BatchArgument(usize::from(digit - b'0'));
            }
            Some(b'*') => return PercentReference::UnreadBatchArgument,
            Some(b'~') => {
                let modifiers = &rest[1..];
                let letters = modifiers
                    .bytes()
                    .take_while(|byte| byte.is_ascii_alphabetic() || *byte == b'$')
                    .count();
                if modifiers
                    .as_bytes()
                    .get(letters)
                    .is_some_and(u8::is_ascii_digit)
                {
                    return PercentReference::UnreadBatchArgument;
                }
            }
            _ => {}
        }
    }
    let name_end = rest
        .find(|c: char| c == '%' || c.is_whitespace())
        .unwrap_or(rest.len());
    match rest
        .get(..name_end)
        .filter(|name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '(' || c == ')')
        })
        .filter(|name| rest[name.len()..].starts_with('%'))
    {
        Some(name) => PercentReference::Variable(name),
        None => PercentReference::Percent,
    }
}

/// A value phase one cannot spell out as text. It stays in the expanded
/// line as one reserved character (`DEFERRED_VALUES`) until the walk reads
/// the word it stands in.
#[derive(Debug, Clone)]
pub(super) enum DeferredValue {
    /// An environment variable the supplied environment does not carry. It
    /// is not a proven inventory, so the name stays symbolic rather than
    /// expanding to nothing.
    Variable(String),
    /// `%CD%`, which cmd fills from the working directory the command reads
    /// it in, unless the environment sets CD itself.
    CurrentDirectory,
    /// A batch argument the walk cannot know.
    BatchArgument,
}

/// An environment read and the bytes it supplied in the expanded command line.
pub(super) struct PercentExpansionRead {
    pub(super) bytes: Range<usize>,
    pub(super) effect: u32,
}

/// The private-use characters that stand for deferred values in an expanded
/// line. A source that spells one itself is not read.
const DEFERRED_VALUES: std::ops::RangeInclusive<u32> = 0xE000..=0xF8FF;

impl CmdWalk<'_> {
    /// Phase one of cmd's line reading: expand every `%` reference of
    /// `source` before anything splits it into commands, so a value holding
    /// `&`, `|`, a quote or a redirection is read as cmd reads it. Each
    /// environment variable reference is recorded as an environment read.
    pub(super) fn expand_percent_references(
        &mut self,
        builder: &mut PlanBuilder,
        source: &str,
        inherited_values: &[crate::nest::SourceValueProducer],
    ) -> Result<(String, Vec<crate::nest::SourceValueProducer>), String> {
        if source
            .chars()
            .any(|character| DEFERRED_VALUES.contains(&u32::from(character)))
        {
            return Err("cmd line spells a private-use character the walk reserves".into());
        }
        let mut expanded = String::with_capacity(source.len());
        let mut remapped_values = Vec::new();
        let mut rest = source;
        while let Some((before, after)) = rest.split_once('%') {
            let source_start = source.len() - rest.len();
            let expanded_start = expanded.len();
            expanded.push_str(before);
            remap_source_values(
                inherited_values,
                source_start..source_start + before.len(),
                expanded_start,
                &mut remapped_values,
            );
            let reference = percent_reference(after, self.batch.is_some());
            let read = if let PercentReference::Variable(name) = reference {
                builder.effect(Effect {
                    id: Default::default(),
                    operation: Operation::new("environment.read"),
                    resource: ResourceExpr::Concrete {
                        identity: ResourceIdentity::EnvironmentVariable {
                            name: name.to_string(),
                        },
                    },
                    attributes: Default::default(),
                    modality: Modality::May,
                    request_assurance: RequestAssurance::Exact,
                    realm: effinterp_proto::ExecutionRealm::Host,
                    condition: None,
                    execution: Default::default(),
                    provenance: vec![self.node],
                })
            } else {
                None
            };
            let start = expanded.len();
            match self.reference_value(&reference) {
                Ok(text) => expanded.push_str(&text),
                Err(deferred) => {
                    let marker = DEFERRED_VALUES
                        .start()
                        .checked_add(self.deferred.len() as u32)
                        .filter(|code| DEFERRED_VALUES.contains(code))
                        .and_then(char::from_u32)
                        .ok_or("cmd line holds more unknown values than the walk can mark")?;
                    self.deferred.push(deferred);
                    expanded.push(marker);
                }
            }
            if let Some(effect) = read
                && start < expanded.len()
            {
                self.expansion_reads.push(PercentExpansionRead {
                    bytes: start..expanded.len(),
                    effect,
                });
            }
            rest = &after[reference.consumed(after)..];
        }
        let source_start = source.len() - rest.len();
        let expanded_start = expanded.len();
        expanded.push_str(rest);
        remap_source_values(
            inherited_values,
            source_start..source.len(),
            expanded_start,
            &mut remapped_values,
        );
        remapped_values.sort();
        remapped_values.dedup();
        Ok((expanded, remapped_values))
    }

    /// The environment read that supplied a byte of the expanded line, if any.
    pub(super) fn expansion_read_at(&self, offset: usize) -> Option<u32> {
        let index = self
            .expansion_reads
            .partition_point(|read| read.bytes.end <= offset);
        let read = self.expansion_reads.get(index)?;
        read.bytes.contains(&offset).then_some(read.effect)
    }

    /// The text a reference expands to, or the value it defers.
    fn reference_value(&self, reference: &PercentReference) -> Result<String, DeferredValue> {
        match reference {
            PercentReference::Percent | PercentReference::EscapedPercent => Ok("%".into()),
            PercentReference::Variable(name) => match self.nest.environment_value(name) {
                Some(ResourceExpr::Literal { value }) => Ok(value),
                None if name.eq_ignore_ascii_case("cd") => Err(DeferredValue::CurrentDirectory),
                _ => Err(DeferredValue::Variable(name.to_string())),
            },
            PercentReference::BatchArgument(index) => self
                .batch
                .as_ref()
                .and_then(|batch| batch.argument(*index))
                .ok_or(DeferredValue::BatchArgument),
            PercentReference::UnreadBatchArgument => Err(DeferredValue::BatchArgument),
        }
    }

    /// The word part a reserved character of an expanded line stands for;
    /// None for any other character.
    pub(super) fn deferred_part(&self, character: char) -> Option<CmdWordPart> {
        let index = u32::from(character).checked_sub(*DEFERRED_VALUES.start())?;
        Some(match self.deferred.get(index as usize)? {
            DeferredValue::Variable(name) => CmdWordPart::Env(name.clone()),
            DeferredValue::CurrentDirectory => match &self.cwd {
                Some(cwd) => CmdWordPart::Text(cwd.replace('/', "\\")),
                None => CmdWordPart::Env("CD".into()),
            },
            DeferredValue::BatchArgument => CmdWordPart::Unresolved,
        })
    }

    /// The text a reserved character stands for, where the walk knows it.
    /// The outer None is any other character.
    pub(super) fn deferred_text(&self, character: char) -> Option<Option<String>> {
        Some(match self.deferred_part(character)? {
            CmdWordPart::Text(text) => Some(text),
            CmdWordPart::Env(_) | CmdWordPart::Unresolved => None,
        })
    }
}

/// Translate inherited source ranges across literal portions of cmd's phase-one
/// percent expansion. Bytes consumed as `%NAME%` syntax do not survive as the
/// parent's value; cmd's own environment read owns the replacement range.
fn remap_source_values(
    values: &[crate::nest::SourceValueProducer],
    source: Range<usize>,
    expanded_start: usize,
    remapped: &mut Vec<crate::nest::SourceValueProducer>,
) {
    remapped.extend(values.iter().filter_map(|value| {
        let start = value.bytes.start.max(source.start);
        let end = value.bytes.end.min(source.end);
        (start < end).then(|| crate::nest::SourceValueProducer {
            bytes: expanded_start + start - source.start..expanded_start + end - source.start,
            producer: value.producer.clone(),
        })
    }));
}
