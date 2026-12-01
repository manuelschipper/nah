//! Selection of invocation arguments as declarative effect sources.

use effinterp_model_schema::{EffectSourceDeclaration, OperandSelection};

use crate::word::{Word, WordPart};

use super::ParsedInvocation;

impl ParsedInvocation {
    /// Effect sources retain the argv indices used for provenance and transfer pairing.
    pub(in crate::models::registry) fn select_effect_sources(
        &self,
        source: &EffectSourceDeclaration,
    ) -> Vec<(u32, Word)> {
        match source {
            EffectSourceDeclaration::FlagValues { flags } => self.values(flags),
            EffectSourceDeclaration::FlagFileFields { flags } => self
                .values(flags)
                .into_iter()
                .filter_map(|(index, word)| {
                    let (_, value) = word.split_assignment()?;
                    let path = value.literal_prefix().strip_prefix('@')?;
                    if matches!(value.as_literal(), Some("@" | "@-")) {
                        return None;
                    }
                    let mut parts = value.parts[1..].to_vec();
                    if !path.is_empty() {
                        parts.insert(0, WordPart::Literal(path.into()));
                    }
                    Some((index, Word::new(parts)))
                })
                .collect(),
            EffectSourceDeclaration::FlagRequirementPaths {
                flags,
                strip_extras,
            } => self
                .values(flags)
                .into_iter()
                .filter_map(|(index, mut word)| {
                    if !strip_extras {
                        return Some((index, word));
                    }
                    let tail = match word.parts.last() {
                        Some(WordPart::Literal(text) | WordPart::Glob(text)) => text,
                        _ => return Some((index, word)),
                    };
                    let Some(start) = tail.rfind('[').filter(|_| tail.ends_with(']')) else {
                        return Some((index, word));
                    };
                    let path = tail[..start].to_string();
                    word.parts.pop();
                    if !path.is_empty() {
                        word.parts.push(WordPart::Literal(path));
                    }
                    (!word.parts.is_empty()).then_some((index, word))
                })
                .collect(),
            EffectSourceDeclaration::Positional { name } => {
                self.captures.get(name).cloned().unwrap_or_default()
            }
            EffectSourceDeclaration::Argument { index } => self
                .argv
                .get(*index as usize)
                .cloned()
                .map(|word| vec![(*index, word)])
                .unwrap_or_default(),
            EffectSourceDeclaration::Operands { selection } => match selection {
                OperandSelection::All => self.operands.clone(),
                OperandSelection::AllButLast => self
                    .operands
                    .get(..self.operands.len().saturating_sub(1))
                    .unwrap_or_default()
                    .to_vec(),
                OperandSelection::LastIfMultiple if self.operands.len() >= 2 => {
                    vec![self.operands.last().unwrap().clone()]
                }
                OperandSelection::Single if self.operands.len() == 1 => self.operands.clone(),
                OperandSelection::LastIfMultiple | OperandSelection::Single => Vec::new(),
            },
        }
    }
}
