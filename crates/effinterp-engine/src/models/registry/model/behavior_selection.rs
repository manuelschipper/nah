//! Behavior selection for the parsed command form.

use effinterp_model_schema::{BehaviorDeclaration, SubcommandDeclaration};

use super::super::invocation::ParsedInvocation;
use super::DeclarativeCommandModel;

/// Symfony Console allows a case-insensitive prefix for each colon-separated segment.
pub(super) fn subcommand_abbreviates(word: &str, name: &str) -> bool {
    let segments = word.split(':').collect::<Vec<_>>();
    let targets = name.split(':').collect::<Vec<_>>();
    segments.len() == targets.len()
        && segments.iter().zip(&targets).all(|(segment, target)| {
            target
                .to_ascii_lowercase()
                .starts_with(&segment.to_ascii_lowercase())
        })
}

impl DeclarativeCommandModel {
    /// The top-level subcommands a Symfony Console command name abbreviates:
    /// each colon-separated segment a prefix of the subcommand's, ignoring
    /// case as `Application::find` finally does. Empty when the name is a
    /// declared name or the command resolves no abbreviations.
    pub(super) fn abbreviated_subcommands(
        &self,
        parsed: &ParsedInvocation,
    ) -> Vec<&SubcommandDeclaration> {
        if !self.declaration.command_segment_abbreviation {
            return Vec::new();
        }
        let declared = |word: &str| {
            self.declaration
                .subcommands
                .iter()
                .any(|subcommand| subcommand.names.iter().any(|name| name == word))
        };
        self.declaration
            .subcommands
            .iter()
            .filter(|subcommand| {
                parsed
                    .operands
                    .get(subcommand.index)
                    .and_then(|(_, word)| word.as_literal())
                    .is_some_and(|word| {
                        !declared(word)
                            && subcommand
                                .names
                                .iter()
                                .any(|name| subcommand_abbreviates(word, name))
                    })
            })
            .collect()
    }

    /// The subcommand chain consumes a matched operand at each level before testing its children.
    pub(super) fn subcommand_chain<'a>(
        &'a self,
        parsed: &ParsedInvocation,
    ) -> Vec<(usize, &'a SubcommandDeclaration, ParsedInvocation)> {
        let mut chain = Vec::new();
        let mut nested = parsed.clone();
        let mut subcommands = self.declaration.subcommands.as_slice();
        loop {
            let matched = subcommands
                .iter()
                .enumerate()
                .find_map(|(index, subcommand)| {
                    let (_, word) = nested.operands.get(subcommand.index)?;
                    if !word
                        .as_literal()
                        .is_some_and(|literal| subcommand.names.iter().any(|name| name == literal))
                    {
                        return None;
                    }
                    let mut next = nested.clone();
                    next.operands.remove(subcommand.index);
                    next.matches_allowed_literals(&subcommand.behavior)
                        .then_some((index, subcommand, next))
                });
            let Some((index, subcommand, next)) = matched else {
                break;
            };
            nested = next;
            chain.push((index, subcommand, nested.clone()));
            subcommands = &subcommand.subcommands;
        }
        chain
    }

    /// Behavior selection keeps root, mode, and subcommand order and trims shared child argv tails.
    pub(in crate::models::registry) fn behaviors<'a>(
        &'a self,
        parsed: &ParsedInvocation,
    ) -> Vec<(&'a BehaviorDeclaration, ParsedInvocation, bool)> {
        let chain = self
            .subcommand_chain(parsed)
            .into_iter()
            .map(|(_, subcommand, parsed)| (&subcommand.behavior, parsed))
            .collect::<Vec<_>>();
        // An abbreviation may name any of the subcommands it prefixes, each
        // read with its own conditions.
        let abbreviated = if chain.is_empty() {
            self.abbreviated_subcommands(parsed)
                .into_iter()
                .map(|subcommand| {
                    let mut next = parsed.clone();
                    next.operands.remove(subcommand.index);
                    (&subcommand.behavior, next)
                })
                .filter(|(behavior, next)| next.matches_allowed_literals(behavior))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let mut parsed = parsed.clone();
        parsed.subcommand_matched = !chain.is_empty() || !abbreviated.is_empty();
        let mut active = Vec::new();
        if parsed.matches_allowed_literals(&self.declaration.behavior) {
            active.push((
                &self.declaration.behavior,
                parsed.for_behavior(&self.declaration.behavior),
                parsed.subcommand_matched,
            ));
        }
        for mode in &self.declaration.modes {
            let mode_parsed = parsed.for_behavior(&mode.behavior);
            let mut condition = mode.when.clone();
            let unknown_flags_present = condition.unknown_flags_present.take();
            if (!mode.without_subcommand || chain.is_empty())
                && parsed.matches_rule_condition(&condition)
                && unknown_flags_present
                    .is_none_or(|expected| expected != mode_parsed.unknown_flags.is_empty())
                && parsed.matches_allowed_literals(&mode.behavior)
            {
                active.push((&mode.behavior, mode_parsed, false));
            }
        }
        for (behavior, parsed) in abbreviated {
            active.push((behavior, parsed.for_behavior(behavior), false));
        }
        let chain_len = chain.len();
        for (index, (behavior, parsed)) in chain.into_iter().enumerate() {
            active.push((
                behavior,
                parsed.for_behavior(behavior),
                index + 1 < chain_len,
            ));
        }
        let tail_start = active
            .iter()
            .flat_map(|(behavior, parsed, _)| {
                behavior
                    .invocations
                    .iter()
                    .filter_map(|invocation| invocation.argv_tail.as_ref())
                    .filter_map(|name| parsed.captures.get(name))
                    .filter_map(|values| values.first())
                    .map(|(index, _)| *index)
            })
            .min();
        if let Some(start) = tail_start {
            for (_, parsed, _) in &mut active {
                parsed.trim_tail(start);
            }
        }
        active
    }
}
