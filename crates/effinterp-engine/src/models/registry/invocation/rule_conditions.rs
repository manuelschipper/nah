//! Rule conditions shared by declarative modes, effects, bindings and nested invocations.

use std::collections::BTreeSet;

use effinterp_model_schema::{
    ApiRouteConditionDeclaration, EffectSourceDeclaration, LiteralShapeDeclaration,
    RuleConditionDeclaration,
};

use crate::word::{Word, WordPart};

use super::super::routes::api_route_matches;
use super::literal_shapes::literal_has_shape;
use super::{ParsedFlag, ParsedInvocation};

impl ParsedInvocation {
    /// All declared tests must hold. An undecided environment gate fails either expected result.
    pub(in crate::models::registry) fn matches_rule_condition(
        &self,
        condition: &RuleConditionDeclaration,
    ) -> bool {
        let operand_count =
            self.operands.len() + self.captures.values().map(Vec::len).sum::<usize>();
        condition
            .subcommand_matched
            .is_none_or(|expected| expected == self.subcommand_matched)
            // An option the model does not know may select a rule written for
            // such argv, but it never removes what the known words state.
            && (condition.unknown_flags_present != Some(true) || !self.unknown_flags.is_empty())
            && condition.flag_occurrence.as_ref().is_none_or(|condition| {
                let occurrences = self
                    .flags
                    .iter()
                    .filter(|flag| self.flag_matches(flag, &condition.flags))
                    .count();
                condition.present == (occurrences != 0)
                    && condition
                        .max_occurrences
                        .is_none_or(|maximum| occurrences <= maximum)
            })
            && condition.arguments_literal.is_none_or(|expected| {
                expected
                    == self
                        .argv
                        .iter()
                        .skip(1)
                        .all(|word| word.as_literal().is_some())
            })
            && condition
                .api_route
                .as_ref()
                .is_none_or(|condition| condition.matches == self.api_route_matches(condition))
            && condition.literal_values.iter().all(|literal| {
                let mut values = self.select_effect_sources(&literal.source);
                // A mode option is set, not accumulated: `install -m` and its
                // kin apply the last mode given, whichever alias spelled it,
                // so every check of an option a mode check reads sees that.
                let mode_option = |flags: &Vec<String>| {
                    condition.literal_values.iter().any(|other| {
                        matches!(
                            (&other.source, &other.shape),
                            (
                                EffectSourceDeclaration::FlagValues { flags: mode },
                                LiteralShapeDeclaration::PermissionMode { .. },
                            ) if mode == flags
                        )
                    })
                };
                if let EffectSourceDeclaration::FlagValues { flags } = &literal.source
                    && (flags
                        .iter()
                        .all(|flag| self.last_value_flags.contains(flag))
                        || mode_option(flags))
                {
                    values = values.pop().into_iter().collect();
                }
                let matches = if values.is_empty() {
                    literal.allow_missing
                } else {
                    values.iter().all(|(_, word)| {
                        word.as_literal()
                            .is_some_and(|value| literal_has_shape(value, &literal.shape))
                    })
                };
                literal.matches == matches
            })
            && condition.value_multiplicity.iter().all(|condition| {
                // A symbolic value is not counted: it cannot establish that the
                // limit was passed.
                let matching = self
                    .select_effect_sources(&condition.source)
                    .iter()
                    .filter(|(_, word)| {
                        word.as_literal()
                            .is_some_and(|value| literal_has_shape(value, &condition.shape))
                    })
                    .count();
                condition.matches == (matching <= condition.max_matching)
            })
            && condition.flag_value_assignments.iter().all(|condition| {
                let assignments_match = self.flag_value_assignments_render(
                    &condition.flags,
                    &condition.raw_flags,
                    condition.values,
                    condition.empty_array_fields,
                );
                condition.matches == assignments_match
            })
            && condition.flag_value_keys_unique.iter().all(|condition| {
                let mut keys = BTreeSet::new();
                let unique = self.values(&condition.flags).iter().all(|(_, word)| {
                    word.as_literal()
                        .and_then(|field| field.split_once('='))
                        .is_some_and(|(key, _)| !key.is_empty() && keys.insert(key))
                });
                condition.matches == unique
            })
            && condition.raw_mutually_exclusive.iter().all(|exclusive| {
                let compatible = exclusive
                    .flags
                    .iter()
                    .filter(|name| {
                        self.flags
                            .iter()
                            .any(|flag| self.flag_matches(flag, std::slice::from_ref(*name)))
                    })
                    .count()
                    <= 1;
                exclusive.matches == compatible
            })
            && condition
                .effective_mutually_exclusive
                .iter()
                .all(|exclusive| {
                    let compatible = exclusive
                        .options
                        .iter()
                        .filter(|aliases| {
                            let set = |flag: &&ParsedFlag| {
                                flag.enabled
                                    && flag
                                        .value
                                        .as_ref()
                                        .is_none_or(|value| value.as_literal() != Some(""))
                            };
                            let mut occurrences = self
                                .flags
                                .iter()
                                .filter(|flag| self.flag_matches(flag, aliases));
                            if aliases
                                .iter()
                                .all(|alias| self.last_value_flags.contains(alias))
                            {
                                occurrences.next_back().as_ref().is_some_and(set)
                            } else {
                                occurrences.any(|flag| set(&flag))
                            }
                        })
                        .count()
                        <= 1;
                    exclusive.matches == compatible
                })
            && condition.tail_has_options.as_ref().is_none_or(|condition| {
                let start = self
                    .argv_tail
                    .as_ref()
                    .and_then(|name| self.captures.get(name))
                    .and_then(|words| words.first())
                    .map(|(index, _)| *index as usize);
                let present = if self
                    .dashdash
                    .is_some_and(|separator| start.is_none_or(|start| (separator as usize) < start))
                {
                    false
                } else if let Some(start) = start {
                    // Preserve options omitted by scanning: the nested command owns its raw tail.
                    let tail = &self.argv[start..];
                    let options = tail
                        .iter()
                        .skip(1)
                        .filter(|word| word.render_raw().starts_with('-'))
                        .collect::<Vec<_>>();
                    let excepted = condition.except.iter().any(|exception| {
                        tail[0].as_literal() == Some(exception.head.as_str())
                            && options.iter().all(|word| {
                                word.as_literal()
                                    .and_then(|word| word.strip_prefix('-'))
                                    .is_some_and(|flags| {
                                        !flags.is_empty()
                                            && flags
                                                .chars()
                                                .all(|flag| exception.allowed_chars.contains(flag))
                                    })
                            })
                    });
                    !options.is_empty() && !excepted
                } else {
                    true
                };
                condition.present == present
            })
            && condition.flag_value_equals.iter().all(|condition| {
                self.value(&condition.flags).and_then(Word::as_literal)
                    == Some(condition.value.as_str())
            })
            && condition.flag_value_symbolic.iter().all(|name| {
                self.value(std::slice::from_ref(name))
                    .is_some_and(|word| word.as_literal().is_none())
            })
            && (condition.flag_file_fields_unresolved.is_empty()
                || self
                    .values(&condition.flag_file_fields_unresolved)
                    .iter()
                    .any(|(_, word)| {
                        word.split_assignment().is_none_or(|(_, value)| {
                            value
                                .as_literal()
                                .is_none_or(|literal| matches!(literal, "@" | "@-"))
                        })
                    }))
            && condition
                .flag_all_present
                .iter()
                .all(|flag| self.has(std::slice::from_ref(flag)))
            && (condition.flag_present.is_empty() || self.has(&condition.flag_present))
            && (condition.flag_absent.is_empty() || !self.has(&condition.flag_absent))
            && (condition.flag_value_present.is_empty()
                || self.has_value(&condition.flag_value_present))
            && (condition.flag_value_absent.is_empty()
                || !self.has_value(&condition.flag_value_absent))
            && condition.flag_value_in.iter().all(|value_condition| {
                self.value(&value_condition.flags)
                    .and_then(Word::as_literal)
                    .is_some_and(|value| {
                        value_condition
                            .allowed_literals
                            .iter()
                            .any(|item| item == value)
                    })
            })
            && condition
                .environment_supplied
                .is_none_or(|expected| expected == self.host_environment.is_some())
            && condition
                .environment_gates
                .iter()
                .all(|gate| self.environment_gate(gate) == Some(gate.matches))
            && condition
                .min_operands
                .is_none_or(|minimum| operand_count >= minimum)
            && condition
                .max_operands
                .is_none_or(|maximum| operand_count <= maximum)
            && condition
                .multiple_operands_before_last
                .is_none_or(|expected| self.multiple_operands_before_last() == expected)
            && condition.flag_value_may_be_stdio.iter().all(|name| {
                self.values(std::slice::from_ref(name))
                    .iter()
                    .any(|(_, word)| word.as_literal().is_none_or(|literal| literal == "-"))
            })
            && condition.positional_may_be_stdio.iter().all(|name| {
                self.captures.get(name).is_none_or(|words| {
                    words
                        .iter()
                        .any(|(_, word)| word.as_literal().is_none_or(|literal| literal == "-"))
                })
            })
            && (!condition.reads_stdin || self.reads_stdin())
    }

    fn api_route_matches(&self, condition: &ApiRouteConditionDeclaration) -> bool {
        let Some(EffectSourceDeclaration::Positional { name }) = Some(&condition.source) else {
            return false;
        };
        let Some((_, word)) = self.captures.get(name).and_then(|values| values.first()) else {
            return false;
        };
        let Some(route) = word.as_literal() else {
            return false;
        };
        api_route_matches(route, &condition.shapes)
    }

    fn reads_stdin(&self) -> bool {
        self.operands.is_empty()
            || self
                .operands
                .iter()
                .any(|(_, word)| word.as_literal() == Some("-"))
    }

    /// Whether the operands before the final one amount to more than one
    /// operand. A glob counts as more than one: the shell hands the command
    /// one operand per matched member, so a glob source cannot be the single
    /// source of a two-operand form.
    fn multiple_operands_before_last(&self) -> bool {
        let leading = self
            .operands
            .get(..self.operands.len().saturating_sub(1))
            .unwrap_or_default();
        leading.len() > 1
            || leading.iter().any(|(_, word)| {
                word.parts
                    .iter()
                    .any(|part| matches!(part, WordPart::Glob(_)))
            })
    }
}
