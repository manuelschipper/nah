//! Parse and query the arguments of a declarative command invocation.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_model_schema::BehaviorDeclaration;
use effinterp_proto::ResourceExpr;

use crate::models::args::{FlagSpec, LongOptions, scan_with_long_options, scan_with_named_values};
use crate::models::artifact::{NpmSetting, npx_options};
use crate::word::Word;

mod effect_attributes;
mod effect_sources;
mod environment;
mod flag_value_assignments;
pub(super) mod invocation_provenance;
mod literal_shapes;
pub(super) mod resource_evaluation;
mod rule_conditions;
mod value_evaluation;

#[derive(Clone)]
pub(super) struct ParsedFlag {
    pub(super) name: String,
    pub(super) enabled: bool,
    pub(super) takes_value: bool,
    pub(super) value: Option<Word>,
    pub(super) index: u32,
    pub(super) value_index: Option<u32>,
}

#[derive(Clone)]
pub(super) struct ParsedInvocation {
    pub(super) dashdash: Option<u32>,
    pub(super) argv_tail: Option<String>,
    pub(super) argv: Vec<Word>,
    pub(super) flags: Vec<ParsedFlag>,
    pub(super) operands: Vec<(u32, Word)>,
    pub(super) unknown_flags: Vec<(u32, String)>,
    pub(super) captures: BTreeMap<String, Vec<(u32, Word)>>,
    pub(super) permissive: bool,
    pub(super) value_indices: bool,
    pub(super) subcommand_matched: bool,
    pub(super) environment: BTreeMap<String, Option<ResourceExpr>>,
    pub(super) environment_unsets: BTreeSet<String>,
    pub(super) host_environment: Option<BTreeMap<String, String>>,
    /// Single-valued options of a Go flag parser, which keeps only an
    /// option's last value when it repeats.
    pub(super) last_value_flags: BTreeSet<String>,
}

impl ParsedInvocation {
    fn new(argv: &[Word], value_indices: bool) -> Self {
        Self {
            dashdash: None,
            argv_tail: None,
            argv: argv.to_vec(),
            flags: Vec::new(),
            operands: Vec::new(),
            unknown_flags: Vec::new(),
            captures: BTreeMap::new(),
            permissive: false,
            value_indices,
            subcommand_matched: false,
            environment: BTreeMap::new(),
            environment_unsets: BTreeSet::new(),
            host_environment: None,
            last_value_flags: BTreeSet::new(),
        }
    }

    /// Project the shared npm parser's selected options into npx's
    /// declarative package and call behaviors.
    pub(super) fn npx(argv: &[Word]) -> Self {
        let options = npx_options(argv);
        let mut parsed = Self::new(argv, false);
        let mut valued = |name: &str, index, value_index, value: &Word| {
            parsed.flags.push(ParsedFlag {
                name: name.into(),
                enabled: true,
                takes_value: true,
                value: Some(value.clone()),
                index: index as u32,
                value_index: Some(value_index as u32),
            });
        };
        for (index, value_index, package) in &options.packages {
            valued("--package", *index, *value_index, package);
        }
        if let Some((index, value_index, call)) = &options.call {
            valued("--call", *index, *value_index, call);
        }
        if let Some((index, value_index)) = options.registry_position
            && let Some(value) = options.value("registry")
        {
            valued("--registry", index, value_index, value);
        }
        if let Some(&index) = options.boolean_positions.get("offline")
            && options.setting("offline") == NpmSetting::Proven
        {
            parsed.flags.push(ParsedFlag {
                name: "--offline".into(),
                enabled: true,
                takes_value: false,
                value: None,
                index: index as u32,
                value_index: None,
            });
        }
        parsed.dashdash = options.separator.map(|index| index as u32);
        parsed.operands = options
            .operands
            .into_iter()
            .map(|index| (index as u32, argv[index].clone()))
            .collect();
        parsed.unknown_flags = options
            .unresolved_flags
            .into_iter()
            .map(|(index, name)| (index as u32, name))
            .collect();
        parsed
    }

    pub(super) fn matches_allowed_literals(&self, behavior: &BehaviorDeclaration) -> bool {
        behavior.positionals.iter().all(|positional| {
            positional.allowed_literals.is_empty()
                || self.has_value(&positional.unless_value_flags)
                || self
                    .operands
                    .get(positional.index)
                    .and_then(|(_, word)| word.as_literal())
                    .is_some_and(|literal| {
                        positional
                            .allowed_literals
                            .iter()
                            .any(|allowed| allowed == literal)
                    })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn strict(
        argv: &[Word],
        value_flags: &[&str],
        known_flags: &[&str],
        case_insensitive_flags: bool,
        value_indices: bool,
        named_value_flags: &[String],
        long_option_abbreviation: bool,
        go_flag_syntax: bool,
        prefix_table: Option<LongOptions<'_>>,
    ) -> Self {
        let spec = FlagSpec {
            allow_abbreviation: long_option_abbreviation,
            value_flags,
            known_flags,
        };
        let scanned = if let Some(prefix_table) = prefix_table {
            scan_with_long_options(argv, &spec, value_indices, prefix_table)
        } else {
            scan_with_named_values(
                argv,
                &spec,
                case_insensitive_flags,
                value_indices,
                named_value_flags,
                go_flag_syntax,
            )
        };
        Self {
            dashdash: scanned.dashdash,
            flags: scanned
                .flags
                .into_iter()
                .map(|flag| ParsedFlag {
                    name: flag.name.to_string(),
                    enabled: true,
                    takes_value: value_flags.contains(&flag.name),
                    value: flag.value,
                    index: flag.index,
                    value_index: flag.value_index,
                })
                .collect(),
            operands: scanned
                .operands
                .into_iter()
                .map(|(index, word)| (index, word.clone()))
                .collect(),
            unknown_flags: scanned.unknown_flags,
            ..Self::new(argv, value_indices)
        }
    }

    pub(super) fn permissive(argv: &[Word], value_indices: bool) -> Self {
        let mut flags = Vec::new();
        let mut operands = Vec::new();
        let mut flags_done = false;
        let mut dashdash = None;
        for (index, word) in argv.iter().enumerate().skip(1) {
            match word.as_literal() {
                Some("--") if !flags_done => {
                    flags_done = true;
                    dashdash = Some(index as u32);
                }
                Some(text) if !flags_done && text.starts_with('-') && text.len() > 1 => {
                    flags.push(ParsedFlag {
                        name: text.to_string(),
                        enabled: true,
                        takes_value: false,
                        value: None,
                        index: index as u32,
                        value_index: None,
                    });
                }
                _ => operands.push((index as u32, word.clone())),
            }
        }
        Self {
            dashdash,
            flags,
            operands,
            permissive: true,
            ..Self::new(argv, value_indices)
        }
    }

    pub(super) fn for_behavior(&self, behavior: &BehaviorDeclaration) -> Self {
        let mut parsed = self.clone();
        parsed.argv_tail = behavior
            .invocations
            .iter()
            .find_map(|invocation| invocation.argv_tail.clone());
        let mut positionals = behavior.positionals.clone();
        positionals.sort_by_key(|item| std::cmp::Reverse(item.index));
        for positional in positionals {
            if let Some(dashed) = &positional.dashed_operand
                && let Some(index) = parsed.unknown_flags.iter().position(|(_, name)| {
                    let body = name.strip_prefix('-').unwrap_or(name);
                    !body.is_empty()
                        && body
                            .chars()
                            .all(|character| dashed.allowed_chars.contains(character))
                })
            {
                let (index, value) = parsed.unknown_flags.remove(index);
                parsed
                    .captures
                    .insert(positional.name, vec![(index, Word::literal(value))]);
                continue;
            }
            if parsed.has_value(&positional.unless_value_flags) {
                continue;
            }
            if positional.variadic {
                let values = if positional.index < parsed.operands.len() {
                    parsed.operands.split_off(positional.index)
                } else {
                    Vec::new()
                };
                if !values.is_empty() {
                    parsed.captures.insert(positional.name, values);
                }
            } else if positional.index < parsed.operands.len() {
                let value = parsed.operands.remove(positional.index);
                parsed.captures.insert(positional.name, vec![value]);
            }
        }
        let nested_start = behavior
            .invocations
            .iter()
            .filter_map(|invocation| invocation.argv_tail.as_ref())
            .filter_map(|name| parsed.captures.get(name))
            .filter_map(|values| values.first())
            .map(|(index, _)| *index)
            .min();
        if let Some(start) = nested_start {
            parsed.trim_tail(start);
        }
        parsed
    }

    pub(super) fn trim_tail(&mut self, start: u32) {
        self.flags.retain(|flag| flag.index < start);
        self.operands.retain(|(index, _)| *index < start);
        self.unknown_flags.retain(|(index, _)| *index < start);
    }

    pub(super) fn has(&self, names: &[String]) -> bool {
        self.flags
            .iter()
            .any(|flag| flag.enabled && self.flag_matches(flag, names))
    }

    fn flag_matches(&self, flag: &ParsedFlag, names: &[String]) -> bool {
        names.iter().any(|name| {
            if self.permissive && !flag.name.starts_with("--") && !name.starts_with("--") {
                name.chars()
                    .nth(1)
                    .is_some_and(|short| flag.name[1..].contains(short))
            } else {
                flag.name == *name
            }
        })
    }

    pub(super) fn has_value(&self, names: &[String]) -> bool {
        self.flags
            .iter()
            .any(|flag| names.contains(&flag.name) && flag.value.is_some())
    }

    pub(super) fn values(&self, names: &[String]) -> Vec<(u32, Word)> {
        self.flags
            .iter()
            .filter(|flag| names.contains(&flag.name))
            .filter_map(|flag| {
                let value = flag.value.clone()?;
                let index = if self.value_indices {
                    flag.value_index?
                } else {
                    flag.index
                };
                Some((index, value))
            })
            .collect()
    }

    pub(super) fn value(&self, names: &[String]) -> Option<&Word> {
        self.flags
            .iter()
            .rev()
            .find(|flag| names.contains(&flag.name) && flag.value.is_some())
            .and_then(|flag| flag.value.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use crate::models::CommandModel;
    use crate::models::registry::compile::builtin_registry;
    use crate::word::Word;

    #[test]
    fn dashed_positionals_are_removed_from_unknown_flags() {
        let registry = builtin_registry();
        let model = registry
            .command_models
            .iter()
            .find(|model| model.command_names().contains(&"chmod"))
            .unwrap();
        let words = ["chmod", "-w", "file"].map(Word::literal);
        let parsed = model.parsed(&words, false);
        let (_, parsed, _) = model.behaviors(&parsed).remove(0);
        assert!(parsed.unknown_flags.is_empty());
        assert_eq!(parsed.captures["spec"][0].1.as_literal(), Some("-w"));
    }
}
