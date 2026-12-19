//! Declarative effect attributes from flags, values and constants.

use std::collections::BTreeMap;

use effinterp_model_schema::{AttributeDeclaration, ValueDeclaration};
use effinterp_proto::AttrValue;

use crate::word::Word;

use super::ParsedInvocation;

impl ParsedInvocation {
    /// A flag-values attribute is the string `"unknown"` if any selected value is symbolic.
    pub(in crate::models::registry) fn evaluate_effect_attributes(
        &self,
        declarations: &BTreeMap<String, AttributeDeclaration>,
        current: &Word,
    ) -> BTreeMap<String, AttrValue> {
        let mut attributes = BTreeMap::new();
        for (name, declaration) in declarations {
            let value = match declaration {
                AttributeDeclaration::ConstantBool { value } => Some(AttrValue::Bool(*value)),
                AttributeDeclaration::ConstantInt { value } => Some(AttrValue::Int(*value)),
                AttributeDeclaration::ConstantString { value } => {
                    Some(AttrValue::String(value.clone()))
                }
                AttributeDeclaration::FlagPresent { flags } if self.has(flags) => {
                    Some(AttrValue::Bool(true))
                }
                AttributeDeclaration::FlagEnabled { flags } => {
                    Some(AttrValue::Bool(self.has(flags)))
                }
                AttributeDeclaration::FlagAbsent { flags } if !self.has(flags) => {
                    Some(AttrValue::Bool(true))
                }
                AttributeDeclaration::Value {
                    value: ValueDeclaration::Basename { value },
                } if name == "action"
                    && matches!(value.as_ref(), ValueDeclaration::Argument { index: 0 }) =>
                {
                    self.literal_value(value, Some(current)).map(|program| {
                        AttrValue::String(
                            crate::models::utility_base(crate::models::args::basename(&program))
                                .to_owned(),
                        )
                    })
                }
                AttributeDeclaration::Value { value } => self
                    .literal_value(value, Some(current))
                    .map(AttrValue::String),
                AttributeDeclaration::FlagValues { flags } => {
                    let values = self
                        .flags
                        .iter()
                        .filter(|flag| self.flag_matches(flag, flags))
                        .filter_map(|flag| flag.value.as_ref())
                        .map(|value| {
                            value
                                .as_literal()
                                .map(|text| AttrValue::String(text.into()))
                        })
                        .collect::<Option<Vec<_>>>();
                    match values {
                        Some(values) if values.is_empty() => None,
                        Some(values) => Some(AttrValue::List(values)),
                        None => Some(AttrValue::String("unknown".into())),
                    }
                }
                AttributeDeclaration::PositionalLiterals { name } => {
                    let values = self
                        .positional_literals(name)
                        .map(|(_, value)| AttrValue::String(value.into()))
                        .collect::<Vec<_>>();
                    (!values.is_empty()).then_some(AttrValue::List(values))
                }
                AttributeDeclaration::FlagPresent { .. }
                | AttributeDeclaration::FlagAbsent { .. } => None,
            };
            if let Some(value) = value {
                attributes.insert(name.clone(), value);
            }
        }
        attributes
    }

    pub(super) fn positional_literals(&self, name: &str) -> impl Iterator<Item = (u32, &str)> {
        self.captures
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|(index, word)| {
                let literal = word.as_literal()?;
                let may_be_option_value = self
                    .unknown_flags
                    .iter()
                    .any(|(unknown, flag)| unknown + 1 == *index && !flag.contains('='))
                    && self.dashdash.is_none_or(|separator| *index < separator);
                (!may_be_option_value && !literal.is_empty()).then_some((*index, literal))
            })
    }
}
