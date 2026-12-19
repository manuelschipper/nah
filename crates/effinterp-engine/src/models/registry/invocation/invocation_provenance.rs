//! Argv indices and environment names that declarative effects and invocations cite.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_model_schema::{AttributeDeclaration, ResourceDeclaration, ValueDeclaration};

use super::ParsedInvocation;
use super::resource_evaluation::resource_declaration_values;

impl ParsedInvocation {
    /// Value source indices omit the current operand when tracing a declaration for a nested invocation.
    pub(in crate::models::registry) fn value_source_indices(
        &self,
        declaration: &ValueDeclaration,
    ) -> Vec<usize> {
        self.value_source_indices_with_current(declaration, None)
    }

    fn value_source_indices_with_current(
        &self,
        declaration: &ValueDeclaration,
        current: Option<usize>,
    ) -> Vec<usize> {
        match declaration {
            ValueDeclaration::Current => current.into_iter().collect(),
            ValueDeclaration::LastOperand => self
                .operands
                .last()
                .map(|(index, _)| vec![*index as usize])
                .unwrap_or_default(),
            ValueDeclaration::Argument { index } => vec![*index as usize],
            ValueDeclaration::Positional { name } => self
                .captures
                .get(name)
                .and_then(|values| values.first())
                .map(|(index, _)| vec![*index as usize])
                .unwrap_or_default(),
            ValueDeclaration::FlagValue { flags } => self
                .flags
                .iter()
                .rev()
                .find(|flag| flags.contains(&flag.name) && flag.value.is_some())
                .and_then(|flag| flag.value_index)
                .map(|index| vec![index as usize])
                .unwrap_or_default(),
            ValueDeclaration::Basename { value }
            | ValueDeclaration::Dirname { value }
            | ValueDeclaration::TemporaryName { value }
            | ValueDeclaration::FileStem { value }
            | ValueDeclaration::BeforeDelimiter { value, .. }
            | ValueDeclaration::GlobParent { value }
            | ValueDeclaration::Stem { value }
            | ValueDeclaration::UrlComponent { value, .. }
            | ValueDeclaration::Property { base: value, .. } => {
                self.value_source_indices_with_current(value, current)
            }
            ValueDeclaration::RepositoryHost { value, default } => {
                if self.evaluate_value_word(value, None).is_some() {
                    self.value_source_indices_with_current(value, current)
                } else {
                    self.value_source_indices_with_current(default, current)
                }
            }
            ValueDeclaration::EnvironmentOr { default, .. } => {
                self.value_source_indices_with_current(default, current)
            }
            ValueDeclaration::Join { parts, .. } => parts
                .iter()
                .flat_map(|part| self.value_source_indices_with_current(part, current))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            ValueDeclaration::Literal { .. }
            | ValueDeclaration::EnvOrDefault { .. }
            | ValueDeclaration::Cwd
            | ValueDeclaration::Environment { .. }
            | ValueDeclaration::EnvironmentDefault { .. } => Vec::new(),
        }
    }

    /// Resource provenance deduplicates argv indices across the values of a declaration.
    pub(in crate::models::registry) fn resource_source_indices(
        &self,
        declaration: &ResourceDeclaration,
        current: usize,
    ) -> Vec<usize> {
        resource_declaration_values(declaration)
            .into_iter()
            .flat_map(|value| self.value_source_indices_with_current(value, Some(current)))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Flag attributes cite the flag position. Value attributes trace the value expression.
    pub(in crate::models::registry) fn attribute_source_indices(
        &self,
        declarations: &BTreeMap<String, AttributeDeclaration>,
        current: usize,
    ) -> Vec<usize> {
        declarations
            .values()
            .flat_map(|declaration| match declaration {
                AttributeDeclaration::Value { value } => {
                    self.value_source_indices_with_current(value, Some(current))
                }
                AttributeDeclaration::FlagPresent { flags }
                | AttributeDeclaration::FlagEnabled { flags }
                | AttributeDeclaration::FlagValues { flags } => self
                    .flags
                    .iter()
                    .filter(|flag| self.flag_matches(flag, flags))
                    .map(|flag| flag.index as usize)
                    .collect(),
                AttributeDeclaration::PositionalLiterals { name } => self
                    .positional_literals(name)
                    .map(|(index, _)| index as usize)
                    .collect(),
                AttributeDeclaration::ConstantBool { .. }
                | AttributeDeclaration::ConstantInt { .. }
                | AttributeDeclaration::ConstantString { .. }
                | AttributeDeclaration::FlagAbsent { .. } => Vec::new(),
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

/// Environment names a value attaches as execution-local environment
/// provenance on the effects it resolves. It selects `EnvOrDefault` and
/// `EnvironmentOr` names through the wrappers below and excludes
/// `Environment` and `EnvironmentDefault`, so it is not a complete inventory
/// of the environment a value depends on.
pub(in crate::models::registry) fn value_environment_provenance_names(
    value: &ValueDeclaration,
) -> Vec<&str> {
    match value {
        ValueDeclaration::EnvOrDefault { name, .. } => vec![name],
        ValueDeclaration::Basename { value }
        | ValueDeclaration::Dirname { value }
        | ValueDeclaration::TemporaryName { value }
        | ValueDeclaration::FileStem { value }
        | ValueDeclaration::BeforeDelimiter { value, .. }
        | ValueDeclaration::GlobParent { value }
        | ValueDeclaration::Stem { value }
        | ValueDeclaration::UrlComponent { value, .. }
        | ValueDeclaration::Property { base: value, .. } => {
            value_environment_provenance_names(value)
        }
        ValueDeclaration::Join { parts, .. } => parts
            .iter()
            .flat_map(value_environment_provenance_names)
            .collect(),
        ValueDeclaration::RepositoryHost { value, default } => {
            value_environment_provenance_names(value)
                .into_iter()
                .chain(value_environment_provenance_names(default))
                .collect()
        }
        ValueDeclaration::EnvironmentOr { name, default } => std::iter::once(name.as_str())
            .chain(value_environment_provenance_names(default))
            .collect(),
        _ => vec![],
    }
}
