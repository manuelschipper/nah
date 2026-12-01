//! Locale selection for text comparisons and character classes. The fact
//! records configuration, not the result of matching characters in that locale.

use crate::builder::PlanBuilder;
use crate::models::{InvocationCtx, common::arg_node};
use crate::nest::Nest;
use effinterp_proto::{
    Effect, LocaleVariable, Modality, Operation, ProvenanceKind, ProvenanceRef, RequestAssurance,
    ResourceExpr, ResourceIdentity,
};

/// Locale categories used by the operation, not by its surrounding process.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocaleCategory {
    CharacterType,
    Collation,
}

impl LocaleCategory {
    /// Label the specific locale category involved in a bracket expression.
    pub(crate) fn bracket_match_kind(self) -> &'static str {
        match self {
            Self::CharacterType => "character_class",
            Self::Collation => "bracket_range",
        }
    }

    /// Variables in selection-precedence order.
    fn variables(self) -> [LocaleVariable; 3] {
        [
            LocaleVariable::LcAll,
            match self {
                Self::CharacterType => LocaleVariable::LcCtype,
                Self::Collation => LocaleVariable::LcCollate,
            },
            LocaleVariable::Lang,
        ]
    }
}

/// A nonempty candidate locale and whether higher-priority settings are known.
struct LocaleSelection {
    variable: &'static str,
    value: String,
    established: bool,
}

/// A comparison's locale selection and the host values sought to establish it.
pub(crate) struct LocaleEvidence {
    selection: Option<LocaleSelection>,
    pub(crate) observations: Vec<LocaleVariable>,
}

/// A missing observation may hide a higher-priority override; a symbolic
/// binding means even a candidate locale cannot be selected.
pub(crate) enum LocaleValue {
    Unset,
    Unobserved,
    Literal(String),
    Unknown,
}

/// Read the POSIX locale variable precedence without interpreting its value.
pub(crate) fn select_locale(
    category: LocaleCategory,
    mut value: impl FnMut(&str) -> (LocaleValue, bool),
) -> LocaleEvidence {
    let mut established = true;
    let mut evidence = LocaleEvidence {
        selection: None,
        observations: Vec::new(),
    };
    for variable in category.variables() {
        let (value, observe) = value(variable.as_str());
        if observe {
            evidence.observations.push(variable);
        }
        match value {
            LocaleValue::Unset => {}
            LocaleValue::Unobserved => established = false,
            LocaleValue::Literal(value) if value.is_empty() => {}
            LocaleValue::Literal(value) if value.len() <= 128 => {
                evidence.selection = Some(LocaleSelection {
                    variable: variable.as_str(),
                    value,
                    established,
                });
                break;
            }
            _ => break,
        }
    }
    evidence
}

/// Absence of a value is established only with an explicit unset or closed environment.
pub(crate) fn environment_is_unset(ctx: &InvocationCtx, name: &str) -> bool {
    ctx.environment_value(name).is_none()
        && (ctx.nest.environment_is_closed()
            || ctx.nest.current_environment_unsets().contains(name)
            || ctx
                .nest
                .host_environment_context()
                .is_some_and(|host| host.env_unset.contains(name)))
}

/// Whether a variable can come from the inherited host environment.
pub(crate) fn observes_host_environment(builder: &PlanBuilder, nest: &Nest, name: &str) -> bool {
    builder.is_host_realm()
        && !nest.environment_is_closed()
        && !nest.current_environment_unsets().contains(name)
        && nest.current_environment_node(name).is_none()
}

/// Request host environment evidence for sed's established effect model.
pub(crate) fn observe_environment(
    builder: &mut PlanBuilder,
    nest: &Nest,
    model_node: ProvenanceRef,
    name: &str,
) {
    if observes_host_environment(builder, nest, name) {
        builder.effect(Effect {
            id: Default::default(),
            operation: Operation::new("environment.read"),
            resource: ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
            },
            attributes: Default::default(),
            request_assurance: RequestAssurance::Conservative,
            modality: Modality::May,
            realm: Default::default(),
            condition: None,
            execution: builder.current_execution(),
            provenance: vec![model_node],
        });
    }
}

/// Resolve the effective environment passed to an external utility.
/// Observation requests for comparison facts must not add executable effects.
pub(crate) fn invocation_locale(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    category: LocaleCategory,
) -> LocaleEvidence {
    select_locale(category, |variable| {
        if ctx.nest.injected_environment_node_for(variable).is_some() {
            return (LocaleValue::Unknown, false);
        }
        (
            match ctx.environment_value(variable) {
                Some(ResourceExpr::Literal { value }) => LocaleValue::Literal(value),
                None if environment_is_unset(ctx, variable) => LocaleValue::Unset,
                None => LocaleValue::Unobserved,
                _ => LocaleValue::Unknown,
            },
            observes_host_environment(builder, ctx.nest, variable),
        )
    })
}

/// Attach locale evidence to the execution and the source of its comparison.
pub(crate) fn record_locale_match(
    builder: &mut PlanBuilder,
    match_kind: &str,
    evidence: &LocaleEvidence,
    antecedents: &[ProvenanceRef],
) {
    let selection = evidence.selection.as_ref();
    builder.node(
        ProvenanceKind::CaseInsensitiveMatch {
            execution: builder.current_execution().0,
            match_kind: match_kind.into(),
            locale: selection.map(|selection| selection.value.clone()),
            locale_variable: selection.map(|selection| selection.variable.into()),
            locale_established: selection.is_some_and(|selection| selection.established),
            locale_observation_variables: evidence.observations.clone(),
        },
        antecedents,
    );
}

/// Record a utility's locale-dependent comparison at the parsed argument.
pub(crate) fn record_invocation_locale_match(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    kind: &str,
    category: LocaleCategory,
) {
    let evidence = invocation_locale(builder, ctx, category);
    let arg = arg_node(builder, ctx, index);
    record_locale_match(builder, kind, &evidence, &[model_node, arg]);
}

/// A model's synthetic reading may omit options but its locale facts still
/// refer to the written argv. Return the original positions and literal words
/// omitted from this invocation, not an outer wrapper's reading.
pub(crate) fn omitted_locale_options<'a>(
    builder: &'a PlanBuilder,
    ctx: &InvocationCtx,
) -> Vec<(u32, &'a str)> {
    let Some((scope, positions)) = &builder.argument_positions else {
        return Vec::new();
    };
    if ctx.scope != Some(*scope) {
        return Vec::new();
    }
    builder
        .current_execution_argv()
        .iter()
        .enumerate()
        .filter_map(|(index, value)| {
            if positions.contains(&(index as u32)) {
                return None;
            }
            match value {
                ResourceExpr::Literal { value } => Some((index as u32, value.as_str())),
                _ => None,
            }
        })
        .collect()
}

/// The written index of a flag, even in a reading without rejected words.
pub(crate) fn locale_option_position(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    index: u32,
) -> u32 {
    builder
        .argument_positions
        .as_ref()
        .filter(|(scope, _)| ctx.scope == Some(*scope))
        .and_then(|(_, positions)| positions.get(index as usize).copied())
        .unwrap_or(index)
}

/// POSIX bracket expressions can name character classes or ranges. Ignore
/// escaped brackets, literal hyphens at either edge and incomplete brackets.
pub(crate) fn bracket_locale_categories(pattern: &str) -> Vec<LocaleCategory> {
    let mut types = false;
    let mut collation = false;
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            chars.next();
            continue;
        }
        if c != '[' {
            continue;
        }
        let mut first = true;
        let mut class = false;
        let mut range = false;
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '^' | '!' if first => continue,
                ']' if !first => {
                    types |= class;
                    collation |= range;
                    break;
                }
                '-' if !first && chars.peek().is_some_and(|c| *c != ']') => range = true,
                '[' if matches!(chars.peek(), Some(':' | '.' | '=')) => {
                    let marker = chars.next().unwrap();
                    let mut closed = false;
                    while let Some(c) = chars.next() {
                        if c == marker && chars.next_if_eq(&']').is_some() {
                            closed = true;
                            break;
                        }
                    }
                    if closed {
                        if marker == ':' {
                            class = true;
                        } else {
                            range = true;
                        }
                    }
                }
                _ => {}
            }
            first = false;
        }
    }
    [
        types.then_some(LocaleCategory::CharacterType),
        collation.then_some(LocaleCategory::Collation),
    ]
    .into_iter()
    .flatten()
    .collect()
}
