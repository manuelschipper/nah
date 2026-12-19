//! Aggregate aliases: which bindings name the same object or array, so a
//! write through one alias reaches every other. Propagates, projects,
//! clears and restores aggregate alias paths.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use oxc_ast::ast::{AssignmentTarget, BindingPattern, ChainElement, Expression};

use super::binding_paths::{
    assignment_flow_key, binding_is_within, canonical_global_builtin_binding, expression_flow_key,
};
use super::expression_values::unparen;
use super::literal_members::{array_element, array_literal_len, literal_property_name};
use super::resolve::JsResourceBindings;
use super::source_string::{
    AggregateBindingValue, is_global_undefined, project_array_aggregate_binding,
    project_object_aggregate_binding, source_expression_key,
};
use super::source_string_state::{SourceStringNames, SourceStringState};
use super::walker::JsWalker;

/// Relative member path to aggregate aliases; the empty path names the value itself.
pub(super) type AggregateAliasPaths = HashMap<String, HashSet<String>>;
pub(super) type EvaluatedAggregateAliases = HashMap<(u32, u32), AggregateAliasPaths>;

pub(super) fn add_aggregate_alias(aliases: &mut AggregateAliases, left: String, right: String) {
    if left == right {
        return;
    }
    aliases
        .entry(left.clone())
        .or_default()
        .insert(right.clone());
    aliases.entry(right).or_default().insert(left);
}

pub(super) fn clear_aggregate_aliases(aliases: &mut AggregateAliases, names: &HashSet<String>) {
    for name in aliases.keys().cloned().collect::<Vec<_>>() {
        if names
            .iter()
            .any(|binding| binding_is_within(&name, binding))
        {
            aliases.remove(&name);
            continue;
        }
        let targets = aliases.get_mut(&name).unwrap();
        targets.retain(|target| {
            !names
                .iter()
                .any(|binding| binding_is_within(target, binding))
        });
        if targets.is_empty() {
            aliases.remove(&name);
        }
    }
}

pub(super) fn restore_aggregate_aliases(
    aliases: &mut AggregateAliases,
    source: &AggregateAliases,
    names: &HashSet<String>,
) {
    clear_aggregate_aliases(aliases, names);
    let restored: Vec<_> = source
        .iter()
        .flat_map(|(name, targets)| {
            targets
                .iter()
                .filter(move |target| {
                    names.iter().any(|binding| {
                        binding_is_within(name, binding) || binding_is_within(target, binding)
                    })
                })
                .map(move |target| (name.clone(), target.clone()))
        })
        .collect();
    for (name, target) in restored {
        add_aggregate_alias(aliases, name, target);
    }
}

pub(super) fn aggregate_alias_binding_names(
    budget: &crate::nest::Budget,
    aliases: &AggregateAliases,
    names: &HashSet<String>,
) -> HashSet<String> {
    if budget.bytes_saturated()
        || budget.cancelled()
        || !budget.try_charge_bytes(
            names
                .iter()
                .map(|name| crate::limits::NODE_BYTES + name.len() as u64)
                .sum(),
        )
    {
        return HashSet::new();
    }
    let mut expanded = names.clone();
    let mut pending: VecDeque<_> = {
        let mut initial: Vec<_> = names.iter().cloned().collect();
        initial.sort_unstable();
        initial.into()
    };
    // Recursive aggregates can keep adding a member suffix without visiting
    // another AST node. Charge each new name inside that expansion loop, in a
    // total name order so budget saturation never depends on hash order.
    while let Some(binding) = pending.pop_front() {
        if let Some(canonical) = canonical_global_builtin_binding(&binding)
            && !expanded.contains(&canonical)
        {
            if !budget.try_charge_bytes(crate::limits::NODE_BYTES + canonical.len() as u64) {
                return HashSet::new();
            }
            expanded.insert(canonical.clone());
            pending.push_back(canonical);
        }
        let mut matching_aliases: Vec<_> = aliases
            .iter()
            .filter_map(|(alias, targets)| {
                let suffix = binding.strip_prefix(alias)?;
                (suffix.is_empty() || suffix.starts_with('.')).then_some((alias, suffix, targets))
            })
            .collect();
        matching_aliases.sort_unstable_by(|left, right| left.0.cmp(right.0));
        for (_, suffix, targets) in matching_aliases {
            let mut sorted_targets: Vec<_> = targets.iter().collect();
            sorted_targets.sort_unstable();
            for target in sorted_targets {
                let candidate = format!("{target}{suffix}");
                if !expanded.contains(&candidate) {
                    if !budget.try_charge_bytes(crate::limits::NODE_BYTES + candidate.len() as u64)
                    {
                        return HashSet::new();
                    }
                    expanded.insert(candidate.clone());
                    pending.push_back(candidate);
                }
            }
        }
    }
    expanded
}

pub(super) fn extend_aggregate_alias_paths(
    paths: &mut AggregateAliasPaths,
    prefix: &str,
    nested: AggregateAliasPaths,
) {
    for (path, targets) in nested {
        paths
            .entry(format!("{prefix}{path}"))
            .or_default()
            .extend(targets);
    }
}

pub(super) fn aggregate_alias_binding_paths(
    budget: &crate::nest::Budget,
    aliases: &AggregateAliases,
    name: &str,
) -> AggregateAliasPaths {
    let mut paths = AggregateAliasPaths::from([(
        String::new(),
        aggregate_alias_binding_names(budget, aliases, &HashSet::from([name.to_string()])),
    )]);
    let bindings: BTreeSet<_> = aliases
        .iter()
        .flat_map(|(alias, targets)| std::iter::once(alias).chain(targets))
        .filter(|binding| {
            binding
                .strip_prefix(name)
                .is_some_and(|suffix| suffix.starts_with('.'))
        })
        .cloned()
        .collect();
    for binding in bindings {
        let path = binding.strip_prefix(name).unwrap().to_string();
        paths
            .entry(path)
            .or_default()
            .extend(aggregate_alias_binding_names(
                budget,
                aliases,
                &HashSet::from([binding]),
            ));
    }
    paths
}

pub(super) fn project_aggregate_alias_paths(
    paths: AggregateAliasPaths,
    property: &str,
) -> AggregateAliasPaths {
    let prefix = format!(".{property}");
    paths
        .into_iter()
        .filter_map(|(path, targets)| {
            path.strip_prefix(&prefix).and_then(|suffix| {
                (suffix.is_empty() || suffix.starts_with('.'))
                    .then(|| (suffix.to_string(), targets))
            })
        })
        .collect()
}

pub(super) fn project_array_rest_aggregate_alias_paths(
    paths: AggregateAliasPaths,
    first_index: usize,
) -> AggregateAliasPaths {
    paths
        .into_iter()
        .filter_map(|(path, targets)| {
            let path = path.strip_prefix('.')?;
            let (index, suffix) = path
                .split_once('.')
                .map_or((path, None), |(index, suffix)| (index, Some(suffix)));
            let index = index.parse::<usize>().ok()?;
            (index >= first_index).then(|| {
                let path = suffix.map_or_else(
                    || format!(".{}", index - first_index),
                    |suffix| format!(".{}.{suffix}", index - first_index),
                );
                (path, targets)
            })
        })
        .collect()
}

pub(super) fn project_object_rest_aggregate_alias_paths(
    paths: AggregateAliasPaths,
    excluded: &HashSet<String>,
) -> AggregateAliasPaths {
    paths
        .into_iter()
        .filter(|(path, _)| {
            path.strip_prefix('.')
                .and_then(|path| path.split('.').next())
                .is_some_and(|property| !excluded.contains(property))
        })
        .collect()
}

pub(super) fn expression_aggregate_alias_paths(
    budget: &crate::nest::Budget,
    expression: &Expression<'_>,
    aliases: &AggregateAliases,
    evaluated: &EvaluatedAggregateAliases,
) -> AggregateAliasPaths {
    if let Some(paths) = evaluated.get(&source_expression_key(unparen(expression))) {
        return paths.clone();
    }
    if let Some(name) = expression_flow_key(expression) {
        return aggregate_alias_binding_paths(budget, aliases, &name);
    }
    match unparen(expression) {
        Expression::ObjectExpression(object) => {
            let mut paths = AggregateAliasPaths::new();
            for property in &object.properties {
                match property {
                    oxc_ast::ast::ObjectPropertyKind::ObjectProperty(property) => {
                        if let Some(name) = property.key.static_name() {
                            extend_aggregate_alias_paths(
                                &mut paths,
                                &format!(".{name}"),
                                expression_aggregate_alias_paths(
                                    budget,
                                    &property.value,
                                    aliases,
                                    evaluated,
                                ),
                            );
                        }
                    }
                    oxc_ast::ast::ObjectPropertyKind::SpreadProperty(spread) => {
                        extend_aggregate_alias_paths(
                            &mut paths,
                            "",
                            expression_aggregate_alias_paths(
                                budget,
                                &spread.argument,
                                aliases,
                                evaluated,
                            ),
                        );
                    }
                }
            }
            paths
        }
        Expression::ArrayExpression(_) => {
            let mut paths = AggregateAliasPaths::new();
            if let Some(len) = array_literal_len(expression) {
                for index in 0..len {
                    if let Some(element) = array_element(expression, index) {
                        extend_aggregate_alias_paths(
                            &mut paths,
                            &format!(".{index}"),
                            expression_aggregate_alias_paths(budget, element, aliases, evaluated),
                        );
                    }
                }
            }
            paths
        }
        Expression::StaticMemberExpression(member) => project_aggregate_alias_paths(
            expression_aggregate_alias_paths(budget, &member.object, aliases, evaluated),
            member.property.name.as_str(),
        ),
        Expression::ComputedMemberExpression(member) => literal_property_name(&member.expression)
            .map_or_else(AggregateAliasPaths::new, |name| {
                project_aggregate_alias_paths(
                    expression_aggregate_alias_paths(budget, &member.object, aliases, evaluated),
                    &name,
                )
            }),
        Expression::ChainExpression(chain) => match &chain.expression {
            ChainElement::StaticMemberExpression(member) => project_aggregate_alias_paths(
                expression_aggregate_alias_paths(budget, &member.object, aliases, evaluated),
                member.property.name.as_str(),
            ),
            ChainElement::ComputedMemberExpression(member) => literal_property_name(
                &member.expression,
            )
            .map_or_else(AggregateAliasPaths::new, |name| {
                project_aggregate_alias_paths(
                    expression_aggregate_alias_paths(budget, &member.object, aliases, evaluated),
                    &name,
                )
            }),
            _ => AggregateAliasPaths::new(),
        },
        Expression::ConditionalExpression(conditional) => {
            let mut paths = expression_aggregate_alias_paths(
                budget,
                &conditional.consequent,
                aliases,
                evaluated,
            );
            extend_aggregate_alias_paths(
                &mut paths,
                "",
                expression_aggregate_alias_paths(
                    budget,
                    &conditional.alternate,
                    aliases,
                    evaluated,
                ),
            );
            paths
        }
        Expression::LogicalExpression(logical) => {
            let mut paths =
                expression_aggregate_alias_paths(budget, &logical.left, aliases, evaluated);
            extend_aggregate_alias_paths(
                &mut paths,
                "",
                expression_aggregate_alias_paths(budget, &logical.right, aliases, evaluated),
            );
            paths
        }
        Expression::SequenceExpression(sequence) => sequence
            .expressions
            .last()
            .map_or_else(AggregateAliasPaths::new, |expression| {
                expression_aggregate_alias_paths(budget, expression, aliases, evaluated)
            }),
        Expression::AssignmentExpression(assignment) if assignment.operator.is_assign() => {
            expression_aggregate_alias_paths(budget, &assignment.right, aliases, evaluated)
        }
        Expression::AssignmentExpression(assignment) if assignment.operator.is_logical() => {
            let mut paths = assignment_flow_key(&assignment.left)
                .map_or_else(AggregateAliasPaths::new, |name| {
                    aggregate_alias_binding_paths(budget, aliases, &name)
                });
            extend_aggregate_alias_paths(
                &mut paths,
                "",
                expression_aggregate_alias_paths(budget, &assignment.right, aliases, evaluated),
            );
            paths
        }
        Expression::AwaitExpression(awaited) => {
            expression_aggregate_alias_paths(budget, &awaited.argument, aliases, evaluated)
        }
        _ => AggregateAliasPaths::new(),
    }
}

/// The effect visitor's aggregate alias binders: the parameters, destructuring
/// patterns and assignments that make one binding name another's aggregate.
impl<'a> JsWalker<'_, 'a> {
    pub(super) fn bind_parameter_aggregate_alias(
        &mut self,
        pattern: &BindingPattern<'a>,
        argument: Option<&Expression<'a>>,
        argument_state: Option<&SourceStringState>,
        caller_state: &SourceStringState,
    ) {
        let Some(argument) = argument else {
            return;
        };
        let state = argument_state.unwrap_or(caller_state);
        self.bind_aggregate_alias_pattern(
            pattern,
            AggregateBindingValue::Argument(argument),
            &state.source_env,
            &state.unbounded_source_env,
            &state.aggregate_aliases,
        );
    }

    pub(super) fn aggregate_binding_default<'r>(
        &self,
        value: AggregateBindingValue<'r, 'a>,
        default: &'r Expression<'a>,
        argument_source_env: &JsResourceBindings,
        argument_unbounded_source_env: &SourceStringNames,
    ) -> AggregateBindingValue<'r, 'a> {
        match value {
            AggregateBindingValue::Argument(expression)
                if is_global_undefined(
                    expression,
                    argument_source_env,
                    argument_unbounded_source_env,
                ) =>
            {
                AggregateBindingValue::Local(default)
            }
            AggregateBindingValue::Local(expression)
                if is_global_undefined(
                    expression,
                    &self.source_env,
                    &self.unbounded_source_env,
                ) =>
            {
                AggregateBindingValue::Local(default)
            }
            AggregateBindingValue::Missing => AggregateBindingValue::Local(default),
            AggregateBindingValue::ArgumentKey(_)
            | AggregateBindingValue::LocalKey(_)
            | AggregateBindingValue::Projected(_)
            | AggregateBindingValue::Unbounded => AggregateBindingValue::Unbounded,
            value => value,
        }
    }

    pub(super) fn aggregate_binding_alias_paths(
        &self,
        value: AggregateBindingValue<'_, 'a>,
        argument_aliases: &AggregateAliases,
    ) -> AggregateAliasPaths {
        match value {
            AggregateBindingValue::Argument(expression) => expression_aggregate_alias_paths(
                self.nest.budget,
                expression,
                argument_aliases,
                &self.evaluated_aggregate_aliases,
            ),
            AggregateBindingValue::Local(expression) => expression_aggregate_alias_paths(
                self.nest.budget,
                expression,
                &self.aggregate_aliases,
                &self.evaluated_aggregate_aliases,
            ),
            AggregateBindingValue::ArgumentKey(key) => {
                aggregate_alias_binding_paths(self.nest.budget, argument_aliases, &key)
            }
            AggregateBindingValue::LocalKey(key) => {
                aggregate_alias_binding_paths(self.nest.budget, &self.aggregate_aliases, &key)
            }
            AggregateBindingValue::Projected(paths) => paths,
            AggregateBindingValue::Missing | AggregateBindingValue::Unbounded => {
                AggregateAliasPaths::new()
            }
        }
    }

    pub(super) fn bind_aggregate_alias_name(
        &mut self,
        name: &str,
        value: AggregateBindingValue<'_, 'a>,
        argument_aliases: &AggregateAliases,
    ) {
        let argument = matches!(value, AggregateBindingValue::Argument(_));
        let paths = self.aggregate_binding_alias_paths(value, argument_aliases);
        clear_aggregate_aliases(
            &mut self.aggregate_aliases,
            &HashSet::from([name.to_string()]),
        );
        for (path, targets) in paths {
            let alias = format!("{name}{path}");
            for target in targets {
                // Argument paths name caller bindings. A parameter with the same
                // name shadows that binding; retaining it creates a false cycle
                // such as node -> node.moduleSpecifier -> node.moduleSpecifier.moduleSpecifier.
                if argument && binding_is_within(&target, name) {
                    continue;
                }
                add_aggregate_alias(&mut self.aggregate_aliases, alias.clone(), target);
            }
        }
    }

    pub(super) fn bind_aggregate_alias_pattern<'r>(
        &mut self,
        pattern: &BindingPattern<'a>,
        value: AggregateBindingValue<'r, 'a>,
        argument_source_env: &JsResourceBindings,
        argument_unbounded_source_env: &SourceStringNames,
        argument_aliases: &AggregateAliases,
    ) {
        match pattern {
            BindingPattern::BindingIdentifier(identifier) => {
                self.bind_aggregate_alias_name(identifier.name.as_str(), value, argument_aliases)
            }
            BindingPattern::AssignmentPattern(assignment) => {
                let value = self.aggregate_binding_default(
                    value,
                    &assignment.right,
                    argument_source_env,
                    argument_unbounded_source_env,
                );
                self.bind_aggregate_alias_pattern(
                    &assignment.left,
                    value,
                    argument_source_env,
                    argument_unbounded_source_env,
                    argument_aliases,
                );
            }
            BindingPattern::ArrayPattern(array) => {
                for (index, element) in array.elements.iter().enumerate() {
                    if let Some(element) = element {
                        self.bind_aggregate_alias_pattern(
                            element,
                            project_array_aggregate_binding(value.clone(), index),
                            argument_source_env,
                            argument_unbounded_source_env,
                            argument_aliases,
                        );
                    }
                }
                if let Some(rest) = &array.rest {
                    let paths = project_array_rest_aggregate_alias_paths(
                        self.aggregate_binding_alias_paths(value, argument_aliases),
                        array.elements.len(),
                    );
                    self.bind_aggregate_alias_pattern(
                        &rest.argument,
                        AggregateBindingValue::Projected(paths),
                        argument_source_env,
                        argument_unbounded_source_env,
                        argument_aliases,
                    );
                }
            }
            BindingPattern::ObjectPattern(object) => {
                for property in &object.properties {
                    let value = property
                        .key
                        .static_name()
                        .map_or(AggregateBindingValue::Unbounded, |key| {
                            project_object_aggregate_binding(value.clone(), &key)
                        });
                    self.bind_aggregate_alias_pattern(
                        &property.value,
                        value,
                        argument_source_env,
                        argument_unbounded_source_env,
                        argument_aliases,
                    );
                }
                if let Some(rest) = &object.rest {
                    let excluded = object
                        .properties
                        .iter()
                        .filter_map(|property| {
                            property.key.static_name().map(|key| key.to_string())
                        })
                        .collect();
                    let paths = project_object_rest_aggregate_alias_paths(
                        self.aggregate_binding_alias_paths(value, argument_aliases),
                        &excluded,
                    );
                    self.bind_aggregate_alias_pattern(
                        &rest.argument,
                        AggregateBindingValue::Projected(paths),
                        argument_source_env,
                        argument_unbounded_source_env,
                        argument_aliases,
                    );
                }
            }
        }
    }

    pub(super) fn bind_assignment_aggregate_alias<'r>(
        &mut self,
        target: &AssignmentTarget<'a>,
        value: AggregateBindingValue<'r, 'a>,
        argument_source_env: &JsResourceBindings,
        argument_unbounded_source_env: &SourceStringNames,
        argument_aliases: &AggregateAliases,
    ) {
        match target {
            AssignmentTarget::ArrayAssignmentTarget(array) => {
                for (index, element) in array.elements.iter().enumerate() {
                    if let Some(element) = element {
                        self.bind_assignment_maybe_default_aggregate_alias(
                            element,
                            project_array_aggregate_binding(value.clone(), index),
                            argument_source_env,
                            argument_unbounded_source_env,
                            argument_aliases,
                        );
                    }
                }
                if let Some(rest) = &array.rest {
                    let paths = project_array_rest_aggregate_alias_paths(
                        self.aggregate_binding_alias_paths(value, argument_aliases),
                        array.elements.len(),
                    );
                    self.bind_assignment_aggregate_alias(
                        &rest.target,
                        AggregateBindingValue::Projected(paths),
                        argument_source_env,
                        argument_unbounded_source_env,
                        argument_aliases,
                    );
                }
            }
            AssignmentTarget::ObjectAssignmentTarget(object) => {
                for property in &object.properties {
                    match property {
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(
                            property,
                        ) => {
                            let mut property_value = project_object_aggregate_binding(
                                value.clone(),
                                property.binding.name.as_str(),
                            );
                            if let Some(default) = &property.init {
                                property_value = self.aggregate_binding_default(
                                    property_value,
                                    default,
                                    argument_source_env,
                                    argument_unbounded_source_env,
                                );
                            }
                            self.bind_aggregate_alias_name(
                                property.binding.name.as_str(),
                                property_value,
                                argument_aliases,
                            );
                        }
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyProperty(
                            property,
                        ) => {
                            let property_value = property.name.static_name().map_or(
                                AggregateBindingValue::Unbounded,
                                |key| project_object_aggregate_binding(value.clone(), &key),
                            );
                            self.bind_assignment_maybe_default_aggregate_alias(
                                &property.binding,
                                property_value,
                                argument_source_env,
                                argument_unbounded_source_env,
                                argument_aliases,
                            );
                        }
                    }
                }
                if let Some(rest) = &object.rest {
                    let excluded = object
                        .properties
                        .iter()
                        .filter_map(|property| match property {
                            oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(
                                property,
                            ) => Some(property.binding.name.as_str().to_string()),
                            oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyProperty(
                                property,
                            ) => property.name.static_name().map(|key| key.to_string()),
                        })
                        .collect();
                    let paths = project_object_rest_aggregate_alias_paths(
                        self.aggregate_binding_alias_paths(value, argument_aliases),
                        &excluded,
                    );
                    self.bind_assignment_aggregate_alias(
                        &rest.target,
                        AggregateBindingValue::Projected(paths),
                        argument_source_env,
                        argument_unbounded_source_env,
                        argument_aliases,
                    );
                }
            }
            _ => {
                if let Some(name) = assignment_flow_key(target) {
                    self.bind_aggregate_alias_name(&name, value, argument_aliases);
                }
            }
        }
    }

    pub(super) fn bind_assignment_maybe_default_aggregate_alias<'r>(
        &mut self,
        target: &oxc_ast::ast::AssignmentTargetMaybeDefault<'a>,
        value: AggregateBindingValue<'r, 'a>,
        argument_source_env: &JsResourceBindings,
        argument_unbounded_source_env: &SourceStringNames,
        argument_aliases: &AggregateAliases,
    ) {
        match target {
            oxc_ast::ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(default) => {
                let value = self.aggregate_binding_default(
                    value,
                    &default.init,
                    argument_source_env,
                    argument_unbounded_source_env,
                );
                self.bind_assignment_aggregate_alias(
                    &default.binding,
                    value,
                    argument_source_env,
                    argument_unbounded_source_env,
                    argument_aliases,
                );
            }
            _ => self.bind_assignment_aggregate_alias(
                target.to_assignment_target(),
                value,
                argument_source_env,
                argument_unbounded_source_env,
                argument_aliases,
            ),
        }
    }

    pub(super) fn track_aggregate_alias(&mut self, name: &str, value: &Expression<'a>) {
        let names = HashSet::from([name.to_string()]);
        clear_aggregate_aliases(&mut self.aggregate_aliases, &names);
        let paths = expression_aggregate_alias_paths(
            self.nest.budget,
            value,
            &self.aggregate_aliases,
            &self.evaluated_aggregate_aliases,
        );
        self.insert_aggregate_alias_paths(name, paths);
    }

    pub(super) fn insert_aggregate_alias_paths(&mut self, name: &str, paths: AggregateAliasPaths) {
        self.record_source_string_write_name(name);
        for (path, targets) in paths {
            let alias = format!("{name}{path}");
            for target in targets {
                add_aggregate_alias(&mut self.aggregate_aliases, alias.clone(), target);
            }
        }
        self.sync_module_source_strings();
    }
}

pub(super) type AggregateAliases = im::HashMap<String, HashSet<String>>;
