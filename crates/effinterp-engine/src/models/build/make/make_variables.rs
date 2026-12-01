use std::collections::BTreeMap;

use effinterp_proto::{
    Effect, ExecutionNodeRef, ExecutionRealm, Modality, Operation, ProvenanceRef, ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;

use super::MakeInvocation;

/// The variable name and operator prefix (`::`, `:`, `?`, `+`, `!` or none)
/// of the text before an assignment's `=`.
pub(super) fn make_assignment_operator(left: &str) -> (&str, &str) {
    ["::", ":", "?", "+", "!"]
        .into_iter()
        .find_map(|operator| left.strip_suffix(operator).map(|name| (name, operator)))
        .unwrap_or((left, ""))
}

/// A host environment value as make reads it at start.
enum MakeEnvironment {
    Set(String),
    Unset,
    Unknown,
}

fn make_environment(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    name: &str,
) -> MakeEnvironment {
    match ctx.environment_value(name) {
        Some(ResourceExpr::Literal { value }) => MakeEnvironment::Set(value),
        Some(_) => MakeEnvironment::Unknown,
        None if ctx.nest.current_environment_unsets().contains(name)
            || ctx
                .nest
                .host_environment_context()
                .is_some_and(|context| context.env_unset.contains(name)) =>
        {
            MakeEnvironment::Unset
        }
        // The value is read here, so the host is asked for it.
        None => {
            builder.effect(Effect {
                id: Default::default(),
                operation: Operation::new("environment.read"),
                resource: ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::EnvironmentVariable {
                        name: name.into(),
                    },
                },
                attributes: Default::default(),
                modality: Modality::May,
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                realm: ExecutionRealm::Host,
                condition: None,
                execution: ExecutionNodeRef(0),
                provenance: vec![model_node],
            });
            MakeEnvironment::Unknown
        }
    }
}

/// The variables a makefile's recipes may expand to one literal value: a
/// `NAME=VALUE` operand, or the makefile's own assignments of a name in
/// order. `=`, `:=` and `::=` set a value that holds no expansion; `?=` sets
/// one only when neither the environment nor an earlier line did, so the
/// host is read for it; `+=`, `!=`, a target-specific assignment or a value
/// with an expansion leaves the name unknown, as does a name the makefile
/// never assigns, unless it is the builtin `RM`, which holds `rm -f` where
/// neither the command line nor the environment sets it and `-R` does not
/// drop the builtins. With `-e` the environment comes first. A `MAKEFLAGS`
/// in the environment may carry `e` or assignments of its own, so nothing is
/// known unless it is unset.
pub(super) fn make_variables(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    invocation: &MakeInvocation,
    source: &str,
) -> BTreeMap<String, String> {
    let mut assignments = BTreeMap::<&str, Vec<(&str, &str)>>::new();
    // A continued line joins the next, which this reading does not.
    if source
        .lines()
        .any(|line| !line.starts_with('\t') && line.ends_with('\\'))
    {
        return BTreeMap::new();
    }
    for line in source.lines() {
        if line.starts_with('\t') {
            continue;
        }
        let line = line.split_once('#').map_or(line, |(before, _)| before);
        let Some(equals) = line.find('=') else {
            continue;
        };
        let (left, value) = (&line[..equals], line[equals + 1..].trim());
        let (name, mut operator) = make_assignment_operator(left);
        // `TARGET: NAME = VALUE` sets NAME for that target's recipes alone.
        let name = match name.rsplit_once(':') {
            Some((_, name)) => {
                operator = "+";
                name
            }
            None => name,
        };
        let name = name.trim();
        if !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
        {
            assignments.entry(name).or_default().push((operator, value));
        }
    }
    let mut variables = BTreeMap::new();
    // The environment is read for `RM` only where a recipe may use it.
    if !assignments.contains_key("RM")
        && !invocation.no_builtin_variables
        && (source.contains("$(RM)") || source.contains("${RM}"))
    {
        let value = match invocation.assignments.get("RM") {
            Some(value) => value.clone(),
            None => match make_environment(builder, ctx, model_node, "RM") {
                MakeEnvironment::Set(value) => Some(value),
                MakeEnvironment::Unset => Some("rm -f".to_string()),
                MakeEnvironment::Unknown => None,
            },
        };
        if let Some(value) = value {
            variables.insert("RM".to_string(), value);
        }
    }
    if !assignments.contains_key("HOME")
        && source.lines().any(|line| {
            line.starts_with('\t') && (line.contains("$(HOME)") || line.contains("${HOME}"))
        })
    {
        // Preloaded makefiles and command-line flags can supply or override
        // HOME before the selected recipe runs.
        let other_inputs = ["GNUMAKEFLAGS", "MAKEFILES"]
            .map(|name| make_environment(builder, ctx, model_node, name));
        if other_inputs.iter().all(|value| {
            matches!(value, MakeEnvironment::Unset)
                || matches!(value, MakeEnvironment::Set(value) if value.is_empty())
        }) {
            let home = match invocation.assignments.get("HOME") {
                Some(value) => value.clone(),
                None => match make_environment(builder, ctx, model_node, "HOME") {
                    MakeEnvironment::Set(value) => Some(value),
                    _ => None,
                },
            };
            if let Some(home) = home.filter(|value| !value.contains('$')) {
                variables.insert("HOME".into(), home);
            }
        }
    }
    for (name, lines) in assignments {
        if let Some(value) = invocation.assignments.get(name) {
            if let Some(value) = value {
                variables.insert(name.to_string(), value.clone());
            }
            continue;
        }
        let needs_environment = invocation.environment_overrides
            || lines.first().is_some_and(|(operator, _)| *operator == "?");
        let environment = if needs_environment {
            make_environment(builder, ctx, model_node, name)
        } else {
            MakeEnvironment::Unset
        };
        if invocation.environment_overrides {
            match &environment {
                MakeEnvironment::Set(value) => {
                    variables.insert(name.to_string(), value.clone());
                    continue;
                }
                MakeEnvironment::Unknown => continue,
                MakeEnvironment::Unset => {}
            }
        }
        // `Some(None)`: defined to a value Nah cannot read.
        let mut value = match environment {
            MakeEnvironment::Set(value) => Some(Some(value)),
            MakeEnvironment::Unset => None,
            MakeEnvironment::Unknown => Some(None),
        };
        for (operator, assigned) in lines {
            let assigned = (!assigned.contains('$')).then(|| assigned.to_string());
            value = match operator {
                "" | ":" | "::" => Some(assigned),
                "?" => value.or(Some(assigned)),
                _ => Some(None),
            };
        }
        if let Some(Some(value)) = value {
            variables.insert(name.to_string(), value);
        }
    }
    if !variables.is_empty()
        && !matches!(
            make_environment(builder, ctx, model_node, "MAKEFLAGS"),
            MakeEnvironment::Unset
        )
    {
        variables.clear();
    }
    variables
}

/// A recipe line with each `$(NAME)` or `${NAME}` of a name in `variables`
/// replaced by its value; every other expansion is left for the line's
/// refusal.
pub(super) fn expand_make_variables(command: &str, variables: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(command.len());
    let mut rest = command;
    while let Some(index) = rest.find('$') {
        out.push_str(&rest[..index]);
        let after = &rest[index + 1..];
        let expanded = after.chars().next().and_then(|opener| {
            let closer = match opener {
                '(' => ')',
                '{' => '}',
                _ => return None,
            };
            let end = after.find(closer)?;
            let value = variables.get(&after[1..end])?;
            Some((value, end + 1))
        });
        match expanded {
            Some((value, length)) => {
                out.push_str(value);
                rest = &after[length..];
            }
            None if after.starts_with('$') => {
                out.push_str("$$");
                rest = &after[1..];
            }
            None => {
                out.push('$');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}
