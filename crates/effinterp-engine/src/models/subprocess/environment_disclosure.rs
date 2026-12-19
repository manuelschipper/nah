use crate::builder::PlanBuilder;
use crate::models::common::{arg_node, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx};
use effinterp_proto::{
    CoverageLevel, Domain, ExecutionRealm, ProvenanceRef, ResourceExpr, ResourceIdentity,
};
use std::collections::BTreeMap;

/// Environment disclosure effects carry only name identities, never their values.
pub(crate) fn environment_disclosure(
    builder: &mut PlanBuilder,
    name: Option<&str>,
    provenance: Vec<ProvenanceRef>,
) {
    let _ = match name {
        Some(name) => printed_environment_read(
            builder,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
            },
            provenance,
        ),
        None => environment_listing_disclosure(builder, "*", provenance),
    };
}

/// A printed listing of the environment variables whose names match
/// `name_glob` (`*` for every variable), as cmd's `set PREFIX` prints them.
pub(crate) fn environment_listing_disclosure(
    builder: &mut PlanBuilder,
    name_glob: &str,
    provenance: Vec<ProvenanceRef>,
) -> Option<u32> {
    printed_environment_read(
        builder,
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::EnvironmentVariable {
                name_glob: name_glob.into(),
            },
        },
        provenance,
    )
}

fn printed_environment_read(
    builder: &mut PlanBuilder,
    resource: ResourceExpr,
    provenance: Vec<ProvenanceRef>,
) -> Option<u32> {
    use effinterp_proto::{AttrValue, Effect, Modality, Operation};
    builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
    let effect = builder.effect(Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new("environment.read"),
        resource,
        attributes: BTreeMap::from([("output".into(), AttrValue::String("stdout".into()))]),
        modality: Modality::May,
        realm: ExecutionRealm::Host,
        condition: None,
        execution: Default::default(),
        provenance: provenance.clone(),
    });
    if let Some(effect) = effect {
        builder.bind_environment_value_producers(effect, &provenance);
    }
    effect
}

/// Model printenv output as reads of named variables or of an open environment.
pub(super) struct Printenv;

impl CommandModel for Printenv {
    fn domains(&self) -> &'static [&'static str] {
        &["environment", "process"]
    }

    fn id(&self) -> &'static str {
        "coreutils/printenv@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["printenv"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut operands = Vec::new();
        let mut options = true;
        let gnu = ctx.utility_dialect(builder) != effinterp_proto::OsDialect::Macos;
        for (index, word) in ctx.argv.iter().enumerate().skip(1) {
            if options {
                let raw = word.as_literal();
                let option = raw.filter(|_| gnu).map(|word| {
                    crate::models::args::canonical_long_option(
                        word,
                        &["--help", "--null", "--version"],
                    )
                });
                match option.as_deref().or(raw) {
                    Some("--help" | "--version") => return,
                    Some("-0" | "--null") => continue,
                    Some("--") => {
                        options = false;
                        continue;
                    }
                    Some(flag) if flag.starts_with('-') => {
                        unrecognized_arguments_boundary(
                            builder,
                            model_node,
                            &["environment"],
                            &[(index as u32, word.render_raw())],
                        );
                        return;
                    }
                    _ => {}
                }
            }
            operands.push((index, word));
        }
        let environment = ctx.nest.environments.borrow();
        let values = environment.last();
        let unsets = ctx.nest.current_environment_unsets();
        // Variables a wrapper injected under unstated names leave the
        // environment open, and any name read may be one of them.
        let injected = ctx.nest.injected_environment_node();
        let closed = ctx.nest.environment_is_closed() && injected.is_none();
        if operands.is_empty() {
            if closed {
                for (name, _) in values.into_iter().flatten() {
                    if !unsets.contains(name) {
                        let mut provenance = vec![model_node];
                        provenance.extend(ctx.nest.current_environment_node(name));
                        environment_disclosure(builder, Some(name), provenance);
                    }
                }
            } else {
                let mut provenance = vec![model_node];
                provenance.extend(
                    values
                        .into_iter()
                        .flatten()
                        .filter(|(name, _)| !unsets.contains(*name))
                        .filter_map(|(name, _)| ctx.nest.current_environment_node(name)),
                );
                provenance.extend(injected);
                environment_disclosure(builder, None, provenance);
            }
        } else {
            for (index, word) in operands {
                let node = arg_node(builder, ctx, index as u32);
                if let Some(name) = word.as_literal() {
                    if name.is_empty()
                        || unsets.contains(name)
                        || closed && !values.is_some_and(|values| values.contains_key(name))
                    {
                        continue;
                    }
                    let mut provenance = vec![model_node, node];
                    // An injection may override the name's inherited value,
                    // but not a value bound after it.
                    provenance.extend(ctx.nest.current_environment_node(name));
                    provenance.extend(ctx.nest.injected_environment_node_for(name));
                    environment_disclosure(builder, Some(name), provenance);
                } else {
                    let mut provenance = vec![model_node, node];
                    provenance.extend(injected);
                    environment_disclosure(builder, None, provenance);
                    unrecognized_arguments_boundary(
                        builder,
                        node,
                        &["environment"],
                        &[(index as u32, "symbolic environment name".into())],
                    );
                }
            }
        }
        builder.declare_coverage(Domain::new("environment"), CoverageLevel::Full);
    }
}
