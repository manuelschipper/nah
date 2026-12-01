use super::accumulation::{
    push_composed_boundary, push_composed_effect, remove_composed_occurrence,
};
use super::budget::{all_domains, charge_compose_step, owned_domains, reserve_effect};
use super::call_edge::edge_origin_function;
use super::{BoundaryOccurrence, CompositionWalk, EffectOccurrence};
use crate::module::ModuleFile;
use effinterp_engine::{CallEdge, ExternalCall, contains_callable};
use effinterp_proto::{BoundaryReason, Effect, Modality, ResourceExpr};

/// An external call is resolved when a model handles it or its boundary leaves no open domains.
pub(super) fn compose_external_call(
    walk: &mut CompositionWalk<'_>,
    importer: &ModuleFile,
    edge: &CallEdge,
    module: &str,
    member: &str,
) -> bool {
    let linker = walk.registry.linker(importer.lang);
    if let Some(effects) =
        linker.semantic_external_effects(module, member, &edge.positional_values())
    {
        for mut effect in effects {
            bind_external_necessity(walk, importer, edge, &mut effect);
            if !reserve_effect(walk.out, &walk.path) {
                break;
            }
            if let Some(slot) = walk.out.occurrence_effects.iter().position(|occurrence| {
                let existing = &walk.out.effects[occurrence.effect];
                occurrence.source_file == importer.path
                    && occurrence.path == walk.path
                    && existing.effect.operation == effect.operation
                    && existing.effect.request_assurance == effect.request_assurance
                    && match (&existing.effect.resource, &effect.resource) {
                        (ResourceExpr::Unresolved { .. }, _) => true,
                        (
                            ResourceExpr::Concrete {
                                identity:
                                    effinterp_proto::ResourceIdentity::Process {
                                        executable: existing,
                                        ..
                                    },
                            },
                            ResourceExpr::Concrete {
                                identity:
                                    effinterp_proto::ResourceIdentity::Process {
                                        executable: resolved,
                                        ..
                                    },
                            },
                        ) => existing == resolved,
                        _ => existing.effect.resource == effect.resource,
                    }
            }) {
                remove_composed_occurrence(walk.out, slot);
            }
            push_composed_effect(
                walk.out,
                EffectOccurrence {
                    effect,
                    source_file: importer.path.clone(),
                    path: walk.path.to_vec(),
                    assurance: walk.out.walk_assurance,
                    via_dispatch: walk.out.walk_via_dispatch.clone(),
                },
            );
        }
        return true;
    }
    let arguments = edge.resource_arguments();
    if let Some(effects) = linker.external_effects(module, member, &arguments) {
        for mut effect in effects {
            if !reserve_effect(walk.out, &walk.path) {
                break;
            }
            bind_external_necessity(walk, importer, edge, &mut effect);
            let subprocess = effect.operation.0 == "process.exec";
            let subprocess_resource = subprocess.then(|| effect.resource.clone());
            push_composed_effect(
                walk.out,
                EffectOccurrence {
                    effect,
                    source_file: importer.path.clone(),
                    path: walk.path.to_vec(),
                    assurance: walk.out.walk_assurance,
                    via_dispatch: walk.out.walk_via_dispatch.clone(),
                },
            );
            if subprocess {
                push_composed_boundary(
                    walk.out,
                    BoundaryOccurrence {
                        class: effinterp_proto::BoundaryClass::Unresolved,
                        reason: BoundaryReason::UNCOMPOSED_SUBPROCESS,
                        detail: format!("{module}.{member} spawns a subprocess"),
                        source_file: None,
                        callee: None,
                        domains: linker.subprocess_boundary_domains(),
                        affected_resource: subprocess_resource,
                        limit: None,
                        path: walk.path.to_vec(),
                        via_dispatch: walk.out.walk_via_dispatch.clone(),
                    },
                );
            }
        }
        return true;
    }
    let cross_module_detail = if member.contains('.') {
        format!("import target {module:?} is not an analyzed repo file for {module}.{member}")
    } else {
        format!("import target {module:?} is not an analyzed repo file")
    };
    let classification =
        if edge.external_inert.as_deref() == Some(format!("{module}.{member}").as_str()) {
            Some(ExternalCall::Inert)
        } else {
            linker.classify_external(walk.registry, module, member, Some(arguments.len()))
        };
    let (class, reason, detail, domains) = match classification {
        Some(ExternalCall::Modeled) => (
            effinterp_proto::BoundaryClass::Unmodeled,
            BoundaryReason::EXTERNAL_MODELED,
            format!("{module}.{member} is covered by an effect model"),
            Vec::new(),
        ),
        Some(ExternalCall::Inert) => (
            effinterp_proto::BoundaryClass::Unmodeled,
            BoundaryReason::EXTERNAL_INERT,
            format!("{module}.{member} is a known effect-free external call"),
            Vec::new(),
        ),
        // Exact evidence bounds an unmodeled external call to the domains
        // its module can reach; an unrecognized target stays broad.
        Some(ExternalCall::Unmodeled(domains)) => (
            effinterp_proto::BoundaryClass::Unmodeled,
            BoundaryReason::EXTERNAL_UNMODELED,
            format!("{module}.{member} is an unmodeled external call"),
            owned_domains(domains),
        ),
        None if walk.registry.linker(importer.lang).callbacks_escape()
            && edge
                .arguments
                .iter()
                .any(|argument| contains_callable(&argument.value)) =>
        {
            (
                effinterp_proto::BoundaryClass::Unresolved,
                BoundaryReason::new("escaped_callable"),
                format!("callable passed to unresolved import target {module:?}"),
                all_domains(),
            )
        }
        None => (
            effinterp_proto::BoundaryClass::Unresolved,
            BoundaryReason::CROSS_MODULE,
            cross_module_detail,
            all_domains(),
        ),
    };
    let resolved = domains.is_empty();
    push_composed_boundary(
        walk.out,
        BoundaryOccurrence {
            class,
            reason,
            detail,
            source_file: None,
            callee: None,
            domains,
            affected_resource: None,
            limit: None,
            path: walk.path.to_vec(),
            via_dispatch: walk.out.walk_via_dispatch.clone(),
        },
    );
    resolved
}

fn bind_external_necessity(
    walk: &mut CompositionWalk<'_>,
    importer: &ModuleFile,
    edge: &CallEdge,
    effect: &mut Effect,
) {
    if !walk.out.required {
        return;
    }
    let Some(function) = edge_origin_function(edge).and_then(|name| importer.function(name)) else {
        return;
    };
    let Some(site) = &edge.call_site else {
        return;
    };
    let Some(call) = function
        .calls
        .iter()
        .position(|candidate| candidate.call_site.as_ref() == Some(site))
    else {
        return;
    };
    // Use the frontend's occurrence-to-call mapping, not the external
    // model's existence or its resource precision, as reachability evidence.
    for (slot, at) in function.summary.control_flow.effects_at_calls() {
        if !charge_compose_step(walk.out, &walk.path) {
            return;
        }
        if at != call as u32 {
            continue;
        }
        let Some(proven) = function.summary.effects.get(slot as usize) else {
            continue;
        };
        if proven.operation == effect.operation
            && proven.resource == effect.resource
            && proven.attributes == effect.attributes
            && proven.realm == effect.realm
        {
            effect.modality = Modality::MustOnSuccess;
            return;
        }
    }
}
