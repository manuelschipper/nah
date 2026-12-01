use super::super::accumulation::{push_composed_boundary, push_dependency};
use super::super::{BoundaryOccurrence, Composition, CompositionWalk, ResolvedDecorator};
use crate::linker::Resolution;
use crate::module::{ModuleFile, ModuleRegistry};
use effinterp_engine::{Assurance, FunctionEntry};
use effinterp_proto::{BoundaryReason, CalleeReference};

/// A function's decorator gate opens only if every decorator resolves exactly
/// to an identity (or identity factory). A closed gate publishes its boundaries.
pub(super) fn apply_function_decorator_gate(
    walk: &mut CompositionWalk<'_>,
    target: &ModuleFile,
    func: &FunctionEntry,
    next_path: &[String],
) -> bool {
    if !func.decorator_gate.is_empty() {
        let open = func
            .decorator_gate
            .iter()
            .all(|callee| decorator_gate_opens(walk.registry, target, callee, walk.out));
        let resolved: Vec<_> = func
            .decorator_gate
            .iter()
            .map(|callee| ResolvedDecorator {
                source_file: target.path.clone(),
                callee: callee.clone(),
                function: func.name.clone(),
            })
            .collect();
        if !open {
            for boundary in func.summary.boundaries.iter().filter(|boundary| {
                boundary.reason == BoundaryReason::UNRESOLVED_DECORATOR
                    && resolved.iter().any(|resolved| {
                        resolved.matches_boundary(
                            &target.path,
                            boundary.callee.as_ref(),
                            boundary.detail.as_deref(),
                        )
                    })
            }) {
                push_composed_boundary(
                    walk.out,
                    BoundaryOccurrence {
                        class: boundary.class,
                        reason: boundary.reason.clone(),
                        detail: boundary.detail.clone().unwrap_or_default(),
                        source_file: Some(target.path.clone()),
                        callee: boundary.callee.clone(),
                        domains: boundary
                            .domains
                            .iter()
                            .map(|domain| domain.0.clone())
                            .collect(),
                        affected_resource: None,
                        limit: None,
                        path: next_path.to_vec(),
                        via_dispatch: walk.out.walk_via_dispatch.clone(),
                    },
                );
            }
            return false;
        }
        walk.out.resolved_decorators.extend(resolved);
    }
    true
}

fn decorator_gate_opens(
    registry: &ModuleRegistry,
    target: &ModuleFile,
    callee: &CalleeReference,
    out: &mut Composition,
) -> bool {
    if callee.module.is_empty() {
        return false;
    }
    let symbol = callee.symbol.strip_suffix("()").unwrap_or(&callee.symbol);
    let canonical = format!("{}.{}", callee.module, symbol);
    // Recover the written import alias; the linker owns ambiguity and re-exports.
    let written = target
        .summary
        .imports
        .iter()
        .chain(&target.summary.scoped_imports)
        .find_map(|binding| {
            let base = match &binding.imported {
                Some(imported) => format!(
                    "{}{}{}",
                    binding.module,
                    if binding.module.ends_with('.') {
                        ""
                    } else {
                        "."
                    },
                    imported
                ),
                None => binding.module.clone(),
            };
            if canonical == base {
                Some(binding.local.clone())
            } else {
                canonical
                    .strip_prefix(&format!("{base}."))
                    .map(|member| format!("{}.{}", binding.local, member))
            }
        });
    let Some(written) = written else {
        return false;
    };
    let Resolution::Targets(targets) = registry
        .linker(target.lang)
        .resolve_callee(registry, target, &written)
    else {
        return false;
    };
    for (file, _, _) in &targets {
        push_dependency(out, file.path.clone());
    }
    let [(file, name, Assurance::Exact)] = targets.as_slice() else {
        return false;
    };
    let required = if callee.symbol.ends_with("()") {
        effinterp_engine::DecoratorShape::IdentityFactory
    } else {
        effinterp_engine::DecoratorShape::Identity
    };
    file.function(name)
        .is_some_and(|function| function.decorator_shape == required)
}
