mod call_edges;
mod function_summaries;

use effinterp_proto::{BoundaryClass, BoundaryReason};
use syn::Item;

use crate::lang::frontend::nesting_budget_stop_boundary;
use crate::module_summary::{FunctionEntry, ImportBinding, ModuleSummary};
use crate::nesting_budget::NestingBudget;
use crate::summary::Summary;

use super::call_resolution::dispatch_types::{rust_dispatch_contracts, rust_dispatch_type_aliases};
use super::call_resolution::{RustUseResolver, collect_rust_functions, is_exported};
use super::control::has_drop_impl;
use super::macros::{entry_handoffs, handoff_call};
use super::value_facts::rust_value_facts;
use super::{RUST_DOMAINS, simple_boundary};
use call_edges::{collect_rust_function_call_edges, collect_rust_module_call_edges};
use function_summaries::infer_rust_function_summaries;

/// Summarize Rust callables even when their bodies are unreachable from main.
pub(super) fn summarize_ast(
    source: &str,
    file: &syn::File,
    value_limits: crate::ValueLimits,
    nesting: &NestingBudget,
) -> ModuleSummary {
    let uses = RustUseResolver::from_file(file, source);
    let fns = collect_rust_functions(file, &uses);
    let value_facts = rust_value_facts(
        std::iter::once("main").chain(fns.order.iter().map(String::as_str)),
        &fns,
        &uses,
        value_limits,
    );
    let mut summaries =
        infer_rust_function_summaries(&fns, &uses, &value_facts, value_limits, nesting);
    if has_drop_impl(file) {
        for summary in summaries.values_mut() {
            summary.control_flow = crate::control_flow::ControlFlow::widened();
            summary.boundaries.push(simple_boundary(
                BoundaryReason::UNRESOLVED_CALL,
                BoundaryClass::Unresolved,
                &RUST_DOMAINS,
                "Drop cleanup on normal return or unwinding",
            ));
        }
    }

    // Path-qualified cross-file calls add synthetic imports with whole paths for
    // `ModuleRegistry::resolve_rust_import`. Collect them alongside the call edges.
    let mut synthetic_imports: Vec<ImportBinding> = Vec::new();

    let mut functions: Vec<FunctionEntry> = Vec::new();
    for name in &fns.order {
        let (Some(summary), Some(f)) = (summaries.get(name), fns.get(name)) else {
            continue;
        };
        let collected = collect_rust_function_call_edges(
            f,
            &fns,
            &value_facts,
            name,
            &mut synthetic_imports,
            nesting,
        );
        let edges = collected.edges;
        let mut summary = summary.clone();
        summary.control_flow.bind_calls(&collected.sites);
        if collected.nesting_stopped {
            summary
                .boundaries
                .push(nesting_budget_stop_boundary(&RUST_DOMAINS, None));
        }
        functions.push(FunctionEntry {
            name: name.clone(),
            visibility: crate::CallableVisibility::Public,
            is_async: f.is_async,
            decorator_shape: Default::default(),
            decorator_gate: Vec::new(),
            summary,
            positional_param_count: None,
            calls: edges,
            callable_defaults: Vec::new(),
            parameter_type_narrowing: Vec::new(),
            returns_instances: f
                .ret_class
                .clone()
                .map(|c| vec![Some(c)])
                .unwrap_or_default(),
            return_types: f
                .ret_type
                .clone()
                .map(|ty| vec![Some(ty)])
                .unwrap_or_default(),
            return_bindings: Vec::new(),
            dispatch_impl: f.dispatch_impl.clone(),
            dispatch_signature: Some(f.dispatch_signature.clone()),
            lexical_span: None,
        });
    }

    // Execution starts at `fn main`; its direct calls are the roots a repository
    // composition follows across files (as with the Java/Go frontends). Static
    // and const initializers (`Lazy::new(|| ...)` closures included) run when
    // the module is used, so their calls join the module roots as may-effects.
    let collected_module_calls = collect_rust_module_call_edges(
        file,
        &uses,
        &fns,
        &value_facts,
        &mut synthetic_imports,
        nesting,
    );
    let mut module_calls = collected_module_calls.edges;
    let module_boundaries = if collected_module_calls.nesting_stopped {
        vec![nesting_budget_stop_boundary(&RUST_DOMAINS, None)]
    } else {
        Vec::new()
    };

    // `foo::bin!(crate_ident)` (and `main!`/`entry!`) writes `fn main` only
    // after expansion. With no source `fn main`, the handoff is the file's
    // execution root so composition can enter the named crate.
    if fns.get("main").is_none() {
        let handoffs = entry_handoffs(file);
        if !handoffs.is_empty() {
            let mut calls = Vec::new();
            for h in &handoffs {
                let (edge, import) = handoff_call(h);
                calls.push(edge);
                if !synthetic_imports
                    .iter()
                    .any(|i| i.local == import.local && i.module == import.module)
                {
                    synthetic_imports.push(import);
                }
            }
            functions.push(FunctionEntry {
                name: "main".to_string(),
                visibility: crate::CallableVisibility::Public,
                is_async: false,
                decorator_shape: Default::default(),
                decorator_gate: Vec::new(),
                summary: Summary::pure(),
                positional_param_count: None,
                calls: calls.clone(),
                callable_defaults: Vec::new(),
                parameter_type_narrowing: Vec::new(),
                returns_instances: Vec::new(),
                return_types: Vec::new(),
                return_bindings: Vec::new(),
                dispatch_impl: None,
                dispatch_signature: None,
                lexical_span: None,
            });
            module_calls.extend(calls);
        }
    }

    let mut imports = uses.imports();
    for binding in synthetic_imports {
        if !imports.iter().any(|i| i.local == binding.local) {
            imports.push(binding);
        }
    }

    let mut exported_definitions: Vec<_> = file
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Fn(function) if is_exported(&function.vis) => {
                Some(function.sig.ident.to_string())
            }
            Item::Struct(item) if is_exported(&item.vis) => Some(item.ident.to_string()),
            Item::Enum(item) if is_exported(&item.vis) => Some(item.ident.to_string()),
            Item::Trait(item) if is_exported(&item.vis) => Some(item.ident.to_string()),
            Item::Type(item) if is_exported(&item.vis) => Some(item.ident.to_string()),
            _ => None,
        })
        .map(|name| (name.clone(), name))
        .collect();
    exported_definitions.sort();
    exported_definitions.dedup();

    let module_control_flow = if file
        .items
        .iter()
        .any(|item| matches!(item, Item::Static(_) | Item::Const(_)))
    {
        crate::control_flow::ControlFlow::widened()
    } else if let Some(main) = functions.iter().find(|function| function.name == "main") {
        main.summary.control_flow.calls_only()
    } else {
        crate::control_flow::ControlFlow::empty_body()
    };
    let mut summary = ModuleSummary {
        linkage: crate::Linkage {
            explicit_exports: true,
            dispatch: crate::DispatchStyle::Trait,
            ..Default::default()
        },
        functions,
        module_calls,
        module_control_flow,
        module_boundaries,
        imports,
        exports: uses.exports(),
        exported_definitions,
        classes: fns.classes.clone(),
        dispatch_contracts: rust_dispatch_contracts(file, &uses),
        dispatch_type_aliases: rust_dispatch_type_aliases(file, &uses),
        ..Default::default()
    };
    crate::module_summary::set_effects_propagated(&mut summary, |edge| {
        !edge.callee.contains('.') && !edge.callee.contains("::")
    });
    summary
}
