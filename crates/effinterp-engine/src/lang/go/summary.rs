//! Go module summary assembly and bounded function summary inference.

use std::collections::{BTreeSet, HashMap, HashSet};

use effinterp_proto::ResourceExpr;
use gosyn::ast::File;

use crate::builder::PlanBuilder;
use crate::control_flow::{ControlFact, ControlFlow, SiteFacts};
use crate::limits::DEFAULT_MAX_GO_NODES;
use crate::module_summary::{DispatchContract, FunctionEntry, ModuleSummary};
use crate::summary::Summary;
use crate::value::unresolved_resource;
use crate::{ScopeKey, SemanticValue, join_branches};

use super::call_edges::collect_go_call_edges;
use super::callable_declarations::{GoCallable, collect_go_callables, go_init_names};
use super::control;
use super::declared_types::{collect_go_classes, declared_go_type_names, go_struct_field_types};
use super::dispatch_contracts::{
    go_dispatch_contracts, go_dispatch_signatures, go_dispatch_type_aliases, go_return_types,
};
use super::imports::{GoImports, collect_go_imports, go_import_bindings};
use super::package_values::{GoPackageValues, collect_go_package_initializers};
use super::returned_instances::{go_return_bindings, go_returned_instances};
use super::storage_writes::rebindings::collect_go_package_rebindings;
use super::walk_output::{GoSummaryCapture, GoWalkOutput};
use super::walker::GoWalker;

/// Summary fixpoint iterations before freezing (recursion terminates anyway).
const MAX_SUMMARY_ITERS: usize = 5;

/// Assemble the repository summary with module initialization and the selected main kept separate.
pub(super) fn summarize_ast(
    source: &str,
    file: &gosyn::ast::File,
    fact_file: &str,
    fact_scope: ScopeKey,
    value_limits: crate::ValueLimits,
) -> ModuleSummary {
    let imports = collect_go_imports(file);
    let funcs = collect_go_callables(file);
    let package = match &fact_scope {
        ScopeKey::GoPackage { key } => key.as_str(),
        _ => file.pkg_name.name.as_str(),
    };
    let dispatch_contracts = go_dispatch_contracts(file, &imports, package);
    let dispatch_signatures = go_dispatch_signatures(file, &imports, package);
    let return_types = go_return_types(file, &imports, package, fact_file);
    let summaries = infer_go_function_summaries(
        source,
        &imports,
        &funcs,
        &[],
        Some(file),
        fact_file,
        Some(&fact_scope),
        None,
        value_limits,
    );
    let functions: Vec<FunctionEntry> = funcs
        .iter()
        .filter_map(|(name, f)| {
            let mut summary = summaries.get(name)?.clone();
            let (calls, sites) = collect_go_call_edges(
                source,
                &imports,
                &funcs,
                &summaries,
                f,
                Some(file),
                fact_file,
                &fact_scope,
                name,
                value_limits,
            );
            summary.control_flow.bind_calls(&sites);
            Some(FunctionEntry {
                name: name.clone(),
                visibility: crate::CallableVisibility::Public,
                is_async: false,
                decorator_shape: Default::default(),
                decorator_gate: Vec::new(),
                summary,
                positional_param_count: None,
                calls,
                callable_defaults: Vec::new(),
                parameter_type_narrowing: Vec::new(),
                returns_instances: go_returned_instances(&f.body),
                return_types: return_types.get(name).cloned().unwrap_or_default(),
                return_bindings: go_return_bindings(&f.body),
                dispatch_impl: None,
                dispatch_signature: dispatch_signatures.get(name).cloned(),
                lexical_span: None,
            })
        })
        .collect();

    // Execution roots the repository composition follows: package-variable
    // initializers and init() bodies here, with main() kept separately so only
    // the selected entrypoint's main runs.
    let (mut initializer, module_values) = collect_go_package_initializers(
        source,
        &imports,
        &funcs,
        &summaries,
        file,
        fact_file,
        &fact_scope,
        value_limits,
    );
    let mut module_calls = std::mem::take(&mut initializer.edges);
    for name in go_init_names(file) {
        if let Some(function) = functions.iter().find(|function| function.name == name) {
            // An init() that exhausted the node cap still owes its limit
            // boundary to the module initializer that runs it.
            initializer.boundaries.extend(
                function
                    .summary
                    .boundaries
                    .iter()
                    .filter(|boundary| boundary.limit.as_deref() == Some("max_go_nodes"))
                    .cloned(),
            );
            let base = module_calls.len() as u32;
            let requirements = initializer
                .control
                .requirements(&function.summary.control_flow);
            initializer.control.register(
                source,
                true,
                control::body_span(&funcs[&name].body),
                SiteFacts::call(&requirements, |fact| match fact {
                    ControlFact::Call(slot) => Some(ControlFact::Call(base + slot)),
                    ControlFact::CallSuccess(slot) => Some(ControlFact::CallSuccess(base + slot)),
                    ControlFact::Effect(_) => None,
                }),
            );
            module_calls.extend(function.calls.iter().cloned());
        }
    }
    let main = functions.iter().find(|function| function.name == "main");
    let main_calls = main
        .map(|function| function.calls.clone())
        .unwrap_or_default();
    let main_control_flow = main
        .map(|function| function.summary.control_flow.calls_only())
        .unwrap_or_else(ControlFlow::empty_body);
    let module_control_flow = initializer
        .control
        .leave(0)
        .expect("module capture frame")
        .flow;

    let mut ordered: Vec<FunctionEntry> = functions;
    ordered.sort_by(|a, b| a.name.cmp(&b.name));
    let mut imports_out = go_import_bindings(&imports);
    imports_out.sort_by(|a, b| a.local.cmp(&b.local));
    let mut summary = ModuleSummary {
        linkage: crate::Linkage {
            dispatch: crate::DispatchStyle::Structural,
            ..Default::default()
        },
        functions: ordered,
        module_calls,
        module_effects: initializer.effects,
        module_transfers: initializer.transfers,
        module_boundaries: initializer
            .boundaries
            .into_iter()
            .filter(|boundary| boundary.limit.is_some())
            .collect(),
        main_calls,
        main_control_flow,
        module_control_flow,
        imports: imports_out,
        module_values,
        module_value_rebindings: collect_go_package_rebindings(file),
        classes: collect_go_classes(file),
        dispatch_contracts,
        dispatch_type_aliases: go_dispatch_type_aliases(file, &imports, package),
        ..Default::default()
    };
    for function in &mut summary.functions {
        if function.name.starts_with("init#") || function.name.starts_with("func#") {
            function.visibility = crate::CallableVisibility::Internal;
        }
    }
    crate::module_summary::set_effects_propagated(&mut summary, |edge| {
        !edge.callee.contains('.') && !edge.callee.contains("::")
    });
    summary
}

/// Infer function summaries in name order, with each round reading the preceding round.
#[allow(clippy::too_many_arguments)]
pub(super) fn infer_go_function_summaries(
    source: &str,
    imports: &GoImports,
    funcs: &HashMap<String, GoCallable>,
    dispatch_contracts: &[DispatchContract],
    package_file: Option<&File>,
    fact_file: &str,
    fact_scope: Option<&ScopeKey>,
    mut analysis_budget: Option<(&mut PlanBuilder, &crate::nest::Budget)>,
    value_limits: crate::ValueLimits,
) -> HashMap<String, Summary> {
    let condition_source = effinterp_proto::ConditionSource::new(source);
    let mut summaries: HashMap<String, Summary> =
        funcs.keys().map(|n| (n.clone(), Summary::pure())).collect();
    let mut ordered_funcs: Vec<_> = funcs.iter().collect();
    ordered_funcs.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
    for _ in 0..MAX_SUMMARY_ITERS {
        let mut next = summaries.clone();
        let mut changed = false;
        for &(name, f) in &ordered_funcs {
            let _walk = crate::limits::summary_walk();
            let param_env: HashMap<String, ResourceExpr> = f
                .params
                .iter()
                .map(|p| (p.clone(), ResourceExpr::Parameter { name: p.clone() }))
                .collect();
            let mut cap = GoSummaryCapture::default();
            let mut w = GoWalker {
                value_limits,
                source,
                condition_source: &condition_source,
                conditions: Vec::new(),
                out: GoWalkOutput::Capture(&mut cap),
                analysis_budget: analysis_budget
                    .as_mut()
                    .map(|(builder, budget)| (&mut **builder, *budget)),
                imports,
                funcs,
                summaries: &summaries,
                params: param_env,
                local_types: f.types.clone(),
                dispatch_contracts,
                scope: None,
                following: HashSet::from([name.clone()]),
                entered_callables: HashSet::new(),
                callback_roots: BTreeSet::new(),
                struct_fields: package_file.map(go_struct_field_types).unwrap_or_default(),
                package_constants: HashMap::new(),
                package_types: HashMap::new(),
                collect_edges: false,
                capture_external_effects: false,
                binds_next_call: Vec::new(),
                current_binds: Vec::new(),
                nodes: 0,
                max_nodes: crate::limits::invocation_node_limit(DEFAULT_MAX_GO_NODES),
                walk_depth: 0,
                truncated: false,
                fact_file: fact_file.to_string(),
                fact_scope: fact_scope.cloned(),
                fact_function: name.clone(),
                repo_types: package_file.map(declared_go_type_names).unwrap_or_default(),
                site_ordinal: 0,
                package_vars: HashSet::new(),
                local_origins: HashMap::new(),
                instance_aliases: HashMap::new(),
                construction_origins: HashMap::new(),
                bound_vars: HashSet::new(),
                local_vars: f.locals.clone(),
                channel_values: f
                    .params
                    .iter()
                    .map(|name| (name.clone(), unresolved_resource("filesystem")))
                    .collect(),
                resource_values: HashMap::new(),
                values: f
                    .params
                    .iter()
                    .map(|name| (name.clone(), SemanticValue::parameter(name)))
                    .collect(),
                local_scopes: Vec::new(),
                pending_writes: Vec::new(),
                address_aliases: HashMap::new(),
                reassigned_scopes: Vec::new(),
                aliased_scopes: Vec::new(),
                called_scopes: Vec::new(),
                escaped_scopes: Vec::new(),
                control_applications: Vec::new(),
            };
            if let Some(file) = package_file {
                w.bind_go_package_values(file, GoPackageValues::Constants);
            }
            w.control_enter(&f.body);
            w.walk_go_block(&f.body);
            w.control_leave();
            let returns =
                (!cap.returns.is_empty()).then(|| join_branches(cap.returns.clone(), value_limits));
            let summary = Summary {
                control_flow: cap.flow,
                params: f.params.clone(),
                effects: cap.effects,
                effect_models: Vec::new(),
                transfers: cap.transfers,
                returns,
                boundaries: cap.boundaries,
                coverage: cap.coverage,
            };
            if next.get(name) != Some(&summary) {
                changed = true;
            }
            next.insert(name.clone(), summary);
        }
        summaries = next;
        if !changed {
            break;
        }
    }
    summaries
}
