//! Callable-surface extraction for cross-file Python composition.
//!
//! Execution analysis emits one file's plan; this module captures stored
//! function summaries, call edges, imports, and top-level execution surfaces.

mod body_capture;
mod callable_entries;
mod decorator_shapes;
mod fixpoint;

use std::cell::{Cell, RefCell};
use std::collections::HashSet;

use effinterp_proto::{Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, Subject};
use rustpython_parser::ast;

use super::PythonWalker;
use super::definitions::{
    PythonFunctionDef, collect_class_bases, collect_class_sets, collect_class_strings,
    collect_classes, collect_defs, collect_path_attrs,
};
use super::import_bindings::{extract_imports, partition_python_module_execution};
use super::name_bindings::rebound_body_names;
use super::registration::python_framework_roots;
use super::resolve::PythonImportNames;
use super::subprocess_launch::source_changes_cwd;
use crate::ScopeKey;
use crate::builder::PlanBuilder;
use crate::module_summary::ModuleSummary;
use crate::nest::Nest;

/// Iterations of the summary fixpoint before results are frozen (with
/// widening). Recursive functions converge within a few passes; the bound
/// guarantees termination regardless.
const MAX_SUMMARY_ITERATIONS: usize = 6;

// Nested captures carry full scope frames; bound native stack use independently
// of the number of statements in a callable.
const MAX_SUMMARY_DEPTH: usize = 16;

/// Extract this module's callable surface for cross-file composition: each
/// top-level function's parameterized summary and its direct user-function
/// call edges, plus the module's import bindings. The summaries reuse the
/// same fixpoint inference as execution analysis.
pub(super) fn summarize_ast(
    source: &str,
    suite: &ast::Suite,
    file: &str,
    scope: ScopeKey,
) -> ModuleSummary {
    // A throwaway analysis context: summary inference runs in capture mode and
    // stores source ranges in the capture instead of emitting plan nodes, so
    // nothing here reaches a real plan.
    let catalog = crate::models::Catalog::shared_builtin();
    let mut limits = crate::AnalysisLimits::default();
    let registration_scan =
        super::registration::fastapi_registrations(suite, file, limits.max_analysis_bytes);
    let (registration_spans, registration_limit) = match registration_scan {
        Ok(registrations) => (
            registrations
                .into_iter()
                .flat_map(|registration| registration.spans)
                .collect(),
            None,
        ),
        Err(limit) => (HashSet::new(), Some(limit)),
    };
    limits.max_python_nodes = crate::limits::invocation_node_limit(limits.max_python_nodes);
    let mut builder = PlanBuilder::new(
        Subject::Source {
            dialect: None,
            language: "python".into(),
            source: String::new(),
            cwd: None,
            context: Default::default(),
        },
        crate::engine_version(),
        catalog.model_set_id(),
        limits.clone(),
    );
    let budget = builder.budget();
    let nest = Nest {
        shell_prompt_hooks: false,
        execute_umask_uncertain: std::cell::Cell::new(false),
        search_path_unread_at_limit: std::cell::Cell::new(false),
        registration: None,
        path_platform: effinterp_proto::PathPlatform::Posix,
        source_origin: None,
        follow_root_js_dependencies: false,
        subject_source: None,
        script_origins: RefCell::new(vec![None]),
        source_value_producers: RefCell::new(vec![crate::nest::SourceValueFrame::default()]),
        current_script: RefCell::new(None),
        catalog: catalog.as_ref(),
        limits: &limits,
        budget: &budget,
        resolver: None,
        context: None,
        source_cwds: std::cell::RefCell::new(vec![Some(String::new())]),
        runtime_cwds: std::cell::RefCell::new(vec![Some(String::new())]),
        cwd_nodes: std::cell::RefCell::new(vec![None]),
        mounts: std::cell::RefCell::new(vec![Vec::new()]),
        environments: std::cell::RefCell::new(vec![std::collections::BTreeMap::new()]),
        environment_nodes: std::cell::RefCell::new(vec![std::collections::BTreeMap::new()]),
        environment_unsets: std::cell::RefCell::new(vec![Default::default()]),
        environment_concealed: std::cell::RefCell::new(vec![Default::default()]),
        environment_closed: std::cell::RefCell::new(vec![false]),
        independent_environment: Default::default(),
        source_resolution_disabled: Default::default(),
        sources_before_call: Default::default(),
        package_manifest: Default::default(),
        sql_routines: Default::default(),
        selected_source_inputs: std::cell::RefCell::new(Default::default()),
        resolved_invocation_sources: std::cell::RefCell::new(Default::default()),
        probed_sources: Default::default(),
        shell_arguments: std::cell::RefCell::new(None),
        shell_background_followup: Default::default(),
        physical_cwd: Default::default(),
        python_import_search: std::cell::RefCell::new(None),
        node_inline_module: std::cell::Cell::new(false),
        node_custom_loader: std::cell::Cell::new(false),
        ruby_include_roots: std::cell::RefCell::new(Vec::new()),
        php_include_paths: std::cell::RefCell::new(None),
        python_exec_imports: Default::default(),
        python_ignores_startup_environment: std::cell::Cell::new(false),
        python_imports: Default::default(),
        dependency_calls: Default::default(),
    };
    let mut defs: Vec<PythonFunctionDef> = Vec::new();
    collect_defs(suite, &mut defs);
    let (mut classes, attr_values) = collect_classes(suite);
    for class in &mut classes {
        let resource_aliases: Vec<_> = class
            .attr_params
            .iter()
            .map(|(attr, param)| (format!("self.{attr}"), param.clone()))
            .collect();
        class.attr_params.extend(resource_aliases);
    }
    let path_attrs = collect_path_attrs(&classes);
    let class_bases = collect_class_bases(&classes);
    let class_strings = collect_class_strings(suite);
    let class_sets = collect_class_sets(suite);
    let max_nodes = limits.max_python_nodes;
    let mut walker = PythonWalker {
        builder: &mut builder,
        nest: &nest,
        source,
        module_body: &[],
        proved_decode: None,
        condition_source: effinterp_proto::ConditionSource::new(source),
        cwd: None,
        cwd_node: None,
        chdir: None,
        scope: None,
        depth: 0,
        imports: PythonImportNames::default(),
        defs,
        summaries: std::collections::HashMap::new(),
        demand_summaries: false,
        summary_in_progress: HashSet::new(),
        summary_cycles: HashSet::new(),
        summary_refining: false,
        summary_spans: std::collections::HashMap::new(),
        summary_effect_sources: std::collections::HashMap::new(),
        decorated_summaries: std::collections::HashMap::new(),
        spawn_summaries: std::collections::HashMap::new(),
        consts: std::collections::HashMap::new(),
        shared_vars: HashSet::new(),
        const_concatenations: HashSet::new(),
        const_unbounded_strings: HashSet::new(),
        var_scope: std::collections::HashMap::new(),
        path_vars: HashSet::new(),
        branch_mixed_path_vars: HashSet::new(),
        concatenated_vars: HashSet::new(),
        unbounded_string_vars: HashSet::new(),
        collections: std::collections::HashMap::new(),
        widened_vars: HashSet::new(),
        sessions: std::collections::HashMap::new(),
        modeled_values: std::collections::HashMap::new(),
        literal_bytes: std::cell::RefCell::new(std::collections::HashMap::new()),
        opened_files: std::collections::HashMap::new(),
        write_handles: std::collections::HashMap::new(),
        logging: Default::default(),
        logging_functions: Default::default(),
        return_receivers: std::collections::HashMap::new(),
        connected_sockets: std::collections::HashMap::new(),
        stdin_connection: None,
        zero_loop_calls: std::collections::HashMap::new(),
        return_instances: std::collections::HashMap::new(),
        summary_instances: std::collections::HashMap::new(),
        instance_sequences: std::collections::HashMap::new(),
        capture: None,
        capture_condition_depth: 0,
        entered_callables: false,
        reported_unresolved: HashSet::new(),
        nodes_left: max_nodes,
        node_budget_hit: false,
        free_resource_parameter: Cell::new(false),
        walk_depth: 0,
        flow_vars: std::collections::HashMap::new(),
        stage_writer: crate::flow::ValueFlowStageWriter::default(),
        current_params: Vec::new(),
        current_function: None,
        current_path_params: HashSet::new(),
        current_class: None,
        framework_decorators: HashSet::new(),
        registration_spans,
        class_names: classes.iter().map(|c| c.name.clone()).collect(),
        class_bases,
        path_attrs,
        attr_values,
        class_strings,
        class_sets,
        class_set_vars: std::collections::HashMap::new(),
        instance_vars: std::collections::HashMap::new(),
        instance_attr_rebindings: std::collections::HashMap::new(),
        bound_vars: HashSet::new(),
        receiver_rebindings: HashSet::new(),
        pending_binds: None,
        discarded_call: None,
        source_changes_cwd: source_changes_cwd(source, None),
        eager_call: None,
        synchronous_call: None,
        deferred_containers: std::collections::HashMap::new(),
        deferred_vars: std::collections::HashMap::new(),
        pending_deferred_container: None,
        fact_file: file.to_string(),
        fact_scope: Some(scope),
        fact_function: String::new(),
        site_ordinal: Cell::new(0),
        site_origins: RefCell::new(std::collections::HashMap::new()),
        module_capture: false,
        execute_deferred: false,
        deferred_call: None,
        import_search: None,
        imported_summaries: std::collections::HashMap::new(),
        control_applications: Vec::new(),
        summary_requirements: std::collections::HashMap::new(),
        summary_stdout: std::collections::HashMap::new(),
        summary_flows: std::collections::HashMap::new(),
        summary_param_flows: std::collections::HashMap::new(),
        applied_param_flows: Vec::new(),
        argument_consumers: None,
        summary_writes: std::collections::HashMap::new(),
        summary_call_binding_access: Default::default(),
        applied_writes: Vec::new(),
        pending_writes: None,
        flow_elements: std::collections::HashMap::new(),
        summary_returns: std::collections::HashMap::new(),
        call_returns: std::collections::HashMap::new(),
        module_binds: HashSet::new(),
        module_names: HashSet::new(),
        environment_stages: std::collections::HashMap::new(),
        environment_holds: std::collections::HashMap::new(),
        environment_given: super::printed_environment::EnvironmentShape::Mapping,
        summary_environment: std::collections::HashMap::new(),
        default_values: std::collections::HashMap::new(),
        class_outer: Vec::new(),
        local_calls_applied: 0,
        environment_rewritten: false,
        written_environment: Default::default(),
        ipython: None,
    };
    walker.seed_import_bindings(suite);
    super::control::collect_bound(suite, &mut walker.module_binds);
    walker.module_names = rebound_body_names(suite, false);
    walker.module_names.extend(rebound_body_names(suite, true));
    walker.framework_decorators = python_framework_roots(
        suite,
        &walker.defs,
        &classes,
        &walker.imports,
        limits.max_analysis_bytes,
    )
    .1;
    walker.collect_consts(suite);
    walker.var_scope = walker.consts.clone();
    walker.concatenated_vars = walker.const_concatenations.clone();
    walker.unbounded_string_vars = walker.const_unbounded_strings.clone();
    walker.infer_module_callable_summaries();

    let mut functions = walker.capture_python_callable_entries();

    // Calls made by the module's own top-level execution (a def statement is
    // not descended, so only executed top-level calls are captured). Statements
    // under an `if __name__ == "__main__":` guard run only when the file is the
    // entrypoint, and a TYPE_CHECKING block never runs, so top-level statements
    // are partitioned before capture.
    let (import_stmts, main_stmts) = partition_python_module_execution(suite);
    walker.module_capture = true;
    let mut module_cap = walker.capture_summary_body(&import_stmts, "", 0);
    walker.receiver_rebindings = module_cap.rebound_callables.clone();
    let main_start = walker.site_ordinal.get();
    let main_cap = walker.capture_summary_body(&main_stmts, "", main_start);
    module_cap
        .rebound_callables
        .extend(main_cap.rebound_callables);
    let main_calls = main_cap.calls;
    let main_control_flow = main_cap.control_flow;
    module_cap.boundaries.extend(main_cap.boundaries);
    walker.module_capture = false;

    let (mut imports, scoped_imports, import_bound) = extract_imports(suite);
    functions.retain(|function| !import_bound.contains(&function.name));
    classes.retain(|class| !import_bound.contains(&class.name));
    // Python module-level imports are attributes of the module and can be
    // imported by consumers, including package `__init__.py` forwarding.
    let exports = imports.clone();
    // Conditional star bindings are duplicated only to retain ambiguity in
    // the export walk; ordinary import traversal still visits the module once.
    imports.dedup();
    let mut summary = ModuleSummary {
        linkage: crate::Linkage {
            wildcard_excludes_private: true,
            ordered_wildcard_overrides: true,
            ..Default::default()
        },
        functions,
        module_calls: module_cap.calls,
        module_control_flow: module_cap.control_flow,
        module_effects: module_cap.effects,
        module_transfers: module_cap.transfers,
        module_boundaries: module_cap
            .boundaries
            .into_iter()
            .filter(|boundary| {
                boundary.limit.is_some()
                    || boundary.reason == effinterp_proto::BoundaryReason::CROSS_MODULE
            })
            .collect(),
        main_calls,
        main_control_flow,
        imports,
        module_loads: Vec::new(),
        load_path_roots: Vec::new(),
        scoped_imports,
        exports,
        exported_definitions: Vec::new(),
        module_values: walker
            .defs
            .iter()
            .filter(|def| {
                def.parent.is_none()
                    && def.owner.is_none()
                    && !module_cap.rebound_callables.contains(&def.name)
            })
            .map(|def| {
                (
                    def.name.clone(),
                    crate::SemanticValue::callable(def.name.clone()),
                )
            })
            .collect(),
        module_value_rebindings: Default::default(),
        classes,
        dispatch_contracts: Vec::new(),
        dispatch_type_aliases: Vec::new(),
    };
    if let Some(limit) = registration_limit {
        summary.module_boundaries.push(Boundary {
            reason: BoundaryReason::LIMIT_SATURATED,
            class: BoundaryClass::Limit,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: super::DOMAINS
                .iter()
                .map(|domain| Domain::new(*domain))
                .collect(),
            provenance: Vec::new(),
            limit: Some(limit.into()),
            detail: Some("registration evidence exceeds byte budget".into()),
        });
    }
    let gated: HashSet<_> = summary
        .functions
        .iter()
        .filter(|function| !function.decorator_gate.is_empty())
        .map(|function| function.name.clone())
        .collect();
    crate::module_summary::set_effects_propagated(&mut summary, |edge| {
        !gated.contains(&edge.callee)
    });
    summary
}
