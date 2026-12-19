//! Per-file callable-surface extraction for cross-module analysis.
//!
//! Where [`super::JsFrontend`] produces a single file's execution plan
//! (inlining calls into local functions), this extractor produces a stored
//! [`Summary`](crate::summary::Summary) for each top-level function plus the module's import bindings,
//! so the repository index can link and compose calls across files.
//!
//! The two differ deliberately in how they treat a call to another function.
//! The execution walk inlines it; the extractor records it as a [`CallEdge`](crate::module_summary::CallEdge)
//! — a call to a local name, an imported binding, or an `obj.member` — leaving
//! resolution to the repository. Only calls that resolve to a *modeled* effect
//! API (fs, child_process, http, fetch, process.env) contribute effects to the
//! summary; every other call becomes a call edge for cross-file linking.

mod class_methods;
mod commonjs_exports;
mod exported_definitions;
mod fixed_arrays;
mod function_definitions;
mod import_bindings;
mod object_methods;
mod reference_bindings;
mod summary_walk;

use std::collections::HashSet;

use oxc_ast::ast::Program;
use oxc_ast_visit::Visit;

use self::class_methods::summarize_js_classes;
use self::commonjs_exports::commonjs_exports;
use self::exported_definitions::{alias_default_export, local_exported_definitions};
use self::fixed_arrays::collect_fixed_arrays;
use self::function_definitions::{KnownBodies, KnownBody, collect_js_function_definitions};
use self::import_bindings::collect_import_bindings;
use self::object_methods::{summarize_module_object_methods, summarize_returned_object_methods};
use self::reference_bindings::collect_reference_bindings;
use self::summary_walk::{summarize_js_function, summarize_js_module_body};
use super::bindings::Bindings;
use super::callback_dispatch::throws_reject;
use super::guard_regions::js_guard_regions;
use super::identifier_references::{global_reference_spans, readonly_write_spans};
use super::resolve;
use super::summary_load_sites::{LoadSites, summary_module_loads};
use crate::ScopeKey;
use crate::module_summary::{ClassEntry, FunctionEntry, ModuleSummary};

/// Bound on `const a = b` alias hops followed to a function.
const MAX_ALIAS_HOPS: u32 = 8;

/// Distinct argument bindings expanded per callback body before the rest
/// stay unresolved.
const MAX_CALLBACK_EXPANSIONS: usize = 4;

/// Bound on statement nesting while collecting function definitions, matching
/// the execution walk's collector.
const MAX_FN_COLLECT_DEPTH: u32 = 8;

pub(super) fn summarize_ast(
    source: &str,
    program: &Program<'_>,
    file: &str,
    _scope: ScopeKey,
) -> ModuleSummary {
    // This module's spans are not the calling program's.
    let _literal_environment = resolve::JsLiteralEnvironmentScope::enter(None);
    let mut bindings = Bindings::default();
    let semantic = oxc_semantic::SemanticBuilder::new().build(program).semantic;
    if source.len() as u64 <= crate::AnalysisLimits::default().max_causal_pairs {
        bindings.readonly_writes = readonly_write_spans(&semantic);
    }
    bindings.reference_bindings = collect_reference_bindings(&semantic);
    bindings.fixed_arrays = collect_fixed_arrays(&semantic);
    bindings.global_process_spans = global_reference_spans(&semantic, "process");
    bindings.runtime_code_spans = ["eval", "Function"]
        .into_iter()
        .flat_map(|name| global_reference_spans(&semantic, name))
        .collect();
    bindings.runtime_text_spans = super::bindings::TEXT_GLOBALS
        .into_iter()
        .flat_map(|name| global_reference_spans(&semantic, name))
        .collect();
    bindings.throws_reject = throws_reject(program, source);
    bindings.source_digest =
        effinterp_proto::stable_hash(effinterp_proto::CONDITION_SOURCE_HASH_DOMAIN, &source);
    bindings.require_shadowed = semantic
        .scoping()
        .get_root_binding("require".into())
        .is_some();
    let module_loads = summary_module_loads(program, &semantic, bindings.require_shadowed);
    bindings.loaded_literals = module_loads.loaded_literals.clone();
    bindings.loader_uses = module_loads.loader_uses();
    bindings.bound_require_spans = super::module_load::bound_require_spans(&semantic);
    bindings.visit_program(program);
    resolve::bind_js_local_references(&semantic, &mut bindings);
    bindings.guards = js_guard_regions(program, source, bindings.throws_reject, &bindings);
    bindings.dynamic_imports = resolve::JsDynamicImportFacts::collect(program);

    let mut imports = collect_import_bindings(program, &semantic);
    let load_sites = LoadSites::collect(program, &module_loads, &bindings.dynamic_imports);
    let (commonjs_local, commonjs_forwards) = commonjs_exports(program, &imports.global_require);
    imports.record_commonjs_exports(commonjs_local, commonjs_forwards);

    // Module-level path constants, so a return like `path.join(BASE, t)`
    // resolves `BASE`. Summaries are file-relative, so there is no cwd.
    let consts = resolve::collect_js_path_constants(program, None, None, &bindings);

    let top_fns = collect_js_function_definitions(program);
    let mut known_bodies = KnownBodies::new();
    for function in &top_fns {
        known_bodies
            .entry(function.name.clone())
            .or_default()
            .push(KnownBody {
                body: function.body,
                formals: function.formal_params,
                process_scope: function.process_scope,
            });
    }
    let (returned_functions, returned_object_producers) =
        summarize_returned_object_methods(&top_fns, &bindings, &consts, &known_bodies, file);
    let returned_methods: HashSet<String> = returned_functions
        .iter()
        .map(|function| function.name.clone())
        .collect();
    let mut functions: Vec<FunctionEntry> = top_fns
        .iter()
        .map(|f| {
            summarize_js_function(
                f,
                &bindings,
                &consts,
                &known_bodies,
                &returned_methods,
                file,
            )
        })
        .collect();
    for function in &mut functions {
        if returned_object_producers.contains(&function.name) {
            function.returns_instances = vec![Some(function.name.clone())];
        }
    }
    functions.extend(returned_functions);
    functions.extend(summarize_module_object_methods(
        program,
        &imports.bound,
        &bindings,
        &consts,
        &known_bodies,
        file,
    ));
    let mut classes = summarize_js_classes(
        program,
        &mut functions,
        &bindings,
        &consts,
        &known_bodies,
        file,
    );
    let producer_classes: Vec<_> = returned_object_producers
        .into_iter()
        .filter(|producer| !classes.iter().any(|class| class.name == *producer))
        .map(|name| ClassEntry {
            name,
            ..Default::default()
        })
        .collect();
    classes.extend(producer_classes);
    alias_default_export(program, &mut functions, &mut classes);
    let exported_definitions = local_exported_definitions(
        program,
        &imports.local_exports,
        &imports.exported_declarations,
        &functions,
        &classes,
    );

    let (
        module_calls,
        module_effects,
        module_transfers,
        module_control_flow,
        mut module_boundaries,
    ) = summarize_js_module_body(program, &imports.bound, &bindings, &known_bodies, file);

    let (mut import_bindings, export_bindings, module_loads) =
        imports.finish_import_bindings(&functions);

    let mut scoped_imports = bindings.dynamic_imports.scoped_imports.clone();
    load_sites.apply(
        &mut import_bindings,
        &mut scoped_imports,
        &mut functions,
        &mut module_boundaries,
    );

    ModuleSummary {
        linkage: crate::Linkage {
            explicit_exports: true,
            eager_async_calls: true,
            wildcard_excluded_names: vec!["default".to_string()],
            ..Default::default()
        },
        functions,
        module_calls,
        module_effects,
        module_transfers,
        module_control_flow,
        module_boundaries,
        imports: import_bindings,
        module_loads,
        scoped_imports,
        exports: export_bindings,
        exported_definitions,
        classes,
        ..Default::default()
    }
}
