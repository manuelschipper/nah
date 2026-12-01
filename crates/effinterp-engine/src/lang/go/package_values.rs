//! The Go package bindings visible while walking initializers and functions.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use gosyn::ast::{Declaration, Expression, File};

use crate::control_flow::{ControlCaps, ControlExit, SiteFacts};
use crate::limits::DEFAULT_MAX_GO_NODES;
use crate::summary::Summary;
use crate::{ScopeKey, SemanticValue};

use super::callable_declarations::{GoCallable, go_init_names};
use super::control;
use super::declared_types::{declared_go_type_names, go_named_type, go_struct_field_types};
use super::imports::GoImports;
use super::returned_instances::go_constructed_class;
use super::string_literals::unquote_go_string;
use super::walk_output::{GoSummaryCapture, GoWalkOutput};
use super::walker::GoWalker;

/// Which package-level values a walk may read as exact.
///
/// A package `var`'s initializer describes only its declaration: any file of
/// the package may assign the name before the walked function runs, and a
/// single-file walk cannot see its siblings. So a function walk reads constants
/// only, and leaves a variable for composition, which knows the whole package
/// and refuses to substitute a name the package rebinds. The walk over the
/// package initializers themselves reads both, so the file still publishes each
/// variable's declared value for composition to judge.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum GoPackageValues {
    Constants,
    Declarations,
}

impl GoWalker<'_, '_> {
    /// Walk Go package initializers before entry bodies, keeping constants for later calls.
    pub(super) fn walk_go_package_initializers(&mut self, file: &File) {
        self.bind_go_package_values(file, GoPackageValues::Declarations);
        let variables: HashSet<_> = go_package_var_names(file).into_iter().collect();
        self.package_constants = self
            .values
            .iter()
            .filter(|(name, _)| !variables.contains(*name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        self.package_types = self.local_types.clone();
        for decl in &file.decl {
            if let Declaration::Variable(v) = decl {
                for spec in &v.specs {
                    if spec.values.is_empty()
                        && let Some(ty) = spec.typ.as_ref().and_then(go_named_type)
                    {
                        for name in &spec.name {
                            self.record_declared_construction(&name.name, &ty);
                        }
                    }
                    for (name, value) in spec.name.iter().zip(&spec.values) {
                        self.record_construction(&name.name, value);
                    }
                    for value in &spec.values {
                        self.walk_go_expression(value);
                    }
                }
            }
        }
    }

    /// Bind package-level declared and constructed types for function walks.
    pub(super) fn bind_go_package_values(&mut self, file: &File, values: GoPackageValues) {
        for decl in &file.decl {
            let Declaration::Variable(v) = decl else {
                continue;
            };
            for spec in &v.specs {
                let decl_ty = spec.typ.as_ref().and_then(go_named_type);
                self.package_vars
                    .extend(spec.name.iter().map(|id| id.name.clone()));
                for (id, value) in spec.name.iter().zip(&spec.values) {
                    if self.local_vars.contains(&id.name) {
                        continue;
                    }
                    if let Some(ty) = go_constructed_class(value)
                        .or_else(|| self.assigned_class(value))
                        .or_else(|| decl_ty.clone())
                    {
                        self.local_types.insert(id.name.clone(), ty);
                    }
                }
                if spec.values.is_empty()
                    && let Some(ty) = &decl_ty
                {
                    for id in &spec.name {
                        if !self.local_vars.contains(&id.name) {
                            self.local_types.insert(id.name.clone(), ty.clone());
                        }
                    }
                }
            }
        }
        for decl in &file.decl {
            match decl {
                Declaration::Variable(declaration) => {
                    for spec in &declaration.specs {
                        self.package_vars
                            .extend(spec.name.iter().map(|id| id.name.clone()));
                        if values != GoPackageValues::Declarations {
                            continue;
                        }
                        for (id, value) in spec.name.iter().zip(&spec.values) {
                            if !self.local_vars.contains(&id.name) {
                                self.bind_go_semantic_value(&Expression::Ident(id.clone()), value);
                            }
                        }
                    }
                }
                Declaration::Const(declaration) => {
                    // A const spec that omits its expression list repeats the
                    // previous one (`const ( first = "/x"; second )`). Only a
                    // plain literal is repeated: `const ( a = iota; b )` gives
                    // b a value of its own.
                    let mut carried: &[Expression] = &[];
                    for spec in &declaration.specs {
                        self.package_vars
                            .extend(spec.name.iter().map(|id| id.name.clone()));
                        let values = if spec.values.is_empty() {
                            if !carried.iter().all(|v| matches!(v, Expression::BasicLit(_))) {
                                continue;
                            }
                            carried
                        } else {
                            carried = &spec.values;
                            &spec.values
                        };
                        for (id, value) in spec.name.iter().zip(values) {
                            if !self.local_vars.contains(&id.name) {
                                self.bind_go_semantic_value(&Expression::Ident(id.clone()), value);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Capture package initializers along with import exit sites, leaving init bodies to summary assembly.
#[allow(clippy::too_many_arguments)]
pub(super) fn collect_go_package_initializers(
    source: &str,
    imports: &GoImports,
    funcs: &HashMap<String, GoCallable>,
    summaries: &HashMap<String, Summary>,
    file: &File,
    fact_file: &str,
    fact_scope: &ScopeKey,
    value_limits: crate::ValueLimits,
) -> (GoSummaryCapture, BTreeMap<String, SemanticValue>) {
    let _walk = crate::limits::summary_walk();
    let mut cap = GoSummaryCapture::default();
    let limits = crate::AnalysisLimits::default();
    let imported: Vec<_> = file
        .imports
        .iter()
        .filter(|import| !crate::external::is_go_stdlib(&unquote_go_string(&import.path.value)))
        .collect();
    let import_spans: Vec<_> = imported
        .iter()
        .map(|import| control::import_span(import))
        .collect();
    let bodies: Vec<_> = go_init_names(file)
        .iter()
        .filter_map(|name| funcs.get(name).map(|f| &f.body))
        .collect();
    cap.control.enter(
        source,
        true,
        Default::default(),
        0,
        0,
        None,
        ControlCaps {
            nodes: limits.max_causal_nodes,
            work: limits.max_causal_pairs,
        },
        |graph| control::build_program(graph, file, &import_spans, &bodies),
    );
    for import in imported {
        cap.control.register(
            source,
            true,
            control::import_span(import),
            SiteFacts {
                exit: Some(ControlExit::Import {
                    module: unquote_go_string(&import.path.value),
                }),
                ..SiteFacts::known(Vec::new())
            },
        );
    }
    let condition_source = effinterp_proto::ConditionSource::new(source);
    let mut w = GoWalker {
        value_limits,
        source,
        condition_source: &condition_source,
        conditions: Vec::new(),
        out: GoWalkOutput::Capture(&mut cap),
        analysis_budget: None,
        imports,
        funcs,
        summaries,
        params: HashMap::new(),
        local_types: HashMap::new(),
        dispatch_contracts: &[],
        scope: None,
        following: HashSet::new(),
        entered_callables: HashSet::new(),
        callback_roots: BTreeSet::new(),
        struct_fields: go_struct_field_types(file),
        package_constants: HashMap::new(),
        package_types: HashMap::new(),
        collect_edges: true,
        capture_external_effects: true,
        binds_next_call: Vec::new(),
        current_binds: Vec::new(),
        nodes: 0,
        max_nodes: crate::limits::invocation_node_limit(DEFAULT_MAX_GO_NODES),
        walk_depth: 0,
        truncated: false,
        fact_file: fact_file.to_string(),
        fact_scope: Some(fact_scope.clone()),
        fact_function: String::new(),
        repo_types: declared_go_type_names(file),
        site_ordinal: 0,
        package_vars: HashSet::new(),
        local_origins: HashMap::new(),
        instance_aliases: HashMap::new(),
        construction_origins: HashMap::new(),
        bound_vars: HashSet::new(),
        local_vars: HashSet::new(),
        channel_values: HashMap::new(),
        resource_values: HashMap::new(),
        values: HashMap::new(),
        local_scopes: Vec::new(),
        pending_writes: Vec::new(),
        address_aliases: HashMap::new(),
        reassigned_scopes: Vec::new(),
        aliased_scopes: Vec::new(),
        called_scopes: Vec::new(),
        escaped_scopes: Vec::new(),
        control_applications: Vec::new(),
    };
    w.walk_go_package_initializers(file);
    let values = w
        .package_vars
        .iter()
        .filter_map(|name| {
            w.values
                .get(name)
                .cloned()
                .map(|value| (name.clone(), value))
        })
        .collect();
    drop(w);
    (cap, values)
}

/// The package-level `var` names this file declares. A `const` is not one:
/// Go forbids assigning it, so its declared value is the package's value.
pub(super) fn go_package_var_names(file: &File) -> Vec<String> {
    file.decl
        .iter()
        .filter_map(|decl| match decl {
            Declaration::Variable(variable) => Some(variable),
            _ => None,
        })
        .flat_map(|variable| &variable.specs)
        .flat_map(|spec| &spec.name)
        .map(|id| id.name.clone())
        .collect()
}
