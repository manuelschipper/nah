//! JavaScript module load classification.
//!
//! Static `import` and `export ... from`, `import()`, `require` and its
//! aliases, `.call` / `.apply` / `.bind` (also when read off the loader and
//! later invoked on it), `module.require`, `createRequire`, and
//! `require.resolve` followed by a load are classified here. The effect
//! walk follows a module this classification names, and records a dependency
//! gap for every other loader use. A shape the owner does not know how to
//! name is a gap, so a decision cannot claim full coverage of a module it
//! did not read.
//!
//! An ordinary method named `call` or `apply` is not a loader use.
//!
//! Where production reads it: the effect walk
//! (`JsWalker::follow_module` in `ast_visit/module_dependencies.rs`)
//! follows each named module through `Nest::follow_js_dependency`
//! (`crate::nest::dependency_sources`), which finds the file by a modeled
//! path search whose limits it states; a repository module summary
//! (`summary_load_sites::LoadSites`) records each named module as an import
//! and each unnamed load as a gap, and its body walk takes every
//! `loader_uses` call as a load rather than a call edge; and effect-API
//! resolution, in the walk and in summaries, reads `loaded_literals`, so
//! `require.call(null, 'fs').rmSync` is `fs`.
//!
//! Narrower recognizers of a literal load remain outside this owner:
//! `resolve::require_module` names the API module a value is bound to,
//! `resolve::JsDynamicImportFacts` binds a literal `import()`'s namespace to
//! the names its callback receives, and the summary's `JsImportCollector`
//! (`summarize/import_bindings.rs`) binds the names a `require('literal')` declares.
//! `LoadSites` adds every other load this owner names.

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::Expression;
use oxc_semantic::SymbolId;

use self::loader_base::{JsLoaderBase, specifier_at_loader_base};
use self::loader_bindings::collect_loader_bindings;
use self::loader_calls::classify_loader_calls;
use self::loader_values::{JsLoaderMethod, JsLoaderPropertySlot};
use super::expression_values::sequence_callee_value;

mod loader_base;
mod loader_bindings;
mod loader_calls;
mod loader_values;
mod static_loads;

pub(crate) use loader_base::{decode_file_url_path, file_url_path};
pub(super) use loader_bindings::{bound_require_spans, global_require_spans};
pub(super) use static_loads::{
    import_equals_specifier, static_export_all, static_export_named, static_import, static_load,
};

const MAX_LOADER_BINDING_PASSES: usize = 8;

/// What a loader call does with its arguments.
#[derive(Clone, Debug)]
pub(super) enum JsLoaderSpecifierSource {
    /// The specifier is this logical argument.
    Argument(usize),
    /// The specifier is the first element of the array at this logical argument
    /// (`require.apply(receiver, [specifier])`).
    Apply(usize),
    /// The specifier is already known (`require.bind(receiver, './file.js')`).
    Known(String),
    /// The call reaches the loader, and the module cannot be named.
    Gap,
}

/// Every loader call in one program, and the literal modules those calls name.
pub(super) struct JsModuleLoads {
    /// A call's full span. The start alone collides: `require('fs').rmSync(path)`
    /// begins at the same offset as the inner `require`.
    calls: HashMap<(u32, u32), JsLoaderSpecifierSource>,
    /// Call span → canonical module name, when the specifier is a literal.
    /// Effect-API resolution reads this so `require.call(null, 'fs')` is `fs`.
    pub(super) loaded_literals: HashMap<(u32, u32), String>,
    /// Identifier span → module specifier bound by `require.resolve`.
    paths: HashMap<u32, String>,
    /// `require.resolve(...)` call span → the specifier it returns.
    resolves: HashMap<(u32, u32), String>,
    /// `loader.bind(...)` calls. The later call is the load.
    binds: HashSet<(u32, u32)>,
    /// `createRequire(...)` calls. They build a loader and are not themselves
    /// a module load, so a walk that follows modules does not leave them
    /// unresolved.
    factories: HashSet<(u32, u32)>,
    /// A loader call whose relative specifiers resolve from somewhere other
    /// than the enclosing source. Absent means the enclosing source.
    bases: HashMap<(u32, u32), JsLoaderBase>,
    /// A loader value passed into a call this owner does not itself classify.
    /// The walk follows the named module, or records a dependency gap.
    escapes: HashMap<(u32, u32), JsLoaderEscape>,
    /// A loader stored where a later read cannot name it: a computed
    /// property, an array, or a container passed into another call. The walk
    /// records a dependency gap at this span.
    stored_gaps: HashSet<(u32, u32)>,
}

/// What a call the loader owner classified does, for a reader that records
/// modules elsewhere and only needs to know the call is a loader use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum JsLoaderUse {
    /// `createRequire(...)`, `loader.bind(...)` or `loader.resolve(...)`:
    /// builds a loader or names a path, and loads nothing itself.
    Builds,
    /// A module load, with the canonical module when its specifier is a literal.
    Loads(Option<String>),
}

/// A loader handed to another call, such as `Promise.resolve(path).then(require)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum JsLoaderEscape {
    /// The callback is invoked with this specifier, already resolved against
    /// the loader's base.
    Follow(String),
    /// The loader escapes and the module it would load cannot be named.
    Gap,
}

impl JsModuleLoads {
    /// How the loader call at this full call span names its module. `None`
    /// means the call is not a module load.
    pub(super) fn loader_call_specifier(
        &self,
        span: (u32, u32),
    ) -> Option<&JsLoaderSpecifierSource> {
        self.calls.get(&span)
    }

    /// Every call span this owner classifies, and what each does.
    pub(super) fn loader_uses(&self) -> HashMap<(u32, u32), JsLoaderUse> {
        let builds = (self.factories.iter())
            .chain(&self.binds)
            .chain(self.resolves.keys())
            .map(|span| (*span, JsLoaderUse::Builds));
        let loads = self.calls.keys().map(|span| {
            (
                *span,
                JsLoaderUse::Loads(self.loaded_literals.get(span).cloned()),
            )
        });
        builds.chain(loads).collect()
    }

    /// `createRequire(...)` at this span builds a loader and loads nothing.
    pub(super) fn recorded_create_require_call(&self, span: (u32, u32)) -> bool {
        self.factories.contains(&span)
    }

    /// `loader.resolve(literal)` named a module. The load is the effect.
    pub(super) fn recorded_loader_resolve(&self, span: (u32, u32)) -> bool {
        self.resolves.contains_key(&span)
    }

    /// `loader.bind(...)` fixed or forwarded a loader. The later call is the load.
    pub(super) fn recorded_loader_bind(&self, span: (u32, u32)) -> bool {
        self.binds.contains(&span)
    }

    /// Rewrite a specifier for a loader whose base is not the enclosing source.
    /// An unknown base drops a relative specifier so the walk records a gap
    /// instead of reading the enclosing file.
    pub(super) fn rebase_loader_specifier(
        &self,
        span: (u32, u32),
        specifier: Option<String>,
    ) -> Option<String> {
        match self.bases.get(&span) {
            Some(base) => specifier_at_loader_base(Some(base), specifier),
            None => specifier,
        }
    }

    /// A loader passed as an argument of the call at this span.
    pub(super) fn recorded_loader_escape(&self, span: (u32, u32)) -> Option<&JsLoaderEscape> {
        self.escapes.get(&span)
    }

    /// A loader was stored at this span and this owner cannot name the later
    /// read. The walk records a dependency gap.
    pub(super) fn stored_loader_gap(&self, span: (u32, u32)) -> bool {
        self.stored_gaps.contains(&span)
    }

    /// A specifier this expression already spells out: a resolved path
    /// binding, or `require.resolve('./file.js')`.
    pub(super) fn resolved_loader_specifier(&self, expr: &Expression<'_>) -> Option<String> {
        match sequence_callee_value(expr) {
            Expression::Identifier(id) => self.paths.get(&id.span.start).cloned(),
            Expression::CallExpression(call) => self
                .resolves
                .get(&(call.span.start, call.span.end))
                .cloned(),
            _ => None,
        }
    }
}

/// Classify every loader use in one program. `require_shadowed` says the
/// global `require` is not the runtime's loader; `commonjs_globals` says
/// the runtime supplies the enclosing module and filename. `source_cwd` is the
/// enclosing file's directory, against which a `require.resolve` of a
/// relative specifier is made absolute. Without an absolute one, that result
/// is not named.
pub(super) fn collect_js_module_loads(
    program: &oxc_ast::ast::Program<'_>,
    semantic: &oxc_semantic::Semantic<'_>,
    require_shadowed: bool,
    commonjs_globals: bool,
    global_require_spans: &HashSet<u32>,
    source_cwd: Option<String>,
) -> JsModuleLoads {
    let (bindings, escaped) = collect_loader_bindings(
        program,
        semantic,
        require_shadowed,
        commonjs_globals,
        global_require_spans,
        source_cwd,
    );
    let mut loads = JsModuleLoads {
        calls: HashMap::new(),
        loaded_literals: HashMap::new(),
        paths: bindings.paths.clone(),
        resolves: HashMap::new(),
        binds: HashSet::new(),
        factories: HashSet::new(),
        bases: HashMap::new(),
        escapes: HashMap::new(),
        stored_gaps: escaped.into_iter().collect(),
    };
    classify_loader_calls(program, &bindings, &mut loads);
    loads
}

struct JsLoaderBindings {
    loaders: HashSet<u32>,
    fixed: HashMap<u32, String>,
    fixed_gap: HashSet<u32>,
    methods: HashMap<u32, JsLoaderMethod>,
    forwards: HashMap<u32, (JsLoaderSpecifierSource, JsLoaderBase)>,
    factories: HashSet<u32>,
    namespaces: HashSet<u32>,
    module_objects: HashSet<u32>,
    module_uncertain: HashSet<u32>,
    reflect: HashSet<u32>,
    promise: HashSet<u32>,
    filenames: HashSet<u32>,
    source_cwd: Option<String>,
    bases: HashMap<u32, JsLoaderBase>,
    paths: HashMap<u32, String>,
    /// Object-binding reference span and property name. A loader kept on
    /// that property, or `Uncertain` when the writes disagree.
    properties: HashMap<(u32, String), JsLoaderPropertySlot>,
    seen: HashSet<SymbolId>,
}
