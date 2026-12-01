//! Cross-file effect composition.
//!
//! Starting from a set of root call edges (an entrypoint's top-level calls),
//! resolve each callee through the importing file's imports to a function in
//! another file, substitute the caller's argument expressions into that
//! function's parameterized summary, and recurse into its own calls — so an
//! entrypoint's effects trace through user code across files.
//!
//! Termination is guaranteed: a per-path cycle guard breaks recursion, a global
//! effect budget and call-depth bound cap total work, and a resource-expression
//! depth cap widens a growing symbolic path (deep recursion) to an unresolved
//! family rather than an unbounded tree. Every callee that cannot be resolved
//! (external package, dynamic dispatch, unmapped module) becomes an explicit
//! cross-module boundary, never a silent omission.
//!
//! `execution_roots` schedules the entrypoint walk. `call_edge` binds each call
//! instance, then follows its receiver dispatch, external call, or repository
//! target. `call_resolution_evidence` records which frontend boundaries can be
//! retracted, and `accumulation` finalizes the effects and evidence.

use crate::dispatch::DispatchVia;
use crate::index::RepositoryLimits;
use crate::module::{ModuleFile, ModuleRegistry};
#[cfg(test)]
use accumulation::finalize;
use accumulation::{BoundaryCollection, ComposedBoundaryKey, RecursiveOccurrences};
pub use budget::ComposeBudget;
pub(crate) use budget::cap_depth;
#[cfg(test)]
use call_edge::follow_call_edge;
use control_discharge::ControlOwner;
#[cfg(test)]
use effinterp_engine::CallEdge;
use effinterp_engine::{Assurance, Requirements, ResolvedObject, SemanticValue, TransferBinding};
use effinterp_proto::{BoundaryReason, CalleeReference, CoverageLevel, Effect, ResourceExpr};
use execution_roots::compose_execution_roots;
use lifecycle::LifecycleState;
use memo::{MemoKey, MemoizedWalk};
pub(crate) use root_effects::go_root_effects;
use std::collections::{HashMap, HashSet};

mod accumulation;
mod budget;
mod call_edge;
mod call_resolution_evidence;
mod callable_value;
mod callback_arguments;
mod control_discharge;
mod execution_roots;
mod external_call;
mod function;
mod instance;
mod lifecycle;
mod memo;
mod module_execution;
mod process_template_effects;
mod receiver_dispatch;
mod recursion_fixpoint;
mod root_effects;

/// Exact callable bound to a function parameter.
#[derive(Debug, Clone)]
enum BoundCallable {
    Function { file: String, function: String },
    Class(ResolvedObject),
    External { module: String, member: String },
}

/// One composition walk in progress: the call path and stack that reached the
/// current function, its instance typing, and the composition being built.
struct CompositionWalk<'a> {
    registry: &'a ModuleRegistry,
    linker: &'a dyn crate::linker::Linker,
    out: &'a mut Composition,
    path: Vec<String>,
    stack: Vec<(String, String)>,
    env: InstanceEnv,
    assurance: Assurance,
}

impl<'a> CompositionWalk<'a> {
    fn run<R>(
        registry: &'a ModuleRegistry,
        file: &ModuleFile,
        out: &'a mut Composition,
        state: (&[String], &mut Vec<(String, String)>, &mut InstanceEnv),
        run: impl FnOnce(&mut CompositionWalk<'a>) -> R,
    ) -> R {
        let (path, stack, env) = state;
        let assurance = out.walk_assurance;
        let mut walk = CompositionWalk {
            registry,
            linker: registry.linker(file.lang),
            out,
            path: path.to_vec(),
            stack: std::mem::take(stack),
            env: std::mem::take(env),
            assurance,
        };
        let result = run(&mut walk);
        *stack = walk.stack;
        *env = walk.env;
        result
    }
}

type Callbacks = HashMap<String, BoundCallable>;

/// Instance typing for one entered function: the receiver instance, the
/// receiver's `self.<attr>` classes, instance-typed parameters (bound from the
/// caller's `obj_args`), and locals typed from followed calls' returned
/// instances. Everything here has unambiguous constructor provenance; an
/// untyped name simply never dispatches.
#[derive(Debug, Clone, Default)]
struct InstanceEnv {
    receiver: Option<ResolvedObject>,
    self_attrs: HashMap<String, ResolvedObject>,
    params: HashMap<String, ResolvedObject>,
    vars: HashMap<String, ResolvedObject>,
    values: HashMap<String, SemanticValue>,
}

/// Receiver context handed to an entered function.
#[derive(Debug, Clone, Default)]
struct ReceiverContext {
    receiver: Option<ResolvedObject>,
    self_attrs: HashMap<String, ResolvedObject>,
}

/// An effect produced by composing across files, with the cross-file path that
/// reached it (e.g. `["app.py", "util.py:wipe"]`) and the file it originates in.
#[derive(Debug, Clone)]
struct EffectOccurrence {
    pub effect: Effect,
    pub source_file: String,
    /// The chain of `file` / `file:function` steps from the entrypoint.
    pub path: Vec<String>,
    pub assurance: Assurance,
    pub via_dispatch: Option<DispatchVia>,
}

/// A cross-file transition that could not be resolved, so the effects beyond it
/// are unknown. Recorded rather than dropped.
#[derive(Debug, Clone)]
struct BoundaryOccurrence {
    pub class: effinterp_proto::BoundaryClass,
    pub reason: BoundaryReason,
    pub detail: String,
    /// The defining summary and imported callee for a copied frontend boundary.
    pub source_file: Option<String>,
    pub callee: Option<CalleeReference>,
    pub domains: Vec<String>,
    pub affected_resource: Option<ResourceExpr>,
    pub limit: Option<String>,
    pub path: Vec<String>,
    pub via_dispatch: Option<DispatchVia>,
}

/// A distinct composed effect; its evidence lives in occurrence rows.
#[derive(Debug, Clone)]
pub struct ComposedEffect {
    pub effect: Effect,
    pub occurrences: u32,
    // Includes omitted occurrences so removing retained evidence keeps the summary exact.
    pub(crate) unconditional_occurrences: u32,
}

/// Coalesced boundary evidence with at most four shortest, then lexical paths.
#[derive(Debug, Clone)]
pub struct ComposedBoundary {
    pub class: effinterp_proto::BoundaryClass,
    pub reason: BoundaryReason,
    pub detail: String,
    pub source_file: Option<String>,
    pub callee: Option<CalleeReference>,
    pub domains: Vec<String>,
    pub affected_resource: Option<ResourceExpr>,
    pub limit: Option<String>,
    pub via_dispatch: Option<DispatchVia>,
    /// Distinct path-keyed rows represented by this boundary.
    pub occurrences: u32,
    pub exemplar_paths: Vec<Vec<String>>,
}

impl From<BoundaryOccurrence> for ComposedBoundary {
    fn from(boundary: BoundaryOccurrence) -> Self {
        Self {
            class: boundary.class,
            reason: boundary.reason,
            detail: boundary.detail,
            source_file: boundary.source_file,
            callee: boundary.callee,
            domains: boundary.domains,
            affected_resource: boundary.affected_resource,
            limit: boundary.limit,
            via_dispatch: boundary.via_dispatch,
            occurrences: 1,
            exemplar_paths: vec![boundary.path],
        }
    }
}

/// One causally distinct occurrence of an entry in [`Composition::effects`].
#[derive(Debug, Clone)]
pub struct ComposedOccurrence {
    pub effect: usize,
    /// Original guard for this call instance, before the identity summary widens it.
    pub condition: Option<effinterp_proto::Condition>,
    pub source_file: String,
    pub path: Vec<String>,
    pub assurance: Assurance,
    pub via_dispatch: Option<DispatchVia>,
}

impl ComposedOccurrence {
    fn evidence(&self, effects: &[ComposedEffect]) -> EffectOccurrence {
        EffectOccurrence {
            effect: Effect {
                condition: self.condition.clone(),
                ..effects[self.effect].effect.clone()
            },
            source_file: self.source_file.clone(),
            path: self.path.clone(),
            assurance: self.assurance,
            via_dispatch: self.via_dispatch.clone(),
        }
    }
}

/// A frontend unresolved-call boundary superseded by repository composition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCall {
    pub source_file: String,
    pub callee: CalleeReference,
}

// The boundary detail identifies the decorated function, so a closed stack on
// one function cannot prevent retraction for another using the same decorator.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedDecorator {
    pub source_file: String,
    pub callee: CalleeReference,
    pub function: String,
}

impl ResolvedDecorator {
    pub(crate) fn matches_boundary(
        &self,
        source_file: &str,
        callee: Option<&CalleeReference>,
        detail: Option<&str>,
    ) -> bool {
        let written = if self.callee.module.is_empty() {
            self.callee.symbol.clone()
        } else {
            format!("{}.{}", self.callee.module, self.callee.symbol)
        };
        self.source_file == source_file
            && callee == Some(&self.callee)
            && detail == Some(format!("decorator {written} on {}", self.function).as_str())
    }
}

/// One contributor's callee path and the coverage it reported per domain.
type CoverageSegment = (Vec<String>, Vec<(String, CoverageLevel)>);

/// The result of composing one entrypoint across files.
#[derive(Debug, Clone)]
pub struct Composition {
    pub effects: Vec<ComposedEffect>,
    /// Every causally distinct effect occurrence before display deduplication.
    pub occurrence_effects: Vec<ComposedOccurrence>,
    /// Source-to-destination transfer pairings over `occurrence_effects` slots.
    /// Each entry is recorded where a summary's own binding was replayed, so a
    /// cross-file helper that copies or renames keeps its pairing.
    pub transfers: Vec<TransferBinding>,
    pub boundaries: Vec<ComposedBoundary>,
    /// Entrypoint-file occurrences the plan already carries, with the modality
    /// the repository proof reached for them. The single-file plan cannot
    /// discharge an import it could not resolve, so its own necessity is
    /// weaker than what this composition knows; these let the surface publish
    /// one conclusion per occurrence instead of two views of different
    /// strength. Never a row of its own.
    pub local_necessity: Vec<Effect>,
    pub resolved_calls: Vec<ResolvedCall>,
    /// Decorator identities proven transparent for an entered function.
    pub resolved_decorators: Vec<ResolvedDecorator>,
    unresolved_calls: Vec<ResolvedCall>,
    pub coverage: Vec<(String, CoverageLevel)>,
    // Temporary contributor evidence, folded into coverage and boundaries at finalization.
    coverage_segments: Vec<CoverageSegment>,
    /// Files whose summaries contributed — the entrypoint's dependency set,
    /// used for incremental invalidation.
    pub deps: Vec<String>,
    /// Total effect occurrences, including evidence omitted by the occurrence cap.
    pub occurrences: usize,
    pub budget: ComposeBudget,
    memo: HashMap<MemoKey, MemoizedWalk>,
    /// Recursion truncations observed while walking, including boundaries
    /// suppressed by global boundary deduplication.
    recursion_truncations: u64,
    effect_positions: HashMap<effinterp_proto::EffectId, usize>,
    boundary_keys: HashMap<ComposedBoundaryKey, usize>,
    boundary_paths: HashMap<ComposedBoundaryKey, HashSet<Vec<String>>>,
    memo_boundaries: Vec<BoundaryCollection>,
    dep_keys: HashSet<String>,
    /// Modules whose top level has already run (import semantics: once).
    executed: HashSet<String>,
    processed_functions: HashSet<(String, String)>,
    lifecycle: LifecycleState,
    walk_assurance: Assurance,
    walk_via_dispatch: Option<DispatchVia>,
    walk_condition: Option<effinterp_proto::Condition>,
    walk_call_instance: Option<String>,
    boundary_call: Option<(Vec<String>, String)>,
    force_may: bool,
    /// Every call on the current path is reached by each successful completion
    /// of the entrypoint, so an occurrence its callee requires is required.
    required: bool,
    /// An exception from this callable can still complete the entry normally.
    accepts_throw: bool,
    control_requirements: HashMap<(String, ControlOwner), Requirements>,
    recursive_round: bool,
    recursive_occurrences: Vec<RecursiveOccurrences>,
    recursive_dispatch_exhaustive: bool,
    recursive_groups: HashMap<(String, String), recursion_fixpoint::RecursiveGroup>,
}

impl Default for Composition {
    fn default() -> Self {
        Self::with_limits(RepositoryLimits::default())
    }
}

impl Composition {
    fn with_limits(limits: RepositoryLimits) -> Self {
        Self {
            effects: Vec::new(),
            occurrence_effects: Vec::new(),
            transfers: Vec::new(),
            boundaries: Vec::new(),
            local_necessity: Vec::new(),
            resolved_calls: Vec::new(),
            resolved_decorators: Vec::new(),
            unresolved_calls: Vec::new(),
            coverage: Vec::new(),
            coverage_segments: Vec::new(),
            deps: Vec::new(),
            occurrences: 0,
            budget: ComposeBudget {
                limits,
                steps: 0,
                saturated: None,
                reported_limits: HashSet::new(),
            },
            memo: HashMap::new(),
            recursion_truncations: 0,
            effect_positions: HashMap::new(),
            boundary_keys: HashMap::new(),
            boundary_paths: HashMap::new(),
            memo_boundaries: Vec::new(),
            dep_keys: HashSet::new(),
            executed: HashSet::new(),
            processed_functions: HashSet::new(),
            lifecycle: LifecycleState::default(),
            walk_assurance: Assurance::Exact,
            walk_via_dispatch: None,
            walk_condition: None,
            walk_call_instance: None,
            boundary_call: None,
            force_may: false,
            required: false,
            accepts_throw: false,
            control_requirements: HashMap::new(),
            recursive_round: false,
            recursive_occurrences: Vec::new(),
            recursive_dispatch_exhaustive: true,
            recursive_groups: HashMap::new(),
        }
    }
}

/// Compose cross-file effects reachable from an entrypoint with default limits.
/// A function's own in-file direct effects remain the single-file plan's
/// responsibility. Composition adds what crossing a call resolves to.
#[cfg(test)]
pub(crate) fn compose(
    registry: &ModuleRegistry,
    entry: &ModuleFile,
    entry_function: Option<&str>,
) -> Composition {
    compose_execution_roots(
        registry,
        entry,
        entry_function,
        None,
        true,
        &[],
        RepositoryLimits::default(),
    )
}

/// Compose an entrypoint in package context, skipping initializers absent from the registry.
pub(crate) fn compose_with_package_init(
    registry: &ModuleRegistry,
    entry: &ModuleFile,
    entry_function: Option<&str>,
    registration: Option<&effinterp_engine::Registration>,
    package_inits: &[String],
    limits: RepositoryLimits,
) -> Composition {
    let package_inits = package_inits
        .iter()
        .filter_map(|path| registry.files.get(path).map(|file| file.as_ref()))
        .collect::<Vec<_>>();
    compose_execution_roots(
        registry,
        entry,
        entry_function,
        registration,
        true,
        &package_inits,
        limits,
    )
}

/// Compose a callable view without adding package execution roots.
pub(crate) fn compose_callable(
    registry: &ModuleRegistry,
    entry: &ModuleFile,
    limits: RepositoryLimits,
) -> Composition {
    compose_execution_roots(registry, entry, None, None, false, &[], limits)
}

/// Compose from an explicit set of root call edges evaluated in `entry` — the
/// composition primitive, used directly in tests with a hand-built registry.
#[cfg(test)]
pub fn compose_roots(
    registry: &ModuleRegistry,
    entry: &ModuleFile,
    root_label: &str,
    roots: &[CallEdge],
) -> Composition {
    let mut out = Composition::default();
    let mut stack: Vec<(String, String)> = Vec::new();
    let no_callbacks = HashMap::new();
    let mut env = InstanceEnv::default();
    for edge in roots {
        CompositionWalk::run(
            registry,
            entry,
            &mut out,
            (&[root_label.to_string()], &mut stack, &mut env),
            |walk| follow_call_edge(walk, entry, edge, &no_callbacks),
        );
    }
    finalize(&mut out);
    out
}

#[cfg(test)]
mod tests;
