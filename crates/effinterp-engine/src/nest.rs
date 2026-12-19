//! Execution-graph infrastructure shared by every frontend and model.
//!
//! A single [`Budget`] bounds total nested work across the whole analysis
//! tree — a model spawning `sh -c`, a shell command substitution, and a
//! subprocess all draw from one pool — so recursion is bounded by depth and
//! total work as the design requires. Every transition that cannot be
//! recovered becomes a typed execution node plus an opaque boundary, never a
//! silently dropped effect.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use effinterp_proto::{
    BoundaryReason, ContainerStorage, HostContext, ProvenanceRef, ResourceExpr, Subject,
};

use crate::SourceResolver;
use crate::builder::PlanBuilder;
use crate::limits::AnalysisLimits;
use crate::models::Catalog;
use crate::word::Word;

pub(crate) mod dependency_sources;
mod filesystem_observations;
mod launch_operands;
mod nested_execution;
mod selected_source_input;
mod source_resolution;

use filesystem_observations::{FilesystemObservations, FilesystemState};
use launch_operands::LaunchOperands;
use source_resolution::translate_mount;

pub(crate) use filesystem_observations::TopologyChange;
pub(crate) use filesystem_observations::filesystem_races::{
    FilesystemSnapshot, PipelineLanes, RegionEntryFilesystem,
};
pub(crate) use launch_operands::{InheritedSocketDescriptor, argument_word, word_resource};
pub(crate) use nested_execution::Transition;
pub(crate) use nested_execution::execution_environment::INJECTED_ENVIRONMENT;

/// A value producer and the exact bytes it supplied to nested source text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SourceValueProducer {
    pub(crate) bytes: Range<usize>,
    pub(crate) producer: crate::flow::FlowRef,
}

impl Ord for SourceValueProducer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (&self.bytes.start, &self.bytes.end, &self.producer).cmp(&(
            &other.bytes.start,
            &other.bytes.end,
            &other.producer,
        ))
    }
}

impl PartialOrd for SourceValueProducer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Source text and the values a parent frontend expanded into it.
#[derive(Clone, Default)]
pub(crate) struct SourceValueFrame {
    pub(crate) source: String,
    pub(crate) values: Vec<SourceValueProducer>,
}
pub(crate) use nested_execution::execution_graph::degrade_nested;
pub(crate) use selected_source_input::{SelectedSourceInput, source_refusal_reason};
use source_resolution::ProbedSource;
pub(crate) use source_resolution::{SourceCandidate, SourceResolution, SourceSearchObservation};

/// Debit `steps` of shared analysis work (a frontend AST node, a value-tree
/// walk). False means the whole-analysis step budget is spent: the caller
/// takes its own cap-exhausted path, and the boundary recorded names
/// `max_analysis_steps` rather than the frontend's private node cap.
pub(crate) fn charge_analysis_steps(
    builder: &mut PlanBuilder,
    budget: &Budget,
    steps: u64,
    span: Option<(u32, u32)>,
) -> bool {
    if budget.try_charge_steps(steps) {
        return true;
    }
    builder.note_saturated_at("max_analysis_steps", span);
    false
}

/// Refusal records the shared byte limit; callers stop retaining state and unwind.
pub(crate) fn charge_analysis_bytes(
    builder: &mut PlanBuilder,
    budget: &Budget,
    bytes: u64,
    span: Option<(u32, u32)>,
) -> bool {
    if budget.try_charge_bytes(bytes) {
        return true;
    }
    builder.note_saturated_at("max_analysis_bytes", span);
    false
}

/// Outcome of charging one execution node against the budget.
pub(crate) enum Charge {
    Ok,
    /// The innermost fair-share window is spent; the global budget is not.
    Starved,
    /// The configured execution-node budget is spent.
    Saturated,
    /// The whole-analysis step budget is spent.
    StepsSaturated,
}

/// Saved budget state around a fair-share window; restored by
/// [`Budget::pop_window`].
pub(crate) struct Window {
    cap: u64,
    starved: bool,
}

/// Interior-mutable counters spanning the whole nested analysis tree. Passed
/// by shared reference so models holding `&InvocationCtx` can still charge it.
///
/// Independent branches (case arms) each analyze under a fair-share window:
/// a temporary cap granting an equal slice of the remaining budget, so an
/// early branch cannot starve a later one and semantically equivalent
/// reordering of branches yields the same analysis.
pub(crate) struct Budget {
    pub(crate) cancel: Option<Arc<AtomicBool>>,
    /// The caller's deadline, or while a login shell's startup files are
    /// walked, the startup share's ([`Budget::walk_startup_share`]).
    deadline: std::cell::RefCell<Option<crate::InvocationDeadline>>,
    /// Whether the walk is inside a login shell's startup files.
    startup_files: Cell<bool>,
    /// Steps the startup files spent, all their walks together. They have
    /// the step limit to themselves, outside the command's steps, pools and
    /// segments, and a walk that exceeds it is dropped as unread.
    startup_steps: Cell<u64>,
    startup_steps_saturated: Cell<bool>,
    /// Lazy host facts about initial state. None: the engine asks nothing and
    /// draws no observation-backed conclusion.
    pub(crate) observations: Option<Arc<dyn crate::ObservationResolver>>,
    filesystem_observations: FilesystemObservations,
    launch_operands: LaunchOperands,
    cancelled: Cell<bool>,
    finalizing: Cell<bool>,
    nodes: Cell<u64>,
    heredoc_expansions: Cell<u64>,
    /// Deterministic work units spent by the whole analysis, and the accounted
    /// bytes it retained. Both use a global pool outside fair-share windows.
    /// Speculative work stays charged; dropped guard evidence and discarded
    /// effects release their bytes, including prepaid finalization scratch.
    steps: Cell<u64>,
    retained_bytes: Cell<u64>,
    /// Binding entries walked by whole-environment state scans. Counted, never
    /// refused: it measures how state comparisons scale, not a budget.
    state_scan_entries: Cell<u64>,
    /// Execution edges `PlanBuilder::execution_is_within` examined. Counted,
    /// never refused: it shows whether asking which launches sit under a
    /// root stays proportional to how deep they sit, not to how much the
    /// root launched.
    execution_edges_examined: Cell<u64>,
    nesting: crate::nesting_budget::NestingBudget,
    max_analysis_steps: u64,
    max_analysis_bytes: u64,
    /// The shell segment being walked, if any.
    segment: Cell<Option<ShellSegment>>,
    /// Pool usage of the segments already walked and of the work before them.
    pool_steps: Cell<u64>,
    pool_bytes: Cell<u64>,
    /// What segments may still be granted beyond the pools, in total.
    reserve_steps: Cell<u64>,
    reserve_bytes: Cell<u64>,
    /// What nested segments may still be granted, within the reserve.
    nested_reserve_steps: Cell<u64>,
    nested_reserve_bytes: Cell<u64>,
    /// Every list item that has begun a segment, by its source and offset,
    /// so a list walked again (a loop body, a function called twice, the
    /// same `eval` text) draws no second grant for the same item.
    segment_items: RefCell<BTreeSet<(std::rc::Rc<str>, u32)>>,
    /// The item that began a segment last.
    segment_item: RefCell<Option<(std::rc::Rc<str>, u32)>>,
    /// Segments that ran out of room. Past `MAX_SATURATED_SEGMENTS` no
    /// segment is granted anything more.
    saturated_segments: Cell<u32>,
    max_heredoc_expansions: u64,
    /// A PATH candidate a possible launch relaunches by its path, with the
    /// purpose the search reads sources under, until that launch takes it
    /// (`Budget::launched_source_purpose`): the script beside the candidate's
    /// model is read as the search reads it, never under an explicit launch's
    /// wider admission. Held here, behind the shared budget, rather than on
    /// the plan builder, whose size every nested launch's frame pays for.
    relaunched_path_candidate: RefCell<Option<(String, crate::SourcePurpose)>>,
    /// Certified PATH searches a later launch at the same site may take
    /// instead of searching again (`exec::SharedPathSearch`). Held behind
    /// the shared budget for the reason the relaunch mark is, and cleared
    /// when the builder rolls back, which drops the nodes they name.
    shared_path_searches: RefCell<Vec<crate::exec::SharedPathSearch>>,
    /// The next launch `Nest::nest` enters is one stage of a pipeline its
    /// caller wires (`Nest::nest_pipeline_stage`), and the flow stage that
    /// launch returns. Held behind the shared budget, as the relaunch mark
    /// is, so no nested launch's frame grows.
    pipeline_stage_requested: Cell<bool>,
    collected_pipeline_stage: RefCell<Option<Box<(crate::flow::StageSpec, ProvenanceRef)>>>,
    steps_saturated: Cell<bool>,
    bytes_saturated: Cell<bool>,
    /// Configured execution-node budget.
    limit: u64,
    /// Effective cap on `nodes`: `limit`, lowered inside a window.
    cap: Cell<u64>,
    nodes_saturated: Cell<bool>,
    depth_saturated: Cell<bool>,
    function_depth_saturated: Cell<bool>,
    function_depth_refusals: Cell<u64>,
    /// Whether one remaining source region has explained execution starvation.
    starved_region_recorded: Cell<bool>,
    /// The innermost window has refused a charge.
    window_starved: Cell<bool>,
    /// A speculative demand-measuring walk is in progress (case arm dry
    /// runs). Inner case constructs then walk their arms sequentially instead
    /// of measuring again, which keeps nested cases linear-time.
    measuring: Cell<bool>,
}

/// The share of the step and retained-byte limits each top-level shell
/// segment after the first may spend before drawing on the shared pools, so
/// a costly segment cannot starve a later one and cheap padding never drains
/// the pools. At the default limits a segment gets 1024 steps and 64 KiB,
/// which covers a single dangerous command many times over (`rm -rf ~` takes
/// 29 steps and about 19 KiB); `echo y` takes 8 steps and about 80 bytes.
const SEGMENT_STEPS_DIVISOR: u64 = 32;
const SEGMENT_BYTES_DIVISOR: u64 = 512;
/// All segments together are granted at most this many times the step limit
/// and the byte limit, so a whole analysis stays within a fixed bound: about
/// a million steps and 64 MiB at the defaults. That fits the 1 MiB tool input
/// the bridge admits as cheap padding: 104 837 `echo y && ` segments take
/// about 840 000 steps and 8 MiB.
const RESERVE_STEPS_FACTOR: u64 = 32;
const RESERVE_BYTES_FACTOR: u64 = 1;
/// Nested segments, the items of a group, branch, loop, function body or
/// nested shell, share a smaller part of that reserve, an eighth of the step
/// and byte limits: enough for a deletion after a few costly prefixes, while
/// a long script whose commands all sit in functions does not spend the
/// whole reserve walking them.
const NESTED_RESERVE_STEPS_DIVISOR: u64 = 8;
const NESTED_RESERVE_BYTES_DIVISOR: u64 = 8;
/// A segment that runs out of room is refused a charge before it spends its
/// grant, and it may already have done work the budget does not meter (a
/// word expansion, an interpreter parse). Work a segment's own text pays for
/// stays proportional to the input, so a segment at least as long as its
/// step grant may saturate freely. A shorter one that saturates is doing work
/// its text does not pay for, such as expanding an earlier value or calling
/// a function again; granting every later segment again would repeat that
/// work once per segment, so only this many may saturate.
const MAX_SATURATED_SEGMENTS: u32 = 32;

/// A shell segment: one item of a shell list, such as a `;`-separated
/// command, a `&&` operand or a pipeline stage, at any depth: in the analyzed
/// command's own list or nested in a group, subshell, branch, loop, function
/// body, `sh -c`, `eval` or heredoc. It records the steps and retained bytes
/// when it began, what it was granted beyond the pools, and whether its own
/// text pays for saturating them.
#[derive(Clone, Copy)]
struct ShellSegment {
    steps: u64,
    bytes: u64,
    grant_steps: u64,
    grant_bytes: u64,
    paid: bool,
    nested: bool,
}

/// Execution allowances and filesystem state saved around a speculative
/// walk. Analysis work stays charged when [`Budget::restore`] restores them.
pub(crate) struct BudgetSnapshot {
    nodes: u64,
    heredoc_expansions: u64,
    cap: u64,
    nodes_saturated: bool,
    depth_saturated: bool,
    function_depth_saturated: bool,
    function_depth_refusals: u64,
    starved_region_recorded: bool,
    window_starved: bool,
    filesystem: FilesystemState,
}

impl Budget {
    pub(crate) fn nesting(&self) -> &crate::nesting_budget::NestingBudget {
        &self.nesting
    }

    pub(crate) fn new(limits: &AnalysisLimits) -> Self {
        let max = limits.max_execution_nodes;
        Self {
            nodes: Cell::new(0),
            heredoc_expansions: Cell::new(0),
            cancel: None,
            deadline: Default::default(),
            startup_files: Cell::new(false),
            startup_steps: Cell::new(0),
            startup_steps_saturated: Cell::new(false),
            observations: None,
            filesystem_observations: FilesystemObservations::new(limits.max_observation_requests),
            launch_operands: LaunchOperands::default(),
            cancelled: Cell::new(false),
            finalizing: Cell::new(false),
            steps: Cell::new(0),
            retained_bytes: Cell::new(0),
            state_scan_entries: Cell::new(0),
            execution_edges_examined: Cell::new(0),
            nesting: crate::nesting_budget::NestingBudget::new(),
            max_analysis_steps: limits.max_analysis_steps,
            max_analysis_bytes: limits.max_analysis_bytes,
            segment: Cell::new(None),
            pool_steps: Cell::new(0),
            pool_bytes: Cell::new(0),
            reserve_steps: Cell::new(
                limits
                    .max_analysis_steps
                    .saturating_mul(RESERVE_STEPS_FACTOR),
            ),
            reserve_bytes: Cell::new(
                limits
                    .max_analysis_bytes
                    .saturating_mul(RESERVE_BYTES_FACTOR),
            ),
            nested_reserve_steps: Cell::new(
                limits.max_analysis_steps / NESTED_RESERVE_STEPS_DIVISOR,
            ),
            nested_reserve_bytes: Cell::new(
                limits.max_analysis_bytes / NESTED_RESERVE_BYTES_DIVISOR,
            ),
            segment_items: RefCell::new(BTreeSet::new()),
            segment_item: RefCell::new(None),
            saturated_segments: Cell::new(0),
            max_heredoc_expansions: limits.max_heredoc_expansions,
            relaunched_path_candidate: RefCell::new(None),
            shared_path_searches: RefCell::new(Vec::new()),
            pipeline_stage_requested: Cell::new(false),
            collected_pipeline_stage: RefCell::new(None),
            steps_saturated: Cell::new(false),
            bytes_saturated: Cell::new(false),
            limit: max,
            cap: Cell::new(max),
            nodes_saturated: Cell::new(false),
            depth_saturated: Cell::new(false),
            function_depth_saturated: Cell::new(false),
            function_depth_refusals: Cell::new(0),
            starved_region_recorded: Cell::new(false),
            window_starved: Cell::new(false),
            measuring: Cell::new(false),
        }
    }

    pub(crate) fn snapshot(&self) -> BudgetSnapshot {
        BudgetSnapshot {
            nodes: self.nodes.get(),
            heredoc_expansions: self.heredoc_expansions.get(),
            cap: self.cap.get(),
            nodes_saturated: self.nodes_saturated.get(),
            depth_saturated: self.depth_saturated.get(),
            function_depth_saturated: self.function_depth_saturated.get(),
            function_depth_refusals: self.function_depth_refusals.get(),
            starved_region_recorded: self.starved_region_recorded.get(),
            window_starved: self.window_starved.get(),
            filesystem: self.filesystem_observations.filesystem.borrow().clone(),
        }
    }

    /// Ask the next `Nest::nest` launch for its flow stage.
    pub(crate) fn request_pipeline_stage(&self) {
        self.pipeline_stage_requested.set(true);
        self.collected_pipeline_stage.borrow_mut().take();
    }

    /// Whether the launch being entered was asked for its flow stage,
    /// clearing the request.
    pub(crate) fn take_pipeline_stage_request(&self) -> bool {
        self.pipeline_stage_requested.replace(false)
    }

    pub(crate) fn collect_pipeline_stage(
        &self,
        spec: crate::flow::StageSpec,
        scope: ProvenanceRef,
    ) {
        *self.collected_pipeline_stage.borrow_mut() = Some(Box::new((spec, scope)));
    }

    /// The flow stage the requested launch collected, if it launched one.
    pub(crate) fn take_collected_pipeline_stage(
        &self,
    ) -> Option<Box<(crate::flow::StageSpec, ProvenanceRef)>> {
        self.pipeline_stage_requested.set(false);
        self.collected_pipeline_stage.borrow_mut().take()
    }

    /// Mark `candidate` as the PATH candidate the next launch of its spelled
    /// path relaunches, read under `purpose`; `None` clears the mark.
    pub(crate) fn mark_relaunched_path_candidate(
        &self,
        candidate: Option<(String, crate::SourcePurpose)>,
    ) {
        *self.relaunched_path_candidate.borrow_mut() = candidate;
    }

    /// The purpose a launch of the spelled path `program` reads a script
    /// there under: the PATH search's for the possible launch of a candidate
    /// (`mark_relaunched_path_candidate`, taken here by that launch), an
    /// explicit launch's otherwise.
    pub(crate) fn launched_source_purpose(&self, program: &str) -> crate::SourcePurpose {
        self.relaunched_path_candidate
            .borrow_mut()
            .take()
            .filter(|(path, _)| path == program)
            .map_or(crate::SourcePurpose::LaunchedExecutable, |(_, purpose)| {
                purpose
            })
    }

    /// Keep a certified PATH search for a later launch at the same site.
    pub(crate) fn share_path_search(&self, search: crate::exec::SharedPathSearch) {
        self.shared_path_searches.borrow_mut().push(search);
    }

    /// The kept PATH search `matches` takes, if any.
    pub(crate) fn find_shared_path_search<R>(
        &self,
        matches: impl FnMut(&crate::exec::SharedPathSearch) -> Option<R>,
    ) -> Option<R> {
        self.shared_path_searches
            .borrow()
            .iter()
            .rev()
            .find_map(matches)
    }

    /// Drop every kept PATH search: a rollback removed the nodes they name.
    pub(crate) fn forget_shared_path_searches(&self) {
        self.shared_path_searches.borrow_mut().clear();
    }

    /// Invocations charged since `snap` was taken.
    pub(crate) fn consumed_since(&self, snap: &BudgetSnapshot) -> u64 {
        self.nodes.get() - snap.nodes
    }

    /// Restore filesystem state only for ordered or exclusive probes. A
    /// racing probe's mutations must still invalidate initial observations.
    pub(crate) fn restore(&self, snap: BudgetSnapshot, restore_filesystem: bool) {
        self.nodes.set(snap.nodes);
        self.heredoc_expansions.set(snap.heredoc_expansions);
        self.cap.set(snap.cap);
        self.nodes_saturated.set(snap.nodes_saturated);
        self.depth_saturated.set(snap.depth_saturated);
        self.function_depth_saturated
            .set(snap.function_depth_saturated);
        self.function_depth_refusals
            .set(snap.function_depth_refusals);
        self.starved_region_recorded
            .set(snap.starved_region_recorded);
        self.window_starved.set(snap.window_starved);
        if restore_filesystem {
            self.filesystem_observations
                .filesystem
                .replace(snap.filesystem);
        }
    }

    pub(crate) fn measuring(&self) -> bool {
        self.measuring.get()
    }

    pub(crate) fn set_measuring(&self, on: bool) {
        self.measuring.set(on);
    }

    /// Charge one execution node. A refused charge does not consume
    /// budget, so a starved branch cannot drain siblings' shares.
    pub(crate) fn try_charge(&self) -> Charge {
        if !self.try_charge_steps(1) {
            return Charge::StepsSaturated;
        }
        let next = self.nodes.get() + 1;
        if next > self.limit {
            return Charge::Saturated;
        }
        if next > self.cap.get() {
            return Charge::Starved;
        }
        self.nodes.set(next);
        Charge::Ok
    }

    pub(crate) fn begin_finalization(&self) {
        self.finalizing.set(true);
    }

    pub(crate) fn timed_out(&self) -> bool {
        !self.finalizing.get()
            && self
                .deadline
                .borrow()
                .as_ref()
                .is_some_and(crate::InvocationDeadline::expired)
    }

    pub(crate) fn set_deadline(&self, deadline: Option<crate::InvocationDeadline>) {
        *self.deadline.borrow_mut() = deadline;
    }

    /// Walk a login shell's startup files under their own share of the
    /// deadline ([`crate::InvocationDeadline::startup_share`]), their own
    /// steps and their own host observation requests, so they never spend
    /// the command's. False when the share or the steps ran out first:
    /// `walk` then stopped part way, or never started because the allowance
    /// is spent, and the caller drops what it recorded. Without a deadline,
    /// only the steps and requests are kept apart. The caller walks startup
    /// files the startup files launch inside the walk under way.
    pub(crate) fn walk_startup_share(&self, walk: impl FnOnce()) -> bool {
        let share = self
            .deadline
            .borrow()
            .as_ref()
            .map(crate::InvocationDeadline::startup_share);
        self.startup_files.set(true);
        let in_time = match share {
            None | Some(Err(crate::limits::NoStartupShare::AlreadyOpen)) => {
                walk();
                true
            }
            Some(Err(crate::limits::NoStartupShare::Spent)) => false,
            Some(Ok(share)) => {
                let budget = self.deadline.replace(Some(share.deadline.clone()));
                walk();
                *self.deadline.borrow_mut() = budget;
                !share.finish()
            }
        };
        self.startup_files.set(false);
        in_time && !self.startup_steps_saturated.get()
    }

    pub(crate) fn walking_startup_files(&self) -> bool {
        self.startup_files.get()
    }

    /// Charge `n` units of analysis work against the whole-run step budget.
    /// False means the budget is spent: the caller records
    /// `max_analysis_steps` saturation and stops descending.
    pub(crate) fn try_charge_steps(&self, n: u64) -> bool {
        if self.timed_out() {
            return false;
        }
        if self
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            self.cancelled.set(true);
            return false;
        }
        if n > self.steps_room() {
            if self.startup_files.get() {
                self.startup_steps_saturated.set(true);
            } else {
                self.steps_saturated.set(true);
            }
            return false;
        }
        self.add_steps(n);
        true
    }

    /// Count `n` spent steps against the startup files' steps while they are
    /// walked, else against the command's.
    fn add_steps(&self, n: u64) {
        let spent = if self.startup_files.get() {
            &self.startup_steps
        } else {
            &self.steps
        };
        spent.set(spent.get() + n);
    }

    /// Steps still chargeable: what remains of the current segment's grant
    /// plus what remains of the shared pool, or while startup files are
    /// walked, of their own steps.
    fn steps_room(&self) -> u64 {
        if self.startup_files.get() {
            return self
                .max_analysis_steps
                .saturating_sub(self.startup_steps.get());
        }
        let (start, grant) = self
            .segment
            .get()
            .map_or((0, 0), |segment| (segment.steps, segment.grant_steps));
        self.max_analysis_steps
            .saturating_add(grant)
            .saturating_sub(self.pool_steps.get() + (self.steps.get() - start))
    }

    /// Retained bytes still chargeable, on the same terms as `steps_room`.
    fn bytes_room(&self) -> u64 {
        let (start, grant) = self
            .segment
            .get()
            .map_or((0, 0), |segment| (segment.bytes, segment.grant_bytes));
        self.max_analysis_bytes
            .saturating_add(grant)
            .saturating_sub(self.pool_bytes.get() + self.retained_bytes.get().saturating_sub(start))
    }

    /// Start a shell segment at `item`, its source and offset, `len` bytes
    /// long: charge what the previous one spent to its grant first and the
    /// pools after, then grant this one its share from what the reserve has
    /// left. A pool a costly earlier segment exhausted stays exhausted, but no
    /// longer stops this segment until its grant is spent too. The first
    /// segment is granted nothing, so a command of one segment keeps exactly
    /// the configured limits. An item walked again continues the segment
    /// under way instead, which its text then no longer pays for.
    pub(crate) fn begin_segment(&self, item: (std::rc::Rc<str>, u32), len: usize, nested: bool) {
        // Startup files spend their own steps, never a segment's grant.
        if self.startup_files.get() {
            return;
        }
        // A group's or branch's first item starts where the compound does,
        // so it continues the compound's segment.
        if self.segment_item.borrow().as_ref() == Some(&item) {
            return;
        }
        let fresh = self.segment_items.borrow_mut().insert(item.clone());
        *self.segment_item.borrow_mut() = Some(item);
        if !fresh {
            // Walking an item again is work no new text pays for.
            if let Some(segment) = self.segment.get() {
                self.segment.set(Some(ShellSegment {
                    paid: false,
                    ..segment
                }));
            }
            return;
        }
        // Once nested segments have no steps left to grant, a nested item
        // keeps the allowance of the segment it sits in: an empty grant
        // would replace that allowance and starve the item.
        if nested && (self.nested_reserve_steps.get() == 0 || self.reserve_steps.get() == 0) {
            return;
        }
        let (grant_steps, grant_bytes) = match self.segment.get() {
            Some(segment) => {
                let steps = self.steps.get() - segment.steps;
                let bytes = self.retained_bytes.get().saturating_sub(segment.bytes);
                let granted_steps = steps.min(segment.grant_steps);
                let granted_bytes = bytes.min(segment.grant_bytes);
                self.pool_steps
                    .set(self.pool_steps.get() + steps - granted_steps);
                self.pool_bytes
                    .set(self.pool_bytes.get() + bytes - granted_bytes);
                self.reserve_steps
                    .set(self.reserve_steps.get() - granted_steps);
                self.reserve_bytes
                    .set(self.reserve_bytes.get() - granted_bytes);
                if segment.nested {
                    self.nested_reserve_steps
                        .set(self.nested_reserve_steps.get() - granted_steps);
                    self.nested_reserve_bytes
                        .set(self.nested_reserve_bytes.get() - granted_bytes);
                }
                if !segment.paid && (self.steps_saturated.get() || self.bytes_saturated.get()) {
                    self.saturated_segments
                        .set(self.saturated_segments.get() + 1);
                }
                if self.saturated_segments.get() >= MAX_SATURATED_SEGMENTS {
                    self.reserve_steps.set(0);
                    self.reserve_bytes.set(0);
                }
                let (reserve_steps, reserve_bytes) = if nested {
                    (
                        self.reserve_steps
                            .get()
                            .min(self.nested_reserve_steps.get()),
                        self.reserve_bytes
                            .get()
                            .min(self.nested_reserve_bytes.get()),
                    )
                } else {
                    (self.reserve_steps.get(), self.reserve_bytes.get())
                };
                (
                    (self.max_analysis_steps / SEGMENT_STEPS_DIVISOR).min(reserve_steps),
                    (self.max_analysis_bytes / SEGMENT_BYTES_DIVISOR).min(reserve_bytes),
                )
            }
            None => {
                self.pool_steps.set(self.steps.get());
                self.pool_bytes.set(self.retained_bytes.get());
                (0, 0)
            }
        };
        self.segment.set(Some(ShellSegment {
            steps: self.steps.get(),
            bytes: self.retained_bytes.get(),
            grant_steps,
            grant_bytes,
            paid: len as u64 >= self.max_analysis_steps / SEGMENT_STEPS_DIVISOR,
            nested,
        }));
        // Only a grant lifts a saturation: without one the walk stops, as
        // it would without segments.
        if grant_steps > 0 {
            self.steps_saturated.set(false);
        }
        if grant_bytes > 0 {
            self.bytes_saturated.set(false);
        }
    }

    pub(crate) fn analysis_steps_remaining(&self) -> u64 {
        self.steps_room()
    }

    pub(crate) fn heredoc_expansions_remaining(&self) -> u64 {
        self.max_heredoc_expansions
            .saturating_sub(self.heredoc_expansions.get())
    }

    pub(crate) fn try_charge_heredoc_expansion(&self) -> bool {
        let next = self.heredoc_expansions.get().saturating_add(1);
        if next > self.max_heredoc_expansions {
            return false;
        }
        self.heredoc_expansions.set(next);
        true
    }

    /// Guard precision may be refused without exhausting the effect walk.
    pub(crate) fn try_charge_condition(&self, steps: u64, bytes: u64) -> bool {
        if steps > self.steps_room() || bytes > self.bytes_room() {
            return false;
        }
        self.add_steps(steps);
        self.retained_bytes.set(self.retained_bytes.get() + bytes);
        true
    }

    pub(crate) fn release_bytes(&self, bytes: u64) {
        self.retained_bytes.set(self.retained_bytes.get() - bytes);
    }

    /// Charge `n` accounted retained bytes against the whole-run byte budget.
    pub(crate) fn try_charge_bytes(&self, n: u64) -> bool {
        if self
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            self.cancelled.set(true);
            return false;
        }
        if n > self.bytes_room() {
            self.bytes_saturated.set(true);
            return false;
        }
        self.retained_bytes.set(self.retained_bytes.get() + n);
        true
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancelled.get()
    }

    /// Every step the analysis spent, the startup files' included.
    pub(crate) fn steps(&self) -> u64 {
        self.steps.get() + self.startup_steps.get()
    }

    pub(crate) fn retained_bytes(&self) -> u64 {
        self.retained_bytes.get()
    }

    pub(crate) fn note_state_scan(&self, entries: u64) {
        self.state_scan_entries
            .set(self.state_scan_entries.get().saturating_add(entries));
    }

    pub(crate) fn state_scan_entries(&self) -> u64 {
        self.state_scan_entries.get()
    }

    pub(crate) fn note_execution_edges_examined(&self, edges: u64) {
        self.execution_edges_examined
            .set(self.execution_edges_examined.get().saturating_add(edges));
    }

    pub(crate) fn execution_edges_examined(&self) -> u64 {
        self.execution_edges_examined.get()
    }

    /// Whether the steps of the walk under way, the command's or the
    /// startup files', are spent.
    pub(crate) fn steps_saturated(&self) -> bool {
        if self.startup_files.get() {
            self.startup_steps_saturated.get()
        } else {
            self.steps_saturated.get()
        }
    }

    pub(crate) fn bytes_saturated(&self) -> bool {
        self.bytes_saturated.get()
    }

    /// Invocations still chargeable under the effective cap.
    pub(crate) fn remaining(&self) -> u64 {
        self.cap.get().saturating_sub(self.nodes.get())
    }

    /// Enter a fair-share window allowing `share` further invocations
    /// (never more than the enclosing cap allows).
    pub(crate) fn push_window(&self, share: u64) -> Window {
        let prev = Window {
            cap: self.cap.get(),
            starved: self.window_starved.get(),
        };
        self.cap
            .set(self.nodes.get().saturating_add(share).min(prev.cap));
        self.window_starved.set(false);
        prev
    }

    pub(crate) fn pop_window(&self, prev: Window) {
        self.cap.set(prev.cap);
        self.window_starved.set(prev.starved);
    }

    /// Whether further work in the current window would be refused — set
    /// only once a charge has actually been refused (and its boundary
    /// recorded), so callers stop without re-reporting.
    pub(crate) fn exhausted(&self) -> bool {
        self.timed_out()
            || self.nodes_saturated.get()
            || self.window_starved.get()
            || self.steps_saturated()
            || self.bytes_saturated.get()
    }

    /// Mark the invocation budget saturated; true the first time only.
    pub(crate) fn note_nodes_saturated(&self) -> bool {
        !self.nodes_saturated.replace(true)
    }

    /// Mark the innermost window starved; true the first time only.
    pub(crate) fn note_window_starved(&self) -> bool {
        !self.window_starved.replace(true)
    }

    /// Mark the depth budget saturated; true the first time only.
    pub(crate) fn note_depth_saturated(&self) -> bool {
        !self.depth_saturated.replace(true)
    }

    /// Mark the shell-function depth budget saturated; true the first time only.
    pub(crate) fn note_function_depth_saturated(&self) -> bool {
        self.function_depth_refusals
            .set(self.function_depth_refusals.get() + 1);
        !self.function_depth_saturated.replace(true)
    }

    pub(crate) fn function_depth_refusals(&self) -> u64 {
        self.function_depth_refusals.get()
    }

    /// Mark the remaining starved source region; true the first time only.
    pub(crate) fn note_starved_region(&self) -> bool {
        !self.starved_region_recorded.replace(true)
    }

    fn exhausted_boundary(&self) -> Option<(BoundaryReason, &'static str)> {
        if self.nodes_saturated.get() {
            Some((BoundaryReason::EXECUTION_LIMIT, "max_execution_nodes"))
        } else if self.window_starved.get() {
            Some((BoundaryReason::BRANCH_STARVED, "max_execution_nodes"))
        } else {
            None
        }
    }
}

/// The analysis environment threaded through frontends and models: the model
/// catalog, configured limits, and the shared budget.
pub(crate) struct Nest<'a> {
    pub shell_prompt_hooks: bool,
    pub execute_umask_uncertain: std::cell::Cell<bool>,
    /// A limit left a sourced file unread, so the PATH later commands search
    /// may be one that file set.
    pub search_path_unread_at_limit: std::cell::Cell<bool>,
    pub registration: Option<&'a crate::Registration>,
    pub path_platform: effinterp_proto::PathPlatform,
    pub script_origins: RefCell<Vec<Option<String>>>,
    /// Values expanded by a parent frontend into the current inline source.
    /// Each frontend attaches them only to uses of text parsed from that
    /// source; ordinary literal subjects leave the entry empty.
    pub source_value_producers: RefCell<Vec<SourceValueFrame>>,
    /// Shell script named by `$0`, retained across sourcing for interpreter self re-reads.
    pub current_script: RefCell<Option<(String, String)>>,
    pub catalog: &'a Catalog,
    pub limits: &'a AnalysisLimits,
    pub budget: &'a Budget,
    /// Caller-supplied file-source access (None: file references stay opaque).
    pub resolver: Option<&'a dyn SourceResolver>,
    /// File origin of the root subject; inline subjects have none.
    pub source_origin: Option<&'a str>,
    /// Inline JavaScript loads every module in that launch, including a
    /// static import at the root. Repository entrypoints leave those
    /// requests to the linker and record no dependency gap.
    pub follow_root_js_dependencies: bool,
    /// The root subject's shell text. A shell reading this same text is
    /// reading the subject's own words, so the bytes they spell out came
    /// from the subject (`Shell::spells_subject`).
    pub subject_source: Option<&'a str>,
    /// Manifest scripts and Make recipes cannot admit files reached from their text.
    pub source_resolution_disabled: Cell<bool>,
    /// Source reads answer with the host's bytes as the call found them,
    /// whatever this call writes first (`Nest::reading_sources_before_call`).
    pub sources_before_call: Cell<bool>,
    /// The origin and text of the `package.json` whose script is being
    /// followed. A package manager run from that script's text reads the same
    /// manifest when its runtime cwd resolves to it, so that run may reuse it
    /// once; it is cleared while the nested script runs.
    pub package_manifest: RefCell<Option<(String, String)>>,
    /// Postgres routines the SQL inputs of one database client run have
    /// defined so far. The client sets it around each input it nests, so a
    /// routine one `-c` defines is known to the next; None outside a client.
    pub sql_routines: RefCell<Option<Vec<crate::sql::Routine>>>,
    /// Consumer-supplied values available only in the host realm.
    pub context: Option<&'a HostContext>,
    /// Repository source namespace for the subject currently being analyzed.
    /// The empty string is repository root.
    pub source_cwds: RefCell<Vec<Option<String>>>,
    /// Repository namespace of the current runtime cwd. The empty string is
    /// repository root; None means the runtime cwd is unknown.
    pub runtime_cwds: RefCell<Vec<Option<String>>>,
    /// Provenance for the cwd of each nested source analysis.
    pub cwd_nodes: RefCell<Vec<Option<ProvenanceRef>>>,
    /// Mount mappings visible to the current execution node. Each transition
    /// inherits the current mappings unless it enters a new container with an
    /// explicit storage declaration.
    pub mounts: RefCell<Vec<Vec<ContainerStorage>>>,
    /// Effective environment mutations visible to the current execution node.
    pub environments: RefCell<Vec<BTreeMap<String, Option<ResourceExpr>>>>,
    /// Provenance for effective environment values, keyed like `environments`.
    pub environment_nodes: RefCell<Vec<BTreeMap<String, ProvenanceRef>>>,
    /// Names deliberately absent from the effective environment. This keeps
    /// an unset value from being reseeded from the root host context.
    pub environment_unsets: RefCell<Vec<BTreeSet<String>>>,
    /// Exported names whose value was captured from a name-hiding command
    /// substitution. A child shell that imports one keeps it marked so its use
    /// as a command head is still recognized as obfuscated.
    pub environment_concealed: RefCell<Vec<BTreeSet<String>>>,
    /// Whether the inherited environment is a proven finite inventory.
    pub environment_closed: RefCell<Vec<bool>>,
    /// A scheduled program uses the scheduler's environment, whose unbound
    /// names are unknown even when the caller supplies its own environment.
    pub independent_environment: Cell<bool>,
    /// Evidence from admitted buffers, copied into nested execution without
    /// reopening the source.
    pub selected_source_inputs: RefCell<BTreeMap<String, SelectedSourceInput>>,
    /// Distinct invocation-selected source paths admitted during this plan.
    pub resolved_invocation_sources: RefCell<BTreeSet<String>>,
    /// Initial source evidence read by a speculative walk, handed to the
    /// real walk without asking the resolver for the same evidence again.
    pub probed_sources: RefCell<Vec<ProbedSource>>,
    /// Argv words after a `sh -c CODE` script, with their argument nodes:
    /// `$0`, `$1`, ... of the shell about to be analyzed. Set around exactly
    /// one nested shell transition and taken by that shell's analysis.
    pub shell_arguments: RefCell<Option<Vec<(Word, ProvenanceRef)>>>,
    /// Later writes in a launching shell's list, inherited by child shells
    /// so background jobs inside their source see the same races.
    pub shell_background_followup: RefCell<std::rc::Rc<crate::shell::LaterWrites>>,
    /// The shell analyzing the current command entered its cwd physically, so
    /// the PWD a nested shell inherits names the physical directory.
    pub physical_cwd: Cell<bool>,
    /// Import search roots for the next nested Python program. Set around
    /// exactly one Python transition and taken by that program's walk.
    pub python_import_search: RefCell<Option<crate::python::PythonImportSearch>>,
    /// Explicit Node eval/stdin ESM mode, scoped to its launcher.
    pub node_inline_module: Cell<bool>,
    /// A registered custom Node loader has unresolved module-selection semantics.
    pub node_custom_loader: Cell<bool>,
    /// Established prefix of the Ruby launch's load path, in runtime order.
    pub ruby_include_roots: RefCell<Vec<String>>,
    /// PHP's ordered include_path when supplied explicitly for this launch.
    pub php_include_paths: RefCell<Option<Vec<String>>>,
    /// Caller bindings for the next decoded Python exec in this interpreter.
    pub python_exec_imports: RefCell<Option<crate::python::PythonExecNamespace>>,
    /// The startup policy Python lends to its in-process pytest model.
    pub python_ignores_startup_environment: Cell<bool>,
    /// Python module lookups and imported function summaries observed during
    /// this invocation, keyed by exact search context and content.
    pub python_imports: crate::python::PythonImportCache,
    /// Dependency sources followed by path and the summaries used to compose
    /// calls into them.
    pub dependency_calls: crate::dependency_calls::DependencyCalls,
}

impl Nest<'_> {
    /// The tool dialect an invocation runs under
    /// ([`crate::builder::PlanBuilder::os_dialect`]).
    pub(crate) fn os_dialect(
        &self,
        builder: &crate::builder::PlanBuilder,
    ) -> effinterp_proto::OsDialect {
        builder.os_dialect()
    }

    /// Walk a login shell's startup files under their own share of the
    /// deadline and their own steps ([`Budget::walk_startup_share`]), and
    /// under their own count of resolved source files, so the command after
    /// them keeps all of its own. When the share or the steps run out first,
    /// the walk is undone whole: what it recorded in the plan (its deadline
    /// refusal included), the filesystem it modeled, the execution nodes it
    /// charged and the sources it selected. The result is then false, and
    /// the files are as unread as if no walk had started. A walk the
    /// caller's own deadline also ended stands as the refusal it is.
    pub(crate) fn walk_startup_files(
        &self,
        builder: &mut PlanBuilder,
        walk: impl FnOnce(&mut PlanBuilder),
    ) -> bool {
        // A login shell the startup files launch is part of their walk.
        if self.budget.walking_startup_files() {
            walk(builder);
            return true;
        }
        let checkpoint = builder.checkpoint();
        let budget = self.budget.snapshot();
        let selected = self.selected_source_inputs.borrow().clone();
        let probed = self.probed_sources.borrow().clone();
        let command_sources = self.resolved_invocation_sources.take();
        let read = self.budget.walk_startup_share(|| walk(builder)) || self.budget.timed_out();
        *self.resolved_invocation_sources.borrow_mut() = command_sources;
        if !read {
            builder.rollback_with_outcome(checkpoint);
            self.budget.restore(budget, true);
            *self.selected_source_inputs.borrow_mut() = selected;
            *self.probed_sources.borrow_mut() = probed;
        }
        read
    }

    /// The command model whose declared bindings a stage's flow follows: the
    /// one its name selects, or else the one the name its execution's word
    /// fixes selects (`PlanBuilder::launch_name`). A path outside the system
    /// directories (`/opt/homebrew/bin/cat`) or a word that fixes only the
    /// program's name (`"$TOOLS/cat"`) selects no model by name, but the
    /// model that ran still states the bytes it passes on. Those bindings
    /// certify only what the execution's own assurance does
    /// (`flow::command_bindings`).
    pub(crate) fn stage_flow_model(
        &self,
        builder: &PlanBuilder,
        name: Option<&str>,
        execution: Option<effinterp_proto::ExecutionNodeRef>,
    ) -> Option<&dyn crate::models::CommandModel> {
        name.and_then(|name| self.catalog.find(name)).or_else(|| {
            execution
                .and_then(|execution| builder.launch_name(execution))
                .and_then(|name| self.catalog.find(name))
        })
    }

    pub(crate) fn current_source_cwd(&self) -> Option<String> {
        self.source_cwds.borrow().last().cloned().unwrap_or(None)
    }

    pub(crate) fn current_runtime_cwd(&self) -> Option<String> {
        self.runtime_cwds.borrow().last().cloned().unwrap_or(None)
    }

    pub(crate) fn current_cwd_node(&self) -> Option<ProvenanceRef> {
        self.cwd_nodes.borrow().last().copied().unwrap_or(None)
    }

    /// Values expanded into the source text under analysis. A program the
    /// text launches opens a frame of its own with no source (`begin`), and
    /// the launching walk still reads that program's argv from the text, so
    /// the innermost frame that holds source text answers.
    pub(crate) fn current_source_value_producers(&self) -> Vec<SourceValueProducer> {
        self.source_value_producers
            .borrow()
            .iter()
            .rev()
            .find(|frame| !frame.source.is_empty())
            .map(|frame| frame.values.clone())
            .unwrap_or_default()
    }

    /// Values whose supplied source bytes overlap `range`, translated so the
    /// returned ranges are relative to its start.
    pub(crate) fn source_value_producers_in_range(
        &self,
        range: Range<usize>,
    ) -> Vec<SourceValueProducer> {
        self.current_source_value_producers()
            .into_iter()
            .filter_map(|value| {
                let start = value.bytes.start.max(range.start);
                let end = value.bytes.end.min(range.end);
                (start < end).then(|| SourceValueProducer {
                    bytes: start - range.start..end - range.start,
                    producer: value.producer,
                })
            })
            .collect()
    }

    /// Producers overlapping one parsed word of a statement found in the
    /// current source. PowerShell removes comments before parsing statements,
    /// so a statement that no longer occurs verbatim carries no source value.
    pub(crate) fn source_value_producers_in_statement_word(
        &self,
        statement: &str,
        word: Range<usize>,
    ) -> Vec<crate::flow::FlowRef> {
        let frames = self.source_value_producers.borrow();
        let Some(frame) = frames.iter().rev().find(|frame| !frame.source.is_empty()) else {
            return Vec::new();
        };
        let mut producers = frame
            .source
            .match_indices(statement)
            .flat_map(|(statement_start, _)| {
                let start = statement_start + word.start;
                let end = statement_start + word.end;
                frame
                    .values
                    .iter()
                    .filter(move |value| value.bytes.start < end && start < value.bytes.end)
                    .map(|value| value.producer.clone())
            })
            .collect::<Vec<_>>();
        producers.sort();
        producers.dedup();
        producers
    }

    /// Analyze nested source in the same execution level while retaining
    /// values that its caller expanded into the source text.
    pub(crate) fn with_source_value_producers<R>(
        &self,
        source: &str,
        producers: Vec<SourceValueProducer>,
        analyze: impl FnOnce() -> R,
    ) -> R {
        self.source_value_producers
            .borrow_mut()
            .push(SourceValueFrame {
                source: source.to_string(),
                values: producers,
            });
        let result = analyze();
        self.source_value_producers.borrow_mut().pop();
        result
    }

    /// As `nest`, for one stage of a pipeline the caller wires itself with
    /// `flow::build_pipeline`: the launch's flow stage is returned, with the
    /// launch's scope, instead of being built on its own. None when the
    /// request launched no single program (a choice of programs, a refused
    /// frame, a non-exec subject), whose stages are then built as `nest`
    /// builds them.
    pub(crate) fn nest_pipeline_stage(
        &self,
        builder: &mut PlanBuilder,
        transition: Transition,
        provenance: &[ProvenanceRef],
        depth: u64,
    ) -> Option<Box<(crate::flow::StageSpec, ProvenanceRef)>> {
        self.budget.request_pipeline_stage();
        self.nest(builder, transition, provenance, depth);
        self.budget.take_collected_pipeline_stage()
    }

    /// Enter, analyze and end a nested execution in its own frame.
    pub(crate) fn nest(
        &self,
        builder: &mut PlanBuilder,
        mut transition: Transition,
        provenance: &[ProvenanceRef],
        depth: u64,
    ) {
        // Only this launch answers a pipeline stage request; the launches
        // its analysis nests build their own stages.
        let pipeline_stage = self.budget.take_pipeline_stage_request();
        // Each program a choice of head word can name is a launch of its own.
        if let Some(launches) =
            transition.program_alternatives(self.limits.max_value_cardinality as usize)
        {
            for launch in launches {
                self.nest(builder, launch, provenance, depth);
            }
            return;
        }
        let subject = transition.subject.clone();
        let shell_text_executable = transition.shell_text_executable;
        let windows_search_shell = transition.windows_search_shell;
        let ignores_execute_bit = transition.ignores_execute_bit;
        let words = transition.words.clone();
        let stdin = transition.stdin.clone();
        let argv_provenance = transition.argv_provenance.clone();
        let command_search_path = transition.command_search_path.take();
        let cwd_node = transition.cwd_node;
        let runtime_cwd = transition
            .runtime_cwd
            .clone()
            .unwrap_or_else(|| self.current_runtime_cwd());
        if words.is_some() {
            // Exec analysis threads its cwd explicitly; its source stacks retain the caller namespace.
            transition.source_cwd = None;
            transition.runtime_cwd = None;
        } else {
            transition.cwd = transition.cwd.or_else(|| builder.current_execution_cwd());
            transition.source_span_offset.get_or_insert(0);
        }
        let Some(frame) = self.begin(builder, transition, provenance, depth) else {
            return;
        };
        if let Some(words) = words {
            let effect_start = builder.effects_len() as u32;
            let model_eligible = crate::exec::analyze_exec(
                builder,
                self,
                &words,
                stdin.as_ref(),
                crate::exec::UnresolvedHead::Opaque,
                None,
                argv_provenance.as_deref(),
                subject_cwd(&subject),
                runtime_cwd.as_deref(),
                command_search_path,
                shell_text_executable,
                windows_search_shell,
                ignores_execute_bit,
                Some(frame.scope),
                cwd_node,
                depth + 1,
            );
            let effect_end = builder.effects_len() as u32;
            let reading =
                crate::exec::stage_reading_without(builder, &words, effect_start..effect_end);
            let model_bindings = if model_eligible {
                let name = words
                    .first()
                    .and_then(Word::as_literal)
                    .map(|name| crate::models::program_name(name, subject_cwd(&subject)));
                self.stage_flow_model(builder, name.as_deref(), Some(frame.execution))
                    .map(|model| {
                        let mut bindings = model.causal_bindings(&words);
                        if let Some((words, _)) = &reading {
                            bindings.extend(model.causal_bindings(words));
                        }
                        bindings
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let spec = crate::flow::StageSpec {
                name: words.first().and_then(Word::as_literal).map(str::to_string),
                words,
                argument_producers: Vec::new(),
                unquoted_substitutions: Vec::new(),
                stdin_value: false,
                execution: Some(frame.execution),
                effect_start,
                effect_end,
                redirs: Vec::new(),
                inherited_redirs: Vec::new(),
                descriptor_operands: Vec::new(),
                span_node: None,
                model_bindings,
                reading,
                stdout_selections: Vec::new(),
                launches: Vec::new(),
            };
            if pipeline_stage {
                self.budget.collect_pipeline_stage(spec, frame.scope);
            } else if crate::flow::needs_single_stage(builder, &spec) {
                crate::flow::build_root_exec_stage(builder, spec, vec![frame.scope]);
            }
        } else {
            analyze_subject(
                builder,
                self,
                &subject,
                Some(frame.scope),
                cwd_node,
                depth + 1,
            );
        }
        frame.end(builder);
    }
}

/// The working directory a subject names, if any; SQL subjects have none.
pub(crate) fn subject_cwd(subject: &Subject) -> Option<&str> {
    match subject {
        Subject::Exec { cwd, .. }
        | Subject::Shell { cwd, .. }
        | Subject::Source { cwd, .. }
        | Subject::ToolCall { cwd, .. } => cwd.as_deref(),
        Subject::Sql { .. } => None,
    }
}

/// The host context a subject carries; SQL carries none.
pub(crate) fn subject_context(subject: &Subject) -> Option<&effinterp_proto::HostContext> {
    match subject {
        Subject::Exec { context, .. }
        | Subject::Shell { context, .. }
        | Subject::Source { context, .. }
        | Subject::ToolCall { context, .. } => Some(context),
        Subject::Sql { .. } => None,
    }
}

/// Route a subject to its frontend.
pub(crate) fn analyze_subject(
    builder: &mut PlanBuilder,
    nest: &Nest,
    subject: &Subject,
    scope: Option<ProvenanceRef>,
    cwd_node: Option<ProvenanceRef>,
    depth: u64,
) {
    if nest.budget.timed_out() {
        if !nest.budget.walking_startup_files()
            && let Subject::Shell { source, .. } = subject
            && let Some(execution) = builder.request_shell_source_execution(scope, source)
        {
            builder.note_command_walk_cut(effinterp_proto::CommandWalkCut {
                execution,
                span: effinterp_proto::ByteSpan {
                    start: 0,
                    end: source.len() as u32,
                },
            });
        }
        builder.note_deadline();
        return;
    }
    let first_effect = builder.effects_len();
    match subject {
        Subject::Exec { argv, cwd, .. } => {
            let words: Vec<Word> = argv.iter().map(Word::literal).collect();
            let runtime_cwd = nest.current_runtime_cwd();
            let effect_start = builder.effects_len() as u32;
            let model_eligible = crate::exec::analyze_exec(
                builder,
                nest,
                &words,
                None,
                crate::exec::UnresolvedHead::Opaque,
                None,
                None,
                cwd.as_deref(),
                runtime_cwd.as_deref(),
                None,
                false,
                crate::exec::WindowsSearchShell::Direct,
                false,
                scope,
                cwd_node,
                depth,
            );
            let effect_end = builder.effects_len() as u32;
            let name = words
                .first()
                .and_then(Word::as_literal)
                .map(|name| crate::models::program_name(name, cwd.as_deref()))
                .and_then(|name| name.rsplit('/').next().map(str::to_string));
            let reading =
                crate::exec::stage_reading_without(builder, &words, effect_start..effect_end);
            let model_bindings = if model_eligible {
                {
                    name.as_deref()
                        .and_then(|name| nest.catalog.find(name))
                        .map(|model| {
                            let mut bindings = model.causal_bindings(&words);
                            if let Some((words, _)) = &reading {
                                bindings.extend(model.causal_bindings(words));
                            }
                            bindings
                        })
                        .unwrap_or_default()
                }
            } else {
                Default::default()
            };
            let spec = crate::flow::StageSpec {
                name,
                words,
                argument_producers: Vec::new(),
                unquoted_substitutions: Vec::new(),
                stdin_value: false,
                execution: Some(builder.current_execution()),
                effect_start,
                effect_end,
                redirs: Vec::new(),
                inherited_redirs: Vec::new(),
                descriptor_operands: Vec::new(),
                span_node: None,
                model_bindings,
                reading,
                stdout_selections: Vec::new(),
                launches: Vec::new(),
            };
            if crate::flow::needs_single_stage(builder, &spec) {
                crate::flow::build_root_exec_stage(builder, spec, scope.into_iter().collect());
            }
        }
        Subject::Shell { source, cwd, .. } => {
            crate::shell::analyze_shell(
                builder,
                nest,
                source,
                cwd.as_deref(),
                cwd_node,
                scope,
                depth,
            );
        }
        Subject::Sql {
            source,
            dialect,
            connection,
        } => {
            crate::sql::analyze_sql(builder, nest, source, *dialect, connection, scope, depth);
        }
        Subject::Source {
            language,
            dialect,
            source,
            ..
        } => {
            let source_cwd = nest.current_source_cwd();
            let runtime_cwd = nest.current_runtime_cwd();
            crate::lang::analyze(
                builder,
                nest,
                language,
                *dialect,
                source,
                source_cwd.as_deref(),
                runtime_cwd.as_deref(),
                cwd_node,
                scope,
                depth,
            );
        }
        Subject::ToolCall { .. } => {
            crate::toolcall::analyze_tool_call(builder, nest, subject, depth);
        }
    }
    if !nest.budget.timed_out() {
        nest.catalog
            .apply_library_apis(builder, subject, first_effect);
    }
}
