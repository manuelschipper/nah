use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use effinterp_proto::{
    Analysis, Boundary, BoundaryClass, BoundaryReason, BoundaryRef, BoundaryScope, Condition,
    Coverage, CoverageClaim, CoverageLevel, Domain, Effect, ExecutionAssurance, ExecutionEdge,
    ExecutionGraph, ExecutionNode, ExecutionNodeRef, ExecutionRealm, ExecutionStreams,
    OccurrenceKind, Plan, ProvenanceKind, ProvenanceNode, ProvenanceRef, ResourceExpr,
    ResourceIdentity, SCHEMA_V2, Subject, ValidationError,
};

use crate::flow::{Flow, FlowStage, build_causality};
use crate::limits::{AnalysisLimits, NODE_BYTES};
use crate::nest::{Budget, subject_cwd};
use crate::resource_transfer::TransferBinding;
use crate::value::unresolved_resource;

mod checkpoint;
mod conditions;
mod control_reachability;
mod coverage;
mod dataflow;
mod effect_alternatives;
mod effect_emission;
mod execution_graph;
mod execution_inputs;
mod git_config;
mod library_api;
mod path_identity;
mod process_path_aliases;
mod provenance;
mod request_provenance;
mod source_writes;

pub(crate) use checkpoint::BuilderCheckpoint;
pub(crate) use execution_graph::{RuntimeShell, ScriptInterpreter};
use git_config::GitForeachBinding;
pub(crate) use git_config::{GitConfigScope, GitConfigWrite};
pub(crate) use library_api::exact_call_ranges;
pub(crate) use path_identity::{CreatedLinkReach, CreatedSourceAlternatives, DirectoryCreation};
pub(crate) use request_provenance::SourceAuthorship;
pub(crate) use source_writes::{HazardDepth, PlanReadingMark, SourceMutation, WrittenSource};
use source_writes::{SourceHazard, SourceWrite};

/// Every effect domain the engine can emit, plus a catch-all. A lost or
/// unmodeled boundary declares opacity across ALL of these (see
/// [`PlanBuilder::global_opacity`]) so a consumer can never infer that a
/// domain is unaffected merely because it is absent from the coverage map.
/// The engine's view of the canonical domain universe (defined once in the
/// protocol) — used wherever the builder must mark every domain opaque.
pub(crate) const KNOWN_DOMAINS: [&str; effinterp_proto::DOMAINS.len()] = effinterp_proto::DOMAINS;

/// Deepest resource-expression tree the builder accepts before widening the
/// whole expression to an unresolved family. Bounds adversarial Join/Union
/// nesting in the serialized plan.
const MAX_RESOURCE_DEPTH: usize = 32;

/// Incrementally assembles a valid plan. Owns provenance indexing, coverage
/// merging (a domain can only get worse), and central saturation of every
/// unbounded plan vector (effects, provenance nodes, boundaries, resource
/// depth), so frontends and models cannot produce a plan that overstates
/// coverage or grows without bound.
pub struct PlanBuilder {
    subject: Subject,
    analysis: Analysis,
    path_platform: effinterp_proto::PathPlatform,
    limits: AnalysisLimits,
    /// The whole-analysis step and retained-byte meters, shared with the
    /// frontends through [`crate::nest::Nest`].
    budget: Rc<Budget>,
    effects: Vec<Effect>,
    execution_nodes: Vec<ExecutionNode>,
    execution_source_authorship: Vec<SourceAuthorship>,
    execution_edges: Vec<ExecutionEdge>,
    pub(crate) background_pid_output: Option<effinterp_proto::BackgroundPidOutput>,
    background_waits: Vec<effinterp_proto::BackgroundWait>,
    pub(crate) has_written_background_pid: bool,
    /// The launchers of each execution, by the edges into it that are not
    /// cycles, in the order those edges were added.
    execution_launchers: BTreeMap<ExecutionNodeRef, Vec<ExecutionNodeRef>>,
    execution_stack: Vec<ExecutionNodeRef>,
    /// A direct JavaScript eval shares its caller's loader and module cache.
    js_evaluations: BTreeMap<ExecutionNodeRef, (ExecutionNodeRef, bool)>,
    /// Effect counts at which a command model said its program consumes
    /// standard input as program input, as `xargs` and `cat` do: the stage
    /// holding that point reads a redirected file as program input.
    stdin_consumers: Vec<usize>,
    /// Each execution whose model was also read without argv words it
    /// rejected or did not know (`exec::rejected_words`): the argv as written
    /// and the positions of those words in it.
    readings_without: BTreeMap<ExecutionNodeRef, (Vec<crate::word::Word>, Vec<usize>)>,
    /// While a model reads its argv without some words: the invocation's
    /// scope node and, for each position of that argv, the position of the
    /// same word in the argv as written. Argument nodes the model makes
    /// under that scope name the written position.
    pub(crate) argument_positions: Option<(ProvenanceRef, Vec<u32>)>,
    /// The details of every `argument_rejection` stated, in order.
    argument_rejections: Vec<String>,
    /// Every argv position a model stated it does not know or rejects as
    /// written, with the model's node, in order.
    rejected_arguments: Vec<(ProvenanceRef, u32)>,
    /// The shell a language runtime selected for each shell it started.
    runtime_shells: BTreeMap<ExecutionNodeRef, RuntimeShell>,
    /// Executions whose standard input a `<` redirection opened on a file,
    /// though the graph keeps their stdin stream on the launcher.
    file_stdin: BTreeSet<ExecutionNodeRef>,
    /// Structural limits that saturated within each execution node.
    execution_saturated: BTreeSet<ExecutionNodeRef>,
    effect_id_subjects: BTreeSet<ExecutionNodeRef>,
    provenance: Vec<ProvenanceNode>,
    request_computations: BTreeSet<ProvenanceRef>,
    values_from_absence: BTreeSet<ProvenanceRef>,
    /// Host-file byte offset for source spans in the subject currently being analyzed.
    source_span_offsets: Vec<u32>,
    /// The most recent source span minted, used as the location of a budget
    /// saturation charged where no span is in hand (a value walk, a bound
    /// variable, an effect whose provenance is all execution nodes).
    last_source_span: Option<(u32, u32)>,
    /// Structural memo: identical (kind, antecedents) nodes share one entry.
    /// Repeated walks of the same code (shell function calls, re-entered
    /// summaries) would otherwise mint duplicate nodes until
    /// `max_provenance_nodes` saturates and spans degrade to the sentinel.
    provenance_memo: HashMap<ProvenanceNode, ProvenanceRef>,
    /// The one deferred-launch marker every command a shell runs after a
    /// wait or in a repeating loop applies through (`delayed_launch`).
    delayed_launch: Option<ProvenanceRef>,
    /// Whether what the walk runs now may start long after the call, or run
    /// again later: it follows a `sleep` the call waited for, by any route (a
    /// subshell, a command substitution, a wrapper such as `env`, a script
    /// the call runs), or runs in a loop that repeats or sleeps. A background
    /// job's own waits end with its walk (`set_waited`).
    waited: bool,
    boundaries: Vec<Boundary>,
    coverage: BTreeMap<Domain, CoverageLevel>,
    saturated: BTreeMap<&'static str, bool>,
    /// Execution realms entered by nested container/remote transitions.
    /// Every effect added is stamped with the innermost realm.
    realm_stack: Vec<ExecutionRealm>,
    accounted_effect_bytes: u64,
    condition_stack: Vec<Condition>,
    /// Earlier shell chain operands established at the current source read.
    /// They qualify predicted bytes without duplicating conditions on effects.
    source_read_conditions: Vec<Condition>,
    condition_reservations: Vec<crate::condition_budget::ConditionReservation>,
    condition_overflow: usize,
    condition_call: Option<String>,
    shell_scalar_bindings: u64,
    /// The dataflow graph accumulated across the whole subject: stage
    /// occurrences in walk order, wiring edges, and the graph's own coverage.
    flow_stages: Vec<FlowStage>,
    flow_edges: Vec<Flow>,
    flow_coverage: CoverageLevel,
    wget_option_orders: BTreeMap<ExecutionNodeRef, crate::models::WgetOptionOrder>,
    /// Deferred def-use stages/edges (shell variable capture): buffered so a
    /// producer that never reaches a consumer adds nothing to the graph. Only
    /// stages referenced by an edge or listed in `pending_flow_keep`
    /// materialize, in `finish`.
    pending_flow_stages: Vec<FlowStage>,
    pending_flow_edges: Vec<Flow>,
    pending_flow_keep: BTreeSet<u32>,
    environment_value_producers: BTreeMap<ProvenanceRef, Vec<crate::flow::FlowRef>>,
    argument_source_values: BTreeMap<ProvenanceRef, Vec<crate::nest::SourceValueProducer>>,
    /// The value ranges of each argv word a shell launch expanded, by
    /// execution and argv position (`launch_argument_source_values`).
    launch_argument_source_values:
        BTreeMap<ExecutionNodeRef, Vec<Vec<crate::nest::SourceValueProducer>>>,
    /// Execution whose program stdout an environment read reaches. Usually
    /// this is the read's owner; a parent frontend may instead have expanded
    /// the read into a nested program's source text.
    program_environment_output_executions: BTreeMap<u32, ExecutionNodeRef>,
    /// Effect ranges of commands xargs ran, with the argv index xargs filled
    /// from its unrecovered stdin, for `settle_stdin_arguments`, and
    /// whether the stage that supplies that stdin has been settled.
    stdin_arguments: Vec<(std::ops::Range<u32>, u32, bool)>,
    /// Those operands whose stdin is a channel a deferred process writes,
    /// with that channel's stage, until the process has been analyzed.
    channel_arguments: Vec<(u32, std::ops::Range<u32>, u32)>,
    /// NUL-framed path names emitted by an execution, not file contents.
    stdout_paths: Vec<(ExecutionNodeRef, crate::models::PrintedPaths)>,
    /// The program name each launched execution's word fixes, whether or not
    /// a catalog model ran for it (`record_launch_name`), for the flow
    /// bindings of a stage that launched several programs or names its
    /// program by a path.
    launch_names: Vec<(ExecutionNodeRef, String)>,
    /// The exact text a launched process writes to its stdout, by the
    /// process's execution, where a frontend proves the program prints
    /// nothing else (`record_printed_text`).
    printed_texts: Vec<(ExecutionNodeRef, String, Option<String>)>,
    /// True only for final, unredirected stdout in the top-level shell.
    pub(crate) stdout_unconsumed: bool,
    /// The command's stdout is wired to a pipe, a channel or a redirected descriptor.
    pub(crate) stdout_redirected: bool,
    /// The command's stdout is the stdout of the launch that records
    /// effects printing to it (`begin_stdout_effect_record`): no pipe,
    /// capture or redirection lies between them.
    pub(crate) stdout_reaches_launch_stdout: bool,
    /// While a launch records them, the slots of the effects emitted by
    /// commands whose stdout reaches that launch's stdout.
    effects_printing_to_launch_stdout: Option<Vec<u32>>,
    /// The literal xargs stage a bare find listing feeds directly, when that
    /// xargs hands every item it reads to one command as operands.
    pub(crate) stdout_paths_consumer: Option<crate::models::PrintedPathConsumer>,
    /// The executable a host-observed `PATH` search certified for the
    /// invocation whose model is applying, while it applies.
    pub(crate) certified_executable: Option<String>,
    /// Executions whose PATH search an analysis limit cut
    /// (`PathSelection::limit_cut`). What such a program prints is unknown.
    pub(crate) limit_cut_lookups: std::collections::BTreeSet<effinterp_proto::ExecutionNodeRef>,
    /// Directories whose listing, read while a pipeline was measured, holds
    /// no name `xargs` would cut apart. The measuring walk leaves the
    /// pipeline's own removals behind as changes to the tree, so the walk
    /// that follows cannot repeat the reading and takes the answer from here.
    pub(crate) unsplit_listings: BTreeSet<(String, Option<u32>)>,
    /// Source-to-destination pairings recorded while lowering transfers, as
    /// slots into `effects`. `build_causality` turns them into
    /// `ResourceTransfer` edges once occurrence identity is final.
    transfer_bindings: Vec<TransferBinding>,
    /// Host file mutations in walk order. Later source reads see these writes
    /// instead of the file content as it existed before the invocation.
    source_writes: Vec<SourceWrite>,
    /// Potentially concurrent/repeated writes, whether they change path identity,
    /// whether background work outlives its enclosing region, and the length
    /// of `source_writes` when the region began. Pipeline hazards identify
    /// their stage so that stage's own ordered reads can still resolve source.
    source_hazards: Vec<SourceHazard>,
    /// Files whose bytes a shell read as code while it opened a command's
    /// redirections (a here-string's or a process substitution's capture),
    /// with the index of the here-string's redirection. The command checks
    /// them against the redirection targets the walk expands only after the
    /// command ran (`note_script_reads_rewritten`).
    script_reads: Vec<(String, Option<usize>)>,
    /// Files whose bytes were read as code, in walk order. A process
    /// substitution's body is walked after the script that started it, so
    /// its writes are checked against the reads made since it started
    /// (`code_reads_rewritten`).
    code_reads: Vec<String>,
    /// Whether some effect was named by a resolved path that differs from
    /// its spelling. Until one is, every recorded name is the spelled one,
    /// and a lookup by spelling needs no question to the host.
    renamed_entries: bool,
    /// The slots of the link creations whose stored text is being resolved
    /// through the host's links now (`physical_link_target`). That walk asks
    /// what the links on the way name, so a link whose text runs through
    /// itself (`ln -s a/../b a`) would ask about itself without end; a slot
    /// met again names nothing the plan can state, as the kernel's ELOOP.
    resolving_link_targets: std::cell::RefCell<Vec<usize>>,
    /// Link creations placed inside a destination that only may be a
    /// directory, as one an earlier step only may have made: each slot,
    /// with the destination's name, where the link stands in the
    /// alternative where it is no directory
    /// (`note_uncertain_link_landing`).
    uncertain_link_landings: Vec<(usize, ResourceExpr)>,
    /// Each host filesystem effect projected through a container bind mount,
    /// paired with the container effect whose identity it carries. The host
    /// path owns later name history, while the container effect retains the
    /// command that states a created link's stored target.
    bind_mount_effect_sources: Vec<(usize, usize)>,
    /// Whether each effect can leave a link entry in its own realm. Earlier
    /// effects do not change as the plan grows; a new transfer binding or
    /// checkpoint rollback clears answers whose source-to-destination
    /// history may have changed.
    link_making_effects: std::cell::RefCell<Vec<Option<bool>>>,
    /// How many leading effects are known to leave no link entry
    /// (`PlanBuilder::effects_may_make_link`). Cleared with
    /// `link_making_effects`.
    link_free_effects: std::cell::Cell<usize>,
    /// What each script's text says about its command order
    /// (`effect_alternatives::ScriptOrderAnswers`), read once per text.
    script_order_answers: std::cell::RefCell<effect_alternatives::ScriptOrderAnswers>,
    /// Name-history answers one outermost created-link query shares
    /// (`path_identity::NameHistoryCache`); empty between queries.
    name_history: std::cell::RefCell<path_identity::NameHistoryCache>,
    /// Host `git config` writes in walk order, so a later git invocation in
    /// the same subject reads the configuration they set.
    git_config_writes: Vec<GitConfigWrite>,
    /// Host `git config` writes that the enclosing unordered regions make
    /// concurrently with their reads (`git gc | git config gc.pruneExpire
    /// now`), so a read walked before the writer still sees them as possible.
    /// Each names the pipeline stage it runs in, as a stage-stack depth and
    /// position, when the region is a pipeline: that stage's own reads run
    /// in order with it and see it only once it is recorded.
    git_config_hazards: Vec<(Option<(usize, usize)>, GitConfigWrite)>,
    /// The position of each enclosing pipeline stage being walked,
    /// outermost first.
    pipeline_stages: Vec<usize>,
    /// The pipeline stage, as a stage-stack depth and position, of a loop
    /// that reads the printed paths of the producer being walked one by
    /// one: its writes do not race that producer's reads
    /// (`PlanBuilder::with_item_loop_writes_lifted`).
    item_loop_stage: Option<(usize, usize)>,
    /// Every `git submodule foreach` call walked, indexed by its binding id.
    git_foreach_bindings: Vec<GitForeachBinding>,
    /// The ids of the foreach calls whose command is being walked,
    /// innermost last.
    git_foreach_stack: Vec<usize>,
    /// The subject exported a variable whose name is not statically known.
    unknown_environment_names: bool,
    /// Callables being walked, for required-on-success reachability.
    control: crate::control_flow::ControlStack,
    /// Slots of one effect recorded as several per-process alias readings
    /// (`read_effect_process_aliases`): what a model states about the
    /// effect afterwards, such as its written content, holds for each.
    alias_reading_slots: Vec<std::ops::Range<u32>>,
}

impl PlanBuilder {
    /// Where `nodes` come from in the source: what an execution node among
    /// them cites (the launch's source span, which every reading of one
    /// launch shares, each under an execution node of its own), and any
    /// other node itself.
    pub(crate) fn launch_site(&self, nodes: &[ProvenanceRef]) -> Vec<ProvenanceRef> {
        nodes
            .iter()
            .flat_map(|node| {
                let entry = &self.provenance[node.0 as usize];
                match entry.kind {
                    ProvenanceKind::Execution { .. } => entry.antecedents.clone(),
                    _ => vec![*node],
                }
            })
            .collect()
    }

    pub fn new(
        subject: Subject,
        engine_version: String,
        model_set: String,
        limits: AnalysisLimits,
    ) -> Self {
        let path_platform = crate::paths::path_platform(subject_cwd(&subject));
        let argv = match &subject {
            Subject::Exec { argv, .. } => argv
                .iter()
                .map(|value| ResourceExpr::Literal {
                    value: value.clone(),
                })
                .collect(),
            _ => Vec::new(),
        };
        let cwd = subject_cwd(&subject).map(|path| ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath {
                path: crate::paths::normalize_cwd(path),
            },
        });
        let root = ExecutionNode {
            subject: subject.clone(),
            boundary: None,
            argv,
            cwd,
            environment: BTreeMap::new(),
            streams: ExecutionStreams::default(),
            prints_completion: false,
            function_output_unestablished: false,
            mounts: Vec::new(),
            source_span: None,
            realm: ExecutionRealm::Host,
            process_table: effinterp_proto::ProcessTable::Host,
            assurance: ExecutionAssurance::Exact,
            evidence: Vec::new(),
            input: None,
        };
        Self {
            subject,
            analysis: Analysis {
                engine_version,
                model_set,
                limits: limits.to_map(),
                outcome: effinterp_proto::AnalysisOutcome::Complete,
                command_walk_cuts: Vec::new(),
            },
            path_platform,
            budget: Rc::new(Budget::new(&limits)),
            limits,
            effects: Vec::new(),
            execution_nodes: vec![root],
            execution_source_authorship: vec![SourceAuthorship::Subject],
            execution_edges: Vec::new(),
            background_pid_output: None,
            background_waits: Vec::new(),
            has_written_background_pid: false,
            execution_launchers: BTreeMap::new(),
            execution_stack: vec![ExecutionNodeRef(0)],
            js_evaluations: BTreeMap::new(),
            stdin_consumers: Vec::new(),
            readings_without: BTreeMap::new(),
            argument_positions: None,
            argument_rejections: Vec::new(),
            rejected_arguments: Vec::new(),
            runtime_shells: BTreeMap::new(),
            file_stdin: BTreeSet::new(),
            execution_saturated: BTreeSet::new(),
            effect_id_subjects: BTreeSet::new(),
            provenance: Vec::new(),
            request_computations: BTreeSet::new(),
            values_from_absence: BTreeSet::new(),
            source_span_offsets: vec![0],
            last_source_span: None,
            provenance_memo: HashMap::new(),
            delayed_launch: None,
            waited: false,
            boundaries: Vec::new(),
            coverage: BTreeMap::new(),
            saturated: BTreeMap::new(),
            realm_stack: Vec::new(),
            accounted_effect_bytes: 0,
            condition_stack: Vec::new(),
            source_read_conditions: Vec::new(),
            condition_reservations: Vec::new(),
            condition_overflow: 0,
            condition_call: None,
            shell_scalar_bindings: 0,
            flow_stages: Vec::new(),
            wget_option_orders: BTreeMap::new(),
            flow_edges: Vec::new(),
            flow_coverage: CoverageLevel::Full,
            pending_flow_stages: Vec::new(),
            pending_flow_edges: Vec::new(),
            pending_flow_keep: BTreeSet::new(),
            environment_value_producers: BTreeMap::new(),
            argument_source_values: BTreeMap::new(),
            launch_argument_source_values: BTreeMap::new(),
            program_environment_output_executions: BTreeMap::new(),
            stdin_arguments: Vec::new(),
            channel_arguments: Vec::new(),
            stdout_paths: Vec::new(),
            launch_names: Vec::new(),
            printed_texts: Vec::new(),
            stdout_unconsumed: false,
            stdout_redirected: false,
            stdout_reaches_launch_stdout: true,
            effects_printing_to_launch_stdout: None,
            stdout_paths_consumer: None,
            certified_executable: None,
            limit_cut_lookups: Default::default(),
            unsplit_listings: BTreeSet::new(),
            transfer_bindings: Vec::new(),
            source_writes: Vec::new(),
            source_hazards: Vec::new(),
            script_reads: Vec::new(),
            code_reads: Vec::new(),
            renamed_entries: false,
            resolving_link_targets: Default::default(),
            uncertain_link_landings: Vec::new(),
            bind_mount_effect_sources: Vec::new(),
            link_making_effects: Default::default(),
            link_free_effects: Default::default(),
            script_order_answers: Default::default(),
            name_history: Default::default(),
            git_config_writes: Vec::new(),
            git_config_hazards: Vec::new(),
            pipeline_stages: Vec::new(),
            item_loop_stage: None,
            git_foreach_bindings: Vec::new(),
            git_foreach_stack: Vec::new(),
            unknown_environment_names: false,
            control: Default::default(),
            alias_reading_slots: Vec::new(),
        }
    }

    /// Enter an execution realm; effects added until the matching
    /// [`PlanBuilder::pop_realm`] are stamped with it.
    pub fn push_realm(&mut self, realm: ExecutionRealm) {
        self.realm_stack.push(realm);
    }

    pub fn pop_realm(&mut self) {
        self.realm_stack.pop();
    }

    pub(crate) fn current_realm(&self) -> ExecutionRealm {
        self.realm_stack.last().cloned().unwrap_or_default()
    }

    pub(crate) fn is_host_realm(&self) -> bool {
        self.realm_stack.last().is_none_or(ExecutionRealm::is_host)
    }

    pub(crate) fn set_deadline(&mut self, deadline: Option<crate::InvocationDeadline>) {
        self.budget.set_deadline(deadline);
    }

    /// Install the caller's observation channel for this analysis. Absent, the
    /// engine demands no host facts at all.
    pub(crate) fn set_observations(
        &mut self,
        observations: Option<std::sync::Arc<dyn crate::ObservationResolver>>,
    ) {
        Rc::get_mut(&mut self.budget)
            .expect("unshared builder budget")
            .observations = observations;
    }

    pub(crate) fn set_cancel_flag(
        &mut self,
        flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ) {
        Rc::get_mut(&mut self.budget)
            .expect("budget is not shared before analysis")
            .cancel = flag;
    }

    /// The shared budget this analysis charges. Handed to the frontends so a
    /// nested walk and the plan vectors draw from one pool.
    pub(crate) fn budget(&self) -> Rc<Budget> {
        self.budget.clone()
    }

    pub(crate) fn path_platform(&self) -> effinterp_proto::PathPlatform {
        self.path_platform
    }

    /// The tool dialect an invocation in the current realm runs under: the
    /// analyzed host's, since only the host realm carries host context. A
    /// container or remote realm runs tools of its own, so there it is
    /// unknown.
    pub(crate) fn os_dialect(&self) -> effinterp_proto::OsDialect {
        match crate::nest::subject_context(&self.subject) {
            Some(context) if self.is_host_realm() => context.os_dialect,
            _ => effinterp_proto::OsDialect::Unknown,
        }
    }

    /// Nested groups past the walker's frame bound. Established effects stay;
    /// the interior is not treated as absent. A deadline already recorded
    /// keeps its own refusal.
    pub(crate) fn note_nesting_limit(&mut self) {
        if self.analysis.outcome == effinterp_proto::AnalysisOutcome::Complete {
            self.analysis.outcome = effinterp_proto::AnalysisOutcome::Refused {
                kind: effinterp_proto::AnalysisRefusalKind::NestingLimit,
            };
        }
    }

    /// A nested execution the walk did not enter for its depth, or a launched
    /// script it could not read for its size. What it runs is unread, not
    /// absent. A measuring walk is rolled back, so only the real walk records
    /// it, and a deadline already recorded keeps its own refusal.
    pub(crate) fn note_executed_input_limit(&mut self) {
        if !self.budget.measuring()
            && self.analysis.outcome == effinterp_proto::AnalysisOutcome::Complete
        {
            self.analysis.outcome = effinterp_proto::AnalysisOutcome::Refused {
                kind: effinterp_proto::AnalysisRefusalKind::ExecutedInputLimit,
            };
        }
    }

    /// Code the shell runs from a file a write of the same command reaches at
    /// a point the walk cannot order: what runs is unknown, not absent.
    /// Recorded like an unread launch.
    pub(crate) fn note_unpinned_source(&mut self) {
        if !self.budget.measuring()
            && self.analysis.outcome == effinterp_proto::AnalysisOutcome::Complete
        {
            self.analysis.outcome = effinterp_proto::AnalysisOutcome::Refused {
                kind: effinterp_proto::AnalysisRefusalKind::UnpinnedSource,
            };
        }
    }

    /// Record an unread region of request-authored shell source.
    pub(crate) fn note_command_walk_cut(&mut self, cut: effinterp_proto::CommandWalkCut) {
        if cut.span.start < cut.span.end && !self.budget.measuring() {
            let cuts = &mut self.analysis.command_walk_cuts;
            if let Err(index) = cuts.binary_search(&cut) {
                cuts.insert(index, cut);
            }
        }
    }

    /// A later iteration can enter the very syntax an earlier one left
    /// unread, so that item is no longer a command walk cut.
    pub(crate) fn note_command_walk_entered(&mut self, cut: effinterp_proto::CommandWalkCut) {
        if !self.budget.measuring() {
            let cuts = &mut self.analysis.command_walk_cuts;
            if let Ok(index) = cuts.binary_search(&cut) {
                cuts.remove(index);
            }
        }
    }

    pub(crate) fn note_step_limit(&mut self) {
        if self.analysis.outcome == effinterp_proto::AnalysisOutcome::Complete {
            self.analysis.outcome = effinterp_proto::AnalysisOutcome::Refused {
                kind: effinterp_proto::AnalysisRefusalKind::StepLimit,
            };
        }
    }

    /// An unfinished invocation can affect effect and causality coverage alike.
    pub(crate) fn note_deadline(&mut self) {
        self.analysis.outcome = effinterp_proto::AnalysisOutcome::Refused {
            kind: effinterp_proto::AnalysisRefusalKind::DeadlineExceeded,
        };
        self.note_saturated_domains("invocation_deadline", &KNOWN_DOMAINS);
        self.note_saturated_domains("invocation_deadline", &["dataflow"]);
    }

    pub(crate) fn control_caps(&self) -> crate::control_flow::ControlCaps {
        crate::control_flow::ControlCaps {
            nodes: self.limits.max_causal_nodes,
            work: self.limits.max_causal_pairs,
        }
    }

    /// Record a limit's saturation once, degrading every known domain to
    /// partial (the overflow could have belonged to any domain). Returns true
    /// the first time a given limit saturates. Pushes the boundary directly to
    /// avoid recursing through the boundary cap.
    pub(crate) fn note_saturated(&mut self, limit: &'static str) -> bool {
        self.note_saturated_domains(limit, &KNOWN_DOMAINS)
    }

    fn note_saturated_domains(&mut self, limit: &'static str, domains: &[&str]) -> bool {
        let limit = if limit == "max_analysis_steps" && self.budget.timed_out() {
            "invocation_deadline"
        } else {
            limit
        };
        if limit == "invocation_deadline" {
            self.analysis.outcome = effinterp_proto::AnalysisOutcome::Refused {
                kind: effinterp_proto::AnalysisRefusalKind::DeadlineExceeded,
            };
        }
        if self.saturated.insert(limit, true).is_some() {
            let boundary = self
                .boundaries
                .iter_mut()
                .find(|boundary| boundary.limit.as_deref() == Some(limit))
                .expect("saturated limit has retained evidence");
            for domain in domains {
                let domain = Domain::new(*domain);
                if !boundary.domains.contains(&domain) {
                    boundary.domains.push(domain);
                }
            }
            for domain in domains {
                self.merge_coverage(Domain::new(*domain), CoverageLevel::Partial);
            }
            return false;
        }
        self.boundaries.push(Boundary {
            reason: BoundaryReason::LIMIT_SATURATED,
            class: BoundaryClass::Limit,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: domains.iter().map(|domain| Domain::new(*domain)).collect(),
            provenance: Vec::new(),
            limit: Some(limit.to_string()),
            detail: None,
        });
        for domain in domains {
            self.merge_coverage(Domain::new(*domain), CoverageLevel::Partial);
        }
        true
    }

    pub(crate) fn note_saturated_detail(&mut self, limit: &'static str, detail: String) {
        self.note_saturated(limit);
        if let Some(boundary) = self
            .boundaries
            .iter_mut()
            .find(|boundary| boundary.limit.as_deref() == Some(limit))
        {
            boundary.detail = Some(detail);
        }
    }

    /// [`PlanBuilder::note_saturated`] plus one source span for the construct
    /// being processed when the budget refused a charge, so a saturated plan
    /// says where the analysis stopped. The span node is minted past
    /// `max_provenance_nodes` — a one-shot reserve, like the boundary itself.
    pub(crate) fn note_saturated_at(
        &mut self,
        limit: &'static str,
        span: Option<(u32, u32)>,
    ) -> bool {
        let limit = if limit == "max_analysis_steps" && self.budget.timed_out() {
            "invocation_deadline"
        } else {
            limit
        };
        if limit == "invocation_deadline" {
            self.analysis.outcome = effinterp_proto::AnalysisOutcome::Refused {
                kind: effinterp_proto::AnalysisRefusalKind::DeadlineExceeded,
            };
        }
        let span = span.or(self.last_source_span);
        let first = self.note_saturated(limit);
        // A refusal charged without a span in hand (a value walk, a bound
        // variable) records the boundary; the next refusal that does have one
        // fills it in, so the boundary always says where analysis stopped.
        if let Some((start, end)) = span
            && let Some(index) = self.boundaries.iter().rposition(|boundary| {
                boundary.reason == BoundaryReason::LIMIT_SATURATED
                    && boundary.limit.as_deref() == Some(limit)
                    && boundary.provenance.is_empty()
            })
        {
            let node = self.reserved_span_node(start, end);
            self.boundaries[index].provenance = vec![node];
        }
        first
    }

    pub(crate) fn nested_stack_depths(&self) -> [usize; 3] {
        [
            self.execution_stack.len(),
            self.realm_stack.len(),
            self.source_span_offsets.len(),
        ]
    }

    /// Add an effect, respecting `max_effects`. On saturation the effect is
    /// dropped, one saturation boundary is recorded, and coverage degrades.
    /// The effect's shared step is charged before any normalization work.
    ///
    /// The returned slot is its index in the plan's effect
    /// list, or `None` when the effect was refused (an unregistered operation,
    /// or a saturated limit); a transfer emitter pairs the slots it gets back.
    pub fn effect(&mut self, effect: Effect) -> Option<u32> {
        self.effect_with_saturation_domains(effect, &KNOWN_DOMAINS, None)
    }

    pub fn node(&mut self, kind: ProvenanceKind, antecedents: &[ProvenanceRef]) -> ProvenanceRef {
        self.node_with_saturation_domains(kind, antecedents, &KNOWN_DOMAINS)
    }

    pub(crate) fn effects_saturated(&self) -> bool {
        self.saturated.contains_key("max_effects")
    }

    /// Necessity the budget refused to prove stays possible; the retained
    /// limit evidence names the causal precision that was lost.
    fn note_control_saturated(&mut self, limit: &'static str) {
        self.flow_coverage = CoverageLevel::Partial;
        let dataflow = Domain::new("dataflow");
        if let Some(boundary) = self.boundaries.iter_mut().find(|boundary| {
            boundary.reason == BoundaryReason::LIMIT_SATURATED
                && boundary.limit.as_deref() == Some(limit)
        }) {
            if !boundary.domains.contains(&dataflow) {
                boundary.domains.push(dataflow);
            }
            return;
        }
        self.saturated.insert(limit, true);
        self.boundaries.push(Boundary {
            reason: BoundaryReason::LIMIT_SATURATED,
            class: BoundaryClass::Limit,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![dataflow],
            provenance: Vec::new(),
            limit: Some(limit.to_string()),
            detail: None,
        });
    }

    /// Mark the causality graph truncated without degrading an effect domain.
    pub(crate) fn note_causality_saturated(&mut self, limit: &'static str) {
        self.flow_coverage = CoverageLevel::Partial;
        if self.saturated.insert(limit, true).is_some() {
            return;
        }
        self.boundaries.push(Boundary {
            reason: BoundaryReason::LIMIT_SATURATED,
            class: BoundaryClass::Limit,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new("dataflow")],
            provenance: Vec::new(),
            limit: Some(limit.to_string()),
            detail: None,
        });
    }

    pub fn boundary(&mut self, boundary: Boundary) -> BoundaryRef {
        self.boundary_with_coverage(boundary, CoverageLevel::Partial)
    }

    pub(crate) fn effects(&self) -> &[Effect] {
        &self.effects
    }

    pub(crate) fn boundaries(&self) -> &[Boundary] {
        &self.boundaries
    }

    pub(crate) fn provenance(&self) -> &[ProvenanceNode] {
        &self.provenance
    }

    pub(crate) fn execution_nodes(&self) -> &[ExecutionNode] {
        &self.execution_nodes
    }

    pub(crate) fn command_walk_cuts(&self) -> &[effinterp_proto::CommandWalkCut] {
        &self.analysis.command_walk_cuts
    }

    pub fn finish(mut self) -> Result<Plan, Vec<ValidationError>> {
        self.commit_pending_flows();
        for node in &mut self.execution_nodes {
            let mut seen = BTreeSet::new();
            node.evidence.retain(|reference| seen.insert(*reference));
        }
        for edge in &mut self.execution_edges {
            let mut seen = BTreeSet::new();
            edge.evidence.retain(|reference| seen.insert(*reference));
        }
        self.execution_edges.sort_by(|a, b| {
            (&a.from, &a.to, a.kind, a.cycle, &a.evidence).cmp(&(
                &b.from,
                &b.to,
                b.kind,
                b.cycle,
                &b.evidence,
            ))
        });
        self.execution_edges.dedup();
        self.flow_edges.sort_by(|a, b| {
            (&a.from, &a.to, &a.reason, &a.provenance).cmp(&(
                &b.from,
                &b.to,
                &b.reason,
                &b.provenance,
            ))
        });
        self.flow_edges.dedup();
        let max_nodes = usize::try_from(self.limits.max_causal_nodes).unwrap_or(usize::MAX);
        let max_edges = usize::try_from(self.limits.max_causal_edges).unwrap_or(usize::MAX);
        let max_depth = usize::try_from(self.limits.max_causal_depth).unwrap_or(usize::MAX);
        let max_pairs = usize::try_from(self.limits.max_causal_pairs).unwrap_or(usize::MAX);
        let mut execution_graph = ExecutionGraph {
            entry: ExecutionNodeRef(0),
            nodes: std::mem::take(&mut self.execution_nodes),
            edges: std::mem::take(&mut self.execution_edges),
            background_pid_output: self.background_pid_output.take(),
            background_waits: std::mem::take(&mut self.background_waits),
        };
        let request_selections = execution_graph.exact_request_selections();
        for effect in &mut self.effects {
            if request_selections.get(effect.execution.0 as usize) != Some(&true)
                || effect.condition.as_ref().is_some_and(Condition::is_widened)
            {
                effect.request_assurance = effinterp_proto::RequestAssurance::Conservative;
            }
        }
        let mut causality = build_causality(
            &self.subject,
            &self.effects,
            &execution_graph,
            &self.provenance,
            &self.boundaries,
            &self.flow_stages,
            &self.flow_edges,
            &self.transfer_bindings,
            &self.budget,
            self.path_platform,
            self.flow_coverage,
            max_nodes,
            max_edges,
            max_depth,
            max_pairs,
        );
        for node in &causality.graph.as_ref().unwrap().nodes {
            let OccurrenceKind::Boundary {
                reason,
                limit,
                detail,
            } = &node.occurrence
            else {
                continue;
            };
            if self.boundaries.iter().any(|boundary| {
                boundary.reason == *reason && boundary.limit == *limit && boundary.detail == *detail
            }) {
                continue;
            }
            self.boundaries.push(Boundary {
                reason: reason.clone(),
                class: BoundaryClass::Limit,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("dataflow")],
                provenance: node.provenance.clone(),
                limit: limit.clone(),
                detail: detail.clone(),
            });
        }
        // Retained plan evidence is authoritative: an emitted effect establishes
        // its domain, while every retained boundary lowers each domain it names.
        // Explicit frontend claims may add domains or lower these levels, but
        // cannot make a boundary-covered domain full through the worst-level merge.
        let effect_domains = self
            .effects
            .iter()
            .map(|effect| Domain::new(effect.operation.domain()))
            .collect::<BTreeSet<_>>();
        for domain in effect_domains {
            self.merge_coverage(domain, CoverageLevel::Full);
        }
        let boundary_domains = self
            .boundaries
            .iter()
            .flat_map(|boundary| boundary.domains.iter().cloned())
            .collect::<BTreeSet<_>>();
        for domain in boundary_domains {
            self.merge_coverage(domain, CoverageLevel::Partial);
        }
        // Claims are retained plan data. A refused charge uses the existing
        // bounded saturation reserve so even the byte limit remains explained.
        let claim_bytes = 3 * NODE_BYTES
            + self
                .coverage
                .keys()
                .map(|domain| 2 * NODE_BYTES + domain.0.len() as u64)
                .sum::<u64>()
            + self
                .boundaries
                .iter()
                .map(|boundary| boundary.domains.len() as u64 * NODE_BYTES)
                .sum::<u64>();
        if !self.budget.try_charge_bytes(claim_bytes) {
            self.note_saturated_at("max_analysis_bytes", None);
            // Do not retain an uncharged, potentially large gap index. Keep
            // one limit boundary covering all discarded gaps, and rebind
            // execution references before deriving the final positional refs.
            let domains = self
                .boundaries
                .iter()
                .flat_map(|boundary| boundary.domains.iter().cloned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let index = self
                .boundaries
                .iter()
                .position(|boundary| boundary.limit.as_deref() == Some("max_analysis_bytes"))
                .expect("byte saturation has retained evidence");
            let timeout = self
                .boundaries
                .iter()
                .find(|boundary| boundary.limit.as_deref() == Some("invocation_deadline"))
                .cloned();
            let mut boundary = self.boundaries.remove(index);
            boundary.domains = domains;
            self.boundaries = vec![boundary];
            if let Some(timeout) = timeout {
                self.boundaries.push(timeout);
            }
            for node in &mut execution_graph.nodes {
                if node.boundary.is_some() {
                    node.boundary = Some(BoundaryRef(0));
                }
            }
        }
        let mut gap_counts: BTreeMap<&Domain, usize> = BTreeMap::new();
        for boundary in &self.boundaries {
            for domain in &boundary.domains {
                *gap_counts.entry(domain).or_default() += 1;
            }
        }
        causality.coverage.gaps =
            Vec::with_capacity(*gap_counts.get(&Domain::new("dataflow")).unwrap_or(&0));
        let mut coverage: BTreeMap<Domain, CoverageClaim> = self
            .coverage
            .into_iter()
            .map(|(domain, level)| {
                let gaps = Vec::with_capacity(*gap_counts.get(&domain).unwrap_or(&0));
                (domain, CoverageClaim { level, gaps })
            })
            .collect();
        for (index, boundary) in self.boundaries.iter().enumerate() {
            for domain in &boundary.domains {
                let claim = if domain.0 == "dataflow" {
                    &mut causality.coverage
                } else {
                    coverage
                        .get_mut(domain)
                        .expect("boundary declares coverage")
                };
                let reference = BoundaryRef(index as u32);
                if claim.gaps.last() != Some(&reference) {
                    claim.gaps.push(reference);
                }
            }
        }
        let mut plan = Plan {
            schema: SCHEMA_V2.to_string(),
            subject: self.subject,
            analysis: self.analysis,
            effects: self.effects,
            execution_graph,
            provenance: self.provenance,
            boundaries: self.boundaries,
            coverage: Coverage(coverage),
            causality,
        };
        // Readers keep reasons outside the registry, but the engine emits only
        // registered ones: a consumer refuses a reason it has no code for.
        debug_assert!(
            plan.boundaries
                .iter()
                .all(|boundary| boundary.reason.spec().is_some()),
            "unregistered boundary reason in {:?}",
            plan.boundaries
        );
        effinterp_proto::stamp_and_validate_plan(&mut plan)?;
        Ok(plan)
    }
}

/// Widen any resource subtree deeper than `remaining` to an unresolved family,
/// so an adversarial deeply-nested Join/Union cannot make a plan unbounded.
fn bound_resource_depth(expr: &mut ResourceExpr, remaining: usize, family: &str) -> bool {
    if remaining == 0 {
        *expr = unresolved_resource(family);
        return true;
    }
    let mut widened = false;
    if let ResourceExpr::Concrete { identity } = expr {
        for value in identity.infrastructure_values_mut() {
            widened |= bound_resource_depth(value, remaining - 1, family);
        }
    }
    match expr {
        ResourceExpr::Property { base, .. } => {
            widened |= bound_resource_depth(base, remaining - 1, family);
        }
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::Process { argv_prefix, .. },
        } => {
            for arg in argv_prefix {
                widened |= bound_resource_depth(arg, remaining - 1, family);
            }
        }
        ResourceExpr::Join { parts }
        | ResourceExpr::Union {
            alternatives: parts,
        } => {
            for part in parts {
                widened |= bound_resource_depth(part, remaining - 1, family);
            }
        }
        ResourceExpr::Concrete { identity } if identity.scope().is_some() => {
            for value in identity.scope_mut().unwrap().values_mut() {
                widened |= bound_resource_depth(value, remaining - 1, family);
            }
        }
        ResourceExpr::Concrete { identity } => match identity {
            effinterp_proto::ResourceIdentity::GitRepository {
                worktree,
                git_dir,
                pathspec,
            } => {
                for resource in worktree.iter_mut().chain(git_dir).chain(pathspec) {
                    widened |= bound_resource_depth(resource, remaining - 1, family);
                }
            }
            effinterp_proto::ResourceIdentity::Artifact {
                endpoint,
                name,
                reference,
                ..
            } => {
                for value in [endpoint.as_mut(), name.as_mut()]
                    .into_iter()
                    .chain(reference.value_mut())
                {
                    widened |= bound_resource_depth(value, remaining - 1, family);
                }
            }
            effinterp_proto::ResourceIdentity::Process { argv, cwd, .. } => {
                for arg in argv {
                    widened |= bound_resource_depth(arg, remaining - 1, family);
                }
                if let Some(cwd) = cwd {
                    widened |= bound_resource_depth(cwd, remaining - 1, family);
                }
            }
            effinterp_proto::ResourceIdentity::Container { storage, .. } => {
                for storage in storage {
                    match storage {
                        effinterp_proto::ContainerStorage::BindMount {
                            host_path,
                            container_path,
                            ..
                        } => {
                            widened |= bound_resource_depth(host_path, remaining - 1, family);
                            widened |= bound_resource_depth(container_path, remaining - 1, family);
                        }
                        effinterp_proto::ContainerStorage::Volume { container_path, .. } => {
                            widened |= bound_resource_depth(container_path, remaining - 1, family)
                        }
                    }
                }
            }
            _ => {}
        },
        ResourceExpr::Literal { .. }
        | ResourceExpr::Parameter { .. }
        | ResourceExpr::Environment { .. }
        | ResourceExpr::Pattern { .. }
        | ResourceExpr::Unresolved { .. } => {}
    }
    widened
}
