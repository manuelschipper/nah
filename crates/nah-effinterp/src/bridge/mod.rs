//! Nah's in-process bridge to the effect engine: plan the selected input,
//! request the host observations the plan needs, and project the plan into
//! guard evidence bound to exactly that observation, which the composition
//! root completes with the shipped guards' matches.

mod codex_windows_shells;
mod command_shadow;
mod content_flow;
mod execution_owner;
mod fact_projection;
pub(crate) mod fresh_copy;
mod gap_classes;
mod git_content_selection;
mod git_hook_content;
mod git_loss;
pub(crate) mod grep_non_matching;
mod guard_host_facts;
mod hidden_character_names;
mod missing_delete;
mod model_identity;
mod moved_tree_delete;
pub use guard_host_facts::INSTALLED_PROGRAM_KEY_PREFIX;
mod input_selection;
mod invocation_calls;
mod label_propagation;
mod listed_key_reads;
mod literal_readback;
mod lookalike_packages;
mod observed_labels;
mod openclaw_plugins_tool;
mod recursive_read_filters;
mod resource_projection;
mod retyped_credentials;
mod shell_order;
pub(super) mod startup_code;
mod startup_sources;
#[cfg(test)]
mod tests;
mod written_config;

use effinterp_engine::{Engine, InvocationDeadline};
use effinterp_proto::Plan;
use nah_proto::ctx::{AbsolutePath, Ctx, Platform};
use nah_proto::effect_annotation::EffectAnnotation;
use nah_proto::effects;
use nah_proto::guard_host::{GuardHostFacts, ShippedGuardMatches, WrittenCommandPlan};
use nah_proto::labels::autorun::AutorunCommand;
use nah_proto::labels::hidden_characters::has_hidden_characters;
use nah_proto::labels::lexical_path::PathIdentity;
use nah_proto::observation::{
    EnvObservation, Observation, ObservationQuery, ObservationRequest, ObservationValue, Observed,
    UserHomeObservation,
};
use nah_proto::tool::ToolCallInput;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::source_observation::{
    CopiedSourceObservations, HostSourceObservations, SourceObservation, SourceProvider,
};
use nah_proto::runtime_protection::SelfProtectionProjection;

pub use codex_windows_shells::{
    CodexWindowsShellHost, CodexWindowsShellLaunch, ObservedEnvValue,
    resolve_codex_windows_shell_launches,
};
use content_flow::{add_content_searches, name_disclosed_credentials, project_content_flow};
pub(crate) use execution_owner::ExecutionOwners;
use fact_projection::project_effect_facts;
use guard_host_facts::ConversionHostFacts;
pub(crate) use guard_host_facts::extraction_archive_missing;
use input_selection::native_tool_call;
pub use input_selection::{SelectedInput, SourceLanguage};
use invocation_calls::{
    add_access_semantics_gaps, add_gap, project_coverage_attribution, project_invocation_calls,
};
use label_propagation::propagate_sensitivity;
pub use lookalike_packages::{DependencyLookalike, dependency_lookalikes};
use resource_projection::{resource_environment_names, whole_environment};
pub(crate) use shell_order::{
    EntryShellPositions, parsed_shell_order, shell_effect_spelled_after,
    shell_effects_spelled_in_order,
};
use startup_code::{StartupCode, StartupProgram, StartupWriter, WrittenStartup, startup_subject};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalKind {
    UnsupportedInput,
    UnsupportedContext,
    InvalidInput,
    InvalidObservation,
    AnalysisFailed,
    InvalidGraph,
    DeadlineExceeded,
    EnvironmentLimit,
    EnvironmentDrift,
}

/// Bounded refusal codes contain no source, environment value, or upstream error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdapterRefusal {
    pub kind: RefusalKind,
    pub root_tool: String,
    pub component: &'static str,
    pub code: &'static str,
}

/// Frozen replays, every decision of an unoptimised build, and the bridge's
/// own tests get this much wall time, so neither the interactive deadline nor
/// host load changes their verdict. A debug decision on a 1 MiB command takes
/// about 10 s of CPU, and on a host loaded several times over its cores its
/// wall time passed 60 s.
pub const REPLAY_EVIDENCE_BUDGET: std::time::Duration = std::time::Duration::from_secs(600);

/// One caller-supplied budget for a whole optional-evidence analysis. Environment
/// binding, source observations, engine work, and any reanalysis draw from the same
/// deadline; nothing resets it per import or per round. Expiry is a typed
/// refusal, not completed evidence or a policy verdict. The matcher work the
/// shipped guards may spend on the finished plan is bounded beside it.
pub struct EvidenceBudget {
    deadline: InvocationDeadline,
    observations: Option<std::sync::Arc<dyn crate::ObservationResolver>>,
    guard_work: effinterp_matcher::QueryLimits,
    listings: nah_observe::DecisionListings,
}
impl EvidenceBudget {
    pub fn after(duration: std::time::Duration) -> Self {
        Self::with_deadline(InvocationDeadline::after(duration))
    }

    /// Use the caller's deadline, including its CPU clock and wall ceiling,
    /// throughout planning, observations and reanalysis.
    pub fn with_deadline(deadline: InvocationDeadline) -> Self {
        Self {
            deadline,
            observations: None,
            guard_work: effinterp_matcher::QueryLimits::default(),
            listings: nah_observe::DecisionListings::default(),
        }
    }

    /// The directories the analysis lists on the host read whole, which the
    /// decision's observation then takes rather than reads again
    /// (`DecisionObservation::with_listings`).
    pub fn decision_listings(&self) -> nah_observe::DecisionListings {
        self.listings.clone()
    }

    /// Bound the shipped guards' matcher work by `limits` in place of the
    /// matcher's defaults.
    pub fn with_guard_work(mut self, limits: effinterp_matcher::QueryLimits) -> Self {
        self.guard_work = limits;
        self
    }

    /// The matcher work limits the shipped guards evaluate the finished plan
    /// within (`ShippedGuards::evaluate_within`).
    pub fn guard_work(&self) -> effinterp_matcher::QueryLimits {
        self.guard_work
    }

    /// Use caller-supplied initial path facts for a deterministic replay.
    pub fn with_observations(
        mut self,
        observations: std::sync::Arc<dyn crate::ObservationResolver>,
    ) -> Self {
        self.observations = Some(observations);
        self
    }

    /// The budget for a first planning round, whose walk may stop at half the
    /// time left. A plan that reads host values is bound only by a second
    /// round planned with the observed values, which needs the other half to
    /// walk as far again.
    pub fn first_round(&self) -> Self {
        Self {
            deadline: self.deadline.half(),
            observations: self.observations.clone(),
            guard_work: self.guard_work,
            listings: self.listings.clone(),
        }
    }

    /// Stop scheduling work, for example once a host observation exhausts its budget.
    pub fn expire(&self) {
        self.deadline.expire();
    }

    pub fn deadline_exceeded(&self) -> bool {
        self.deadline.expired()
    }
}

/// Host values one analysis plans with, each answered by the observation
/// handshake: environment variables (None means observed unset) and the home
/// directories the account database records for named users (None means it
/// has no entry for the user). An omitted name is unknown.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObservedHost {
    pub environment: BTreeMap<String, Option<String>>,
    /// Ambient search path for cache-query identity only, not a binding
    /// available to unrelated commands or shell expansions.
    pub cache_query_path: Option<String>,
    pub user_homes: BTreeMap<String, Option<String>>,
    pub process_identity: Option<effinterp_proto::ProcessIdentity>,
    /// PATH for the shadowing rule, independent of the engine's command lookup.
    pub privileged_command_path: Option<String>,
}

/// The bridge owns the engine plan; a plan is not guard evidence.
pub struct EvidencePlan {
    plan: Arc<Plan>,
    written_command_plans: BTreeMap<usize, Vec<WrittenCommandPlan>>,
    git_command_writes: BTreeSet<usize>,
    privileged_command_shadows: BTreeSet<usize>,
    written_startup: Vec<StartupCode>,
    /// The subject is startup code, so no directory or project root of the
    /// writing call may stand in for where it will run.
    startup_code: bool,
    /// The root call and what it makes enter the public selection: false only
    /// for startup code whose bytes the writing request did not supply.
    root_public: bool,
    root: ToolCallInput,
    request: ObservationRequest,
    /// The Git marker and nested repository queries of a delete inside a
    /// non-Git project, which `request` takes only once the environment
    /// round's roots show no Git project holds the working directory, but
    /// for the searches below build output, which it takes anywhere.
    repository_queries: guard_host_facts::RepositoryQueries,
    source_observations: Vec<SourceObservation>,
    path_observations: Vec<effinterp_proto::ProvenanceKind>,
    git_config_credentials: BTreeMap<String, Option<bool>>,
    host: ObservedHost,
    /// The native call as given, when its written content was past the input
    /// byte limit: the engine judged its target with that content left out,
    /// and only the credential scan reads it.
    withheld_call: Option<effinterp_proto::ToolCall>,
    /// Each write effect and startup file format whose code was judged, so
    /// the projection fails closed on a write it resolves to another.
    judged_startup: Vec<(usize, nah_proto::labels::host_integrity::StartupFile)>,
    /// Writes of the call itself whose startup code is not spelled out, a gap
    /// of the projection.
    unread_startup_writes: BTreeSet<usize>,
    /// Startup code this subject writes is left unread: past the execution
    /// depth, or, from startup code, with bytes Nah cannot read now.
    startup_code_unread: bool,
    /// An observation limit left where a write lands unknown, so whether it
    /// writes startup code is not established.
    startup_target_unlocated: bool,
}

impl EvidencePlan {
    /// The established effects and boundaries, including when later observation fails.
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// The code that files this call writes hand to a later program start.
    pub fn written_startup(&self) -> &[StartupCode] {
        &self.written_startup
    }

    /// Identifies the analyzed input together with the source bytes it selected, so
    /// an edited script or helper never reuses an earlier analysis.
    pub fn input_fingerprint(&self) -> String {
        effinterp_proto::canonical_hash(&(
            &self.root,
            &self.plan.subject,
            &self.source_observations,
            &self.path_observations,
        ))
    }

    /// Every source the engine demanded, with the identity of exactly the bytes served.
    pub fn source_observations(&self) -> &[SourceObservation] {
        &self.source_observations
    }
    /// Exact path queries and outcomes accepted by the engine, in provenance order.
    pub fn path_observations(&self) -> &[effinterp_proto::ProvenanceKind] {
        &self.path_observations
    }
    pub fn analysis_identity(&self) -> (&str, &BTreeMap<String, u64>) {
        (&self.plan.analysis.model_set, &self.plan.analysis.limits)
    }
    pub fn request(&self) -> &ObservationRequest {
        &self.request
    }
    /// Adds to the full request the path of the temporary directory that the
    /// environment round's `environment` observation read, so the guards
    /// see its canonical spelling.
    pub fn observe_temporary_directory_path(
        &mut self,
        environment: &Observation,
        platform: nah_proto::ctx::Platform,
    ) {
        let Some(query) =
            guard_host_facts::temporary_directory_path_query(&self.request, environment, platform)
        else {
            return;
        };
        let mut queries = self.request.queries().to_vec();
        queries.push(query);
        self.request =
            ObservationRequest::new(self.request.version(), self.request.request_id(), queries)
                .expect("a path query beside the cwd query keeps the request valid");
    }
    /// Adds to the full request the Git marker and nested repository
    /// queries of a delete inside a non-Git project, once the environment
    /// round's `environment` observation shows that no Git project holds the
    /// working directory. Inside one only the search below build output is
    /// asked (`RepositoryQueries::rebuilt_output_searches`): such a delete
    /// loses nothing unless a repository lies there.
    pub fn observe_repository_markers(
        &mut self,
        environment: &Observation,
        platform: nah_proto::ctx::Platform,
    ) {
        let outside_git =
            guard_host_facts::cwd_outside_git_projects(environment, self.root.cwd(), platform);
        let asked = self
            .repository_queries
            .queries
            .iter()
            .filter(|query| {
                outside_git
                    || matches!(query, ObservationQuery::NestedRepository { requested, .. }
                        if self.repository_queries.rebuilt_output_searches.contains(requested))
            })
            .cloned()
            .collect::<Vec<_>>();
        if asked.is_empty() {
            return;
        }
        let mut queries = self.request.queries().to_vec();
        queries.extend(asked);
        self.request =
            ObservationRequest::new(self.request.version(), self.request.request_id(), queries)
                .expect("path and search queries beside the cwd query keep the request valid");
    }
    /// Fulfil only facts absent from the engine's recorded metadata, then bind
    /// the combined observation to the original request.
    ///
    /// `observe` can be called more than once, with different query subsets
    /// under the same request ID, so it must answer each request by its
    /// queries. An error from it does not always fail this call: path facts
    /// can come back as `Unavailable` instead. `path_observation::fulfill_from_observation_manifest`
    /// states when.
    pub fn observe_with<F>(
        &mut self,
        ctx: &Ctx,
        self_protection: &SelfProtectionProjection,
        mut observe: F,
    ) -> Result<Observation, String>
    where
        F: FnMut(&ObservationRequest) -> Result<Observation, String>,
    {
        let observation = crate::path_observation::fulfill_from_observation_manifest(
            &self.request,
            &self.path_observations,
            ctx.platform(),
            &mut observe,
        )?;
        let archives = guard_host_facts::observed_archive_member_queries(
            &self.plan,
            ctx,
            &observation,
            self_protection,
        );
        let observation =
            self.observe_additional(observation, archives, ctx.platform(), &mut observe)?;
        let landings = guard_host_facts::archive_landing_queries(
            &self.plan,
            ctx.platform(),
            &observation,
            self.request.queries(),
        );
        self.observe_additional(observation, landings, ctx.platform(), observe)
    }

    fn observe_additional(
        &mut self,
        observation: Observation,
        queries: Vec<ObservationQuery>,
        platform: Platform,
        observe: impl FnMut(&ObservationRequest) -> Result<Observation, String>,
    ) -> Result<Observation, String> {
        if queries.is_empty() {
            return Ok(observation);
        }
        let version = self.request.version();
        let id = self.request.request_id();
        let request = ObservationRequest::new(
            version,
            id,
            self.request
                .queries()
                .iter()
                .filter(|query| {
                    matches!(
                        query,
                        ObservationQuery::Cwd { .. } | ObservationQuery::Roots { .. }
                    )
                })
                .cloned()
                .chain(queries.iter().cloned())
                .collect(),
        )
        .map_err(|error| error.to_string())?;
        let additional = crate::path_observation::fulfill_from_observation_manifest(
            &request,
            &[],
            platform,
            observe,
        )?;
        let combined = Observation::new(
            version,
            id,
            observation
                .facts()
                .iter()
                .chain(additional.facts().iter().filter(|fact| {
                    !matches!(
                        fact.query(),
                        ObservationQuery::Cwd { .. } | ObservationQuery::Roots { .. }
                    )
                }))
                .cloned()
                .collect(),
        )
        .map_err(|error| error.to_string())?;
        self.request = ObservationRequest::new(
            version,
            id,
            self.request
                .queries()
                .iter()
                .cloned()
                .chain(queries)
                .collect(),
        )
        .map_err(|error| error.to_string())?;
        Ok(combined)
    }
    pub fn host(&self) -> &ObservedHost {
        &self.host
    }
    /// The engine's walk stopped at the deadline: the plan holds what it
    /// established before then, behind an `invocation_deadline` boundary.
    pub fn deadline_exceeded(&self) -> bool {
        matches!(
            self.plan.analysis.outcome,
            effinterp_proto::AnalysisOutcome::Refused {
                kind: effinterp_proto::AnalysisRefusalKind::DeadlineExceeded
            }
        )
    }
    /// Nested shell groups past the walker's frame bound. Effects established
    /// outside the nest are still in the plan.
    pub fn nesting_limited(&self) -> bool {
        matches!(
            self.plan.analysis.outcome,
            effinterp_proto::AnalysisOutcome::Refused {
                kind: effinterp_proto::AnalysisRefusalKind::NestingLimit
            }
        )
    }

    /// A nested execution past the depth bound, startup code written past
    /// it, or a launched script past the size bound, was left unread.
    pub fn executed_input_limited(&self) -> bool {
        self.startup_code_unread
            || matches!(
                self.plan.analysis.outcome,
                effinterp_proto::AnalysisOutcome::Refused {
                    kind: effinterp_proto::AnalysisRefusalKind::ExecutedInputLimit
                }
            )
    }

    /// An observation limit kept Nah from establishing whether a write lands
    /// on startup code.
    pub fn startup_target_unlocated(&self) -> bool {
        self.startup_target_unlocated
    }

    /// Code the shell runs was read from a file a write of the same command
    /// reaches at a point the analysis cannot order, so its bytes are unknown.
    pub fn source_unpinned(&self) -> bool {
        matches!(
            self.plan.analysis.outcome,
            effinterp_proto::AnalysisOutcome::Refused {
                kind: effinterp_proto::AnalysisRefusalKind::UnpinnedSource
            }
        )
    }

    /// The call's written content was past the input byte limit: the plan
    /// judges the native write or edit's target, never that content.
    pub fn content_withheld(&self) -> bool {
        self.withheld_call.is_some()
    }

    pub fn step_limited(&self) -> bool {
        matches!(
            self.plan.analysis.outcome,
            effinterp_proto::AnalysisOutcome::Refused {
                kind: effinterp_proto::AnalysisRefusalKind::StepLimit
            }
        )
    }
}

fn adapter_refusal(input: &ToolCallInput, kind: RefusalKind, code: &'static str) -> AdapterRefusal {
    AdapterRefusal {
        kind,
        root_tool: input.tool().to_owned(),
        component: "effinterp",
        code,
    }
}

fn deadline_refusal(input: &ToolCallInput, component: &'static str) -> AdapterRefusal {
    AdapterRefusal {
        kind: RefusalKind::DeadlineExceeded,
        root_tool: input.tool().to_owned(),
        component,
        code: "deadline-exceeded",
    }
}

/// A walked engine invocation before plan finalization (`build_causality`,
/// validation, written-command sub-plans, and full observation planning).
/// Callers that loop on host environment changes inspect
/// [`WalkedEvidence::environment_request`] and [`WalkedEvidence::observed_environment`]
/// first, dropping mismatched rounds without paying for finalization.
pub struct WalkedEvidence<'a> {
    input: SelectedInput<'a>,
    ctx: &'a Ctx,
    host: ObservedHost,
    budget: &'a EvidenceBudget,
    sources: Option<&'a dyn SourceProvider>,
    host_sources: Option<HostSourceObservations>,
    site: nah_proto::tool::CallSite,
    subject: effinterp_proto::Subject,
    withheld_call: Option<effinterp_proto::ToolCall>,
    oversize: bool,
    limits: effinterp_engine::AnalysisLimits,
    walked: effinterp_engine::WalkedPlan,
    environment_request: Option<ObservationRequest>,
}

impl WalkedEvidence<'_> {
    pub fn host(&self) -> &ObservedHost {
        &self.host
    }

    pub fn command_walk_cuts(&self) -> &[effinterp_proto::CommandWalkCut] {
        self.walked.command_walk_cuts()
    }

    /// Observation request carrying only the host environment, user-home, and
    /// process-identity queries (plus the Cwd/Roots spine when needed) required
    /// to check whether `self.host()` already matches the host.
    pub fn environment_request(&self) -> Option<ObservationRequest> {
        self.environment_request.clone()
    }

    /// Extract the host bindings from an observation that answered
    /// [`Self::environment_request`].
    pub fn observed_environment(
        &self,
        observation: &Observation,
    ) -> Result<ObservedHost, AdapterRefusal> {
        let request = self.environment_request.as_ref().ok_or_else(|| {
            adapter_refusal(
                self.input.input(),
                RefusalKind::InvalidObservation,
                "observation-binding",
            )
        })?;
        bound_observed_host(self.input.input(), request, observation)
    }

    /// Finalize and validate only the engine's own `Plan`, without planning
    /// written startup/autorun commands or building the full observation
    /// request. Used on refusal paths (including after deadline expiry) so the
    /// caller still keeps the partial plan for failure reporting and suspicion
    /// checks even when the walk wrote an autorun command.
    pub fn finish_plan(self) -> Result<effinterp_proto::Plan, AdapterRefusal> {
        finish_walked_plan(self.input.input(), self.walked)
    }

    /// Build causality, validate the plan, judge written startup/autorun
    /// commands, and construct the full observation request.
    pub fn finish(self) -> Result<EvidencePlan, AdapterRefusal> {
        finish_walked_evidence(self)
    }
}

/// Walk the selected input and derive the host environment request without
/// running `PlanBuilder::finish()`, `build_causality()`, or `validate_plan()`.
/// Call [`WalkedEvidence::finish`] once the observed host matches.
pub fn walk_evidence<'a>(
    input: SelectedInput<'a>,
    ctx: &'a Ctx,
    host: ObservedHost,
    budget: &'a EvidenceBudget,
    sources: Option<&'a dyn SourceProvider>,
) -> Result<WalkedEvidence<'a>, AdapterRefusal> {
    let root = input.input();
    let fail = |code| adapter_refusal(root, RefusalKind::InvalidInput, code);
    if budget.deadline_exceeded() {
        return Err(deadline_refusal(root, "effinterp-engine"));
    }
    let byte_limit = || adapter_refusal(root, RefusalKind::UnsupportedInput, "input-byte-limit");
    let oversize = root.invocation_input().to_string().len() > INPUT_BYTE_LIMIT
        || matches!(input, SelectedInput::Source { source, .. } if source.len() > INPUT_BYTE_LIMIT)
        || matches!(input, SelectedInput::Exec { argv, .. } if argv.iter().map(String::len).sum::<usize>() > INPUT_BYTE_LIMIT);
    // Only a native write or edit can be judged without the bytes that put it
    // past the limit: its target alone decides the path guards, and the
    // credential scan reads those bytes within its own budget.
    if oversize && !matches!(input, SelectedInput::Native(_)) {
        return Err(byte_limit());
    }
    let mut withheld_call = None;
    let site = root
        .call_site(ctx.platform())
        .map_err(|_| fail("call-site"))?;
    let context = effinterp_proto::HostContext {
        env: host
            .environment
            .iter()
            .filter_map(|(name, value)| value.as_ref().map(|value| (name.clone(), value.clone())))
            .collect(),
        env_unset: host
            .environment
            .iter()
            .filter(|(_, value)| value.is_none())
            .map(|(name, _)| name.clone())
            .collect(),
        cache_query_path: host.cache_query_path.clone(),
        secure_execution: BTreeMap::new(),
        user_homes: host
            .user_homes
            .iter()
            .filter_map(|(user, home)| home.as_ref().map(|home| (user.clone(), home.clone())))
            .collect(),
        absent_users: host
            .user_homes
            .iter()
            .filter(|(_, home)| home.is_none())
            .map(|(user, _)| user.clone())
            .collect(),
        process_identity: host.process_identity.clone(),
        os_dialect: match ctx.platform() {
            Platform::Linux => effinterp_proto::OsDialect::Linux,
            Platform::Macos => effinterp_proto::OsDialect::Macos,
            Platform::Windows => effinterp_proto::OsDialect::Windows,
        },
        // Only the call's own command runs in the runtime's shell; startup
        // code runs in the shell whose profile holds it.
        shell: effinterp_proto::CommandShell::Bash,
        // Source subjects name the runtime of their own language.
        javascript_runtime: effinterp_proto::JavaScriptRuntime::Node,
        shell_arguments_empty: false,
        tool_path_expansion: effinterp_proto::ToolPathExpansion::Literal,
    };
    let cwd = Some(site.requested_cwd().as_str().to_owned());
    let build_source = |source: &str, language: SourceLanguage, cwd, context| {
        source_subject(root, source, language, cwd, context)
    };
    let subject = match input {
        SelectedInput::Shell(_) => effinterp_proto::Subject::Shell {
            source: root
                .input()
                .get("command")
                .and_then(|v| v.as_str())
                .ok_or_else(|| fail("shell-command"))?
                .to_owned(),
            cwd,
            context: effinterp_proto::HostContext {
                shell: root.shell(),
                shell_arguments_empty: true,
                ..context
            },
        },
        SelectedInput::Exec { argv, .. } => effinterp_proto::Subject::Exec {
            argv: argv.to_vec(),
            cwd,
            context,
        },
        SelectedInput::Source {
            source, language, ..
        } => build_source(source, language, cwd, context)?,
        SelectedInput::Startup { code, .. } => startup_subject(code, context, &build_source)?,
        SelectedInput::Native(_) => {
            // An oversize call the bridge cannot convert is judged by nothing.
            let mut call = native_tool_call(root)
                .map_err(|refusal| if oversize { byte_limit() } else { refusal })?;
            if oversize {
                withheld_call = Some(call.clone());
            }
            if oversize
                && (!withhold_written_content(&mut call)
                    || serde_json::to_string(&call)
                        .map_or(true, |call| call.len() > INPUT_BYTE_LIMIT))
            {
                return Err(byte_limit());
            }
            effinterp_proto::Subject::ToolCall {
                call,
                cwd,
                context: effinterp_proto::HostContext {
                    tool_path_expansion: root.tool_path_expansion(),
                    ..context
                },
            }
        }
    };
    effinterp_proto::validate_subject(&subject).map_err(|_| fail("subject"))?;
    let engine = Engine::new()
        .with_causality_detail(true)
        .with_shell_prompt_hooks(matches!(
            input,
            SelectedInput::Startup {
                code: StartupCode {
                    program: StartupProgram::Shell {
                        runs_before_prompt: true,
                        ..
                    },
                    ..
                },
                ..
            }
        ))
        .with_subject_from_request(match input {
            SelectedInput::Startup { code, .. } => code.written_from_request,
            _ => true,
        });
    let limits = engine.limits().clone();
    let host_sources = sources.is_none().then(|| {
        HostSourceObservations::new(
            site.requested_cwd().clone(),
            ctx.home().clone(),
            limits.max_source_bytes,
            budget.deadline.clone(),
        )
    });
    let walked = {
        let initial_sources = sources.unwrap_or_else(|| host_sources.as_ref().unwrap());
        let parent_writes = match input {
            SelectedInput::Startup { code, .. } => code.source_writes.as_ref(),
            _ => None,
        };
        let startup_sources = parent_writes.map(|written| startup_sources::StartupSources {
            initial: initial_sources,
            written,
        });
        let walk_sources = startup_sources
            .as_ref()
            .map_or(initial_sources, |sources| sources as &dyn SourceProvider);
        let observations = budget.observations.clone().unwrap_or_else(|| {
            std::sync::Arc::new(crate::path_observation::HostPathObservations::new(
                site.requested_cwd().clone(),
                budget.deadline.clone(),
                // The engine bounds its requests three times by this limit: for
                // what its effects reach, for naming them, and for what a login
                // shell's startup files reach, so neither of the others can use
                // up the first.
                limits.max_observation_requests.saturating_mul(3),
                budget.listings.clone(),
            ))
        });
        engine
            .walk_with_observations(
                &subject,
                Some(&budget.deadline),
                Some(walk_sources),
                Some(observations),
            )
            .map_err(|_| adapter_refusal(root, RefusalKind::AnalysisFailed, "analysis-failed"))?
    };
    let environment_request = walked_environment_request(
        root,
        ctx,
        &site,
        &host,
        walked.effects(),
        walked.boundaries(),
        walked.provenance(),
        walked.execution_nodes(),
        sources.map(|s| s.observations()).unwrap_or_else(|| {
            host_sources
                .as_ref()
                .map(SourceProvider::observations)
                .unwrap_or_default()
        }),
    )?;
    Ok(WalkedEvidence {
        input,
        ctx,
        host,
        budget,
        sources,
        host_sources,
        site,
        subject,
        withheld_call,
        oversize,
        limits,
        walked,
        environment_request,
    })
}

/// Analyze direct validated input with graph detail, serving the scripts and imports
/// the engine demands under `budget`. Host values must originate in the
/// request/observation handshake, and no repository resolver is installed.
///
/// `sources` supplies those bytes; `None` reads the host beneath the invocation
/// cwd, which is what every production caller passes. A replay supplies its own
/// provider so the analysing host's disk stays out of the decision.
pub fn plan_evidence(
    input: SelectedInput<'_>,
    ctx: &Ctx,
    host: ObservedHost,
    budget: &EvidenceBudget,
    sources: Option<&dyn SourceProvider>,
) -> Result<EvidencePlan, AdapterRefusal> {
    walk_evidence(input, ctx, host, budget, sources)?.finish()
}

fn source_subject(
    root: &ToolCallInput,
    source: &str,
    language: SourceLanguage,
    cwd: Option<String>,
    context: effinterp_proto::HostContext,
) -> Result<effinterp_proto::Subject, AdapterRefusal> {
    let context = effinterp_proto::HostContext {
        javascript_runtime: match language {
            SourceLanguage::BunJavaScript => effinterp_proto::JavaScriptRuntime::Bun,
            _ => effinterp_proto::JavaScriptRuntime::Node,
        },
        ..context
    };
    let (language, dialect) = match language {
        SourceLanguage::Python => ("python", None),
        SourceLanguage::JavaScript | SourceLanguage::BunJavaScript => {
            ("js", Some(effinterp_proto::SourceDialect::Js))
        }
        SourceLanguage::TypeScript => ("js", Some(effinterp_proto::SourceDialect::Ts)),
        SourceLanguage::PowerShell => ("powershell", None),
        SourceLanguage::Cmd => ("cmd", None),
        _ => {
            return Err(adapter_refusal(
                root,
                RefusalKind::UnsupportedInput,
                "source-language",
            ));
        }
    };
    Ok(effinterp_proto::Subject::Source {
        source: source.to_owned(),
        language: language.into(),
        dialect,
        cwd,
        context,
    })
}

struct CollectedEnvironmentBindings {
    names: BTreeSet<String>,
    users: BTreeSet<String>,
    discloses_environment: bool,
    cache_query_path: bool,
    needs_process_identity: bool,
}

/// Collect the host environment variables, user homes, and process identity
/// referenced by a walked or finalized plan.
fn collect_environment_bindings(
    root: &ToolCallInput,
    host: &ObservedHost,
    effects: &[effinterp_proto::Effect],
    boundaries: &[effinterp_proto::Boundary],
    provenance: &[effinterp_proto::ProvenanceNode],
    execution_nodes: &[effinterp_proto::ExecutionNode],
    causality: Option<&effinterp_proto::CausalityGraph>,
) -> Result<CollectedEnvironmentBindings, AdapterRefusal> {
    let mut names = BTreeSet::new();
    // An alias may expand to a non-Git command and leave no git.* effect.
    // The external helper search still decides whether that alias runs.
    if provenance.iter().any(|node| {
        matches!(
            &node.kind,
            effinterp_proto::ProvenanceKind::ModelApplication { model } if model == "git/git@v0"
        )
    }) {
        names.insert("GIT_EXEC_PATH".into());
    }
    // Locale facts need the inherited environment without treating those
    // observations as effects (or sources of command output).
    for node in provenance {
        match &node.kind {
            effinterp_proto::ProvenanceKind::CaseInsensitiveMatch {
                locale_observation_variables,
                ..
            } => names.extend(
                locale_observation_variables
                    .iter()
                    .map(|variable| variable.as_str().to_owned()),
            ),
            effinterp_proto::ProvenanceKind::SedPosixModeRequest { execution }
                if execution_nodes[*execution as usize].realm.is_host() =>
            {
                names.insert("POSIXLY_CORRECT".into());
            }
            _ => {}
        }
    }
    // A configuration file can hand the runtime's ripgrep `--no-ignore`.
    if input_selection::native_search_reads_ignore_files(root) {
        names.insert(input_selection::RIPGREP_CONFIGURATION_VARIABLE.to_owned());
    }
    let mut users = host.user_homes.keys().cloned().collect::<BTreeSet<_>>();
    let mut discloses_environment = false;
    let mut cache_query_path = host.cache_query_path.is_some();
    let mut needs_process_identity = host.process_identity.is_some();
    // Visit only modeled resource fields, never caller-owned native JSON objects.
    for effect in effects {
        resource_environment_names(&effect.resource, &mut names);
        // Git's read-only observer does not inherit the invocation's location
        // selectors. Bind them before planning filename or state queries.
        if effect.realm.is_host()
            && (effect.operation.as_str().starts_with("git.")
                || effect.attributes.get("tracked_only")
                    == Some(&effinterp_proto::AttrValue::Bool(true)))
        {
            names.extend(
                effinterp_proto::GIT_REPOSITORY_ENVIRONMENT
                    .iter()
                    .chain(effinterp_proto::GIT_UNOBSERVED_REPOSITORY_ENVIRONMENT)
                    .copied()
                    .map(str::to_owned),
            );
            names.insert("GIT_NO_REPLACE_OBJECTS".into());
        }
        // Content selection also needs the supplied configuration and pathspec modes.
        if effect.realm.is_host() && effect.attributes.contains_key("content_selection") {
            names.extend(
                [
                    "GIT_CONFIG_COUNT",
                    "GIT_CONFIG_PARAMETERS",
                    "GIT_LITERAL_PATHSPECS",
                    "GIT_NOGLOB_PATHSPECS",
                    "GIT_GLOB_PATHSPECS",
                    "GIT_ICASE_PATHSPECS",
                ]
                .map(str::to_owned),
            );
        }
        // Git pathspec modes determine what a discard reaches.
        if effect.realm.is_host()
            && matches!(
                effect.operation.as_str(),
                "git.worktree_discard" | "git.worktree_discard_request" | "git.clean_request"
            )
        {
            names.extend(
                [
                    "GIT_LITERAL_PATHSPECS",
                    "GIT_NOGLOB_PATHSPECS",
                    "GIT_GLOB_PATHSPECS",
                    "GIT_ICASE_PATHSPECS",
                ]
                .map(str::to_owned),
            );
        }
        // A chown to the invoking user takes nothing from them, so the
        // translation reads who that is.
        if effect.realm.is_host()
            && effect.operation.as_str() == "filesystem.metadata"
            && effect.attributes.get("action")
                == Some(&effinterp_proto::AttrValue::String("chown".into()))
        {
            needs_process_identity = true;
        }
        if effect.operation.as_str() == "environment.read"
            && let effinterp_proto::ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::EnvironmentVariable { name },
            } = &effect.resource
        {
            if name == "PATH"
                && effect.attributes.get("cache_query_path")
                    == Some(&effinterp_proto::AttrValue::Bool(true))
            {
                cache_query_path = true;
            } else {
                names.insert(name.clone());
            }
        }
        discloses_environment |= effect.operation.as_str() == "environment.read"
            && whole_environment(&effect.resource)
            && effect.attributes.get("output")
                == Some(&effinterp_proto::AttrValue::String("stdout".into()));
    }
    for boundary in boundaries {
        if let Some(resource) = &boundary.affected_resource {
            resource_environment_names(resource, &mut names);
            // A boundary naming variables (Python's site startup) resolves once they are observed.
            let variables = match resource {
                effinterp_proto::ResourceExpr::Union { alternatives } => alternatives.as_slice(),
                resource => std::slice::from_ref(resource),
            };
            for variable in variables {
                match variable {
                    effinterp_proto::ResourceExpr::Concrete {
                        identity: effinterp_proto::ResourceIdentity::EnvironmentVariable { name },
                    } => {
                        names.insert(name.clone());
                    }
                    // A named user's `~user` resolves once the account's home is observed.
                    effinterp_proto::ResourceExpr::Concrete {
                        identity: effinterp_proto::ResourceIdentity::UserHome { user },
                    } => {
                        users.insert(user.clone());
                    }
                    _ => {}
                }
            }
        }
    }
    for node in execution_nodes {
        needs_process_identity |= node.realm.is_host()
            && matches!(&node.subject, effinterp_proto::Subject::Exec { argv, .. }
                if argv.first().is_some_and(|name| matches!(name.rsplit('/').next(), Some("whoami" | "id"))));
        for resource in node
            .argv
            .iter()
            .chain(node.cwd.iter())
            .chain(node.environment.values().flatten())
            .chain(node.streams.stdin_value.iter().map(|value| &value.value))
        {
            resource_environment_names(resource, &mut names);
        }
        if let Some(input) = &node.input {
            if let effinterp_proto::ExecutionSelector::Environment { variable } = &input.selector {
                names.insert(variable.clone());
            }
            if let Some(resource) = &input.selected {
                resource_environment_names(resource, &mut names);
            }
            if let effinterp_proto::ExecutionSelection::Search { candidates, .. } = &input.selection
            {
                for resource in candidates {
                    resource_environment_names(resource, &mut names);
                }
            }
        }
    }
    if let Some(causality) = causality {
        for node in &causality.nodes {
            match &node.occurrence {
                effinterp_proto::OccurrenceKind::Value { value } => {
                    resource_environment_names(value, &mut names)
                }
                effinterp_proto::OccurrenceKind::ResourceInteraction { resource, .. } => {
                    resource_environment_names(resource, &mut names)
                }
                _ => {}
            }
        }
    }
    names.extend(host.environment.keys().cloned());
    // Once a content selection's `GIT_CONFIG_COUNT` is observed, its pairs
    // say whether the configuration they set leaves the selection observed.
    if let Some(Some(count)) = host.environment.get("GIT_CONFIG_COUNT") {
        names.extend(effinterp_proto::git_config_pair_names(count));
    }
    if names.len() + users.len() > 256 {
        return Err(adapter_refusal(
            root,
            RefusalKind::EnvironmentLimit,
            "environment-names",
        ));
    }
    Ok(CollectedEnvironmentBindings {
        names,
        users,
        discloses_environment,
        cache_query_path,
        needs_process_identity,
    })
}

/// Build the `effinterp-environment-v1` request directly from pre-finalization
/// walk slices so a mismatched round can be discarded before `finish()`.
#[allow(clippy::too_many_arguments)]
fn walked_environment_request(
    root: &ToolCallInput,
    ctx: &Ctx,
    site: &nah_proto::tool::CallSite,
    host: &ObservedHost,
    effects: &[effinterp_proto::Effect],
    boundaries: &[effinterp_proto::Boundary],
    provenance: &[effinterp_proto::ProvenanceNode],
    execution_nodes: &[effinterp_proto::ExecutionNode],
    source_observations: Vec<SourceObservation>,
) -> Result<Option<ObservationRequest>, AdapterRefusal> {
    let mut env_queries = crate::observation_request::search_path_env_queries(
        effects,
        boundaries,
        provenance,
        execution_nodes,
        site,
    );
    if effects
        .iter()
        .any(|effect| command_shadow::candidate(effect, ctx.platform()).is_some())
    {
        env_queries.push(ObservationQuery::Env {
            key: command_shadow::PATH_KEY.into(),
            name: "PATH".into(),
        });
    }
    env_queries.extend(guard_host_facts::temporary_directory_query_from_effects(
        effects,
        ctx.platform(),
    ));
    let CollectedEnvironmentBindings {
        names,
        users,
        cache_query_path,
        needs_process_identity,
        ..
    } = collect_environment_bindings(
        root,
        host,
        effects,
        boundaries,
        provenance,
        execution_nodes,
        None,
    )?;
    let has_repository_queries = if effects.iter().any(|effect| {
        effect.realm.is_host()
            && (effect.operation.as_str() == "filesystem.delete"
                || effect.attributes.get("recursive")
                    == Some(&effinterp_proto::AttrValue::Bool(true))
                || crate::observation_request::subtree_reached_whole_in_effects(effects, effect))
    }) {
        let mut existing = Vec::new();
        for effect in effects {
            if !effect.realm.is_host() || effect.operation.domain() != "filesystem" {
                continue;
            }
            let resources = crate::observation_request::finite_members(&effect.resource)
                .unwrap_or_else(|| std::slice::from_ref(&effect.resource));
            for resource in resources {
                if let Some((path, _)) = crate::observation_request::observation_bound(resource) {
                    existing.push(ObservationQuery::Path {
                        key: String::new(),
                        requested: path.into_owned(),
                        cwd_key: crate::observation_request::CWD_KEY.into(),
                        inspect_descendants: false,
                        symlink_traversal: nah_proto::observation::SymlinkTraversal::None,
                        skip_ignored: false,
                    });
                }
            }
        }
        existing.extend(source_path_queries(&existing, &source_observations));
        !guard_host_facts::repository_queries_from_parts(
            effects,
            execution_nodes,
            root,
            ctx,
            &existing,
        )
        .queries
        .is_empty()
    } else {
        false
    };
    let spine = has_repository_queries || !users.is_empty() || needs_process_identity;
    let mut selected = Vec::new();
    if spine {
        selected.push(ObservationQuery::Cwd {
            key: crate::observation_request::CWD_KEY.into(),
            requested: site.requested_cwd().clone(),
        });
        selected.push(ObservationQuery::Roots {
            key: crate::observation_request::ROOTS_KEY.into(),
            cwd_key: crate::observation_request::CWD_KEY.into(),
        });
    }
    selected.extend(env_queries);
    if needs_process_identity {
        selected.push(ObservationQuery::ProcessIdentity {
            key: "effinterp-process-identity".into(),
        });
    }
    if cache_query_path && !names.contains("PATH") {
        selected.push(ObservationQuery::Env {
            key: CACHE_QUERY_PATH_KEY.into(),
            name: "PATH".into(),
        });
    }
    selected.extend(
        names
            .into_iter()
            .enumerate()
            .map(|(index, name)| ObservationQuery::Env {
                key: format!("effinterp-env-{index:04}"),
                name,
            }),
    );
    selected.extend(users.into_iter().enumerate().map(|(index, name)| {
        ObservationQuery::UserHome {
            key: format!("effinterp-user-{index:04}"),
            name,
        }
    }));
    Ok((!selected.is_empty()).then(|| {
        ObservationRequest::new(
            nah_proto::ctx::SchemaVersion::V1,
            "effinterp-environment-v1",
            selected,
        )
        .expect("an env-only or spine-carrying subset of a valid request is valid")
    }))
}

/// The files a write names: its one concrete path, or each alternative of a
/// union of concrete paths, as PowerShell's `$PROFILE` lowers to. Any other
/// resource names no file whose startup code can be judged here.
fn written_file_paths(resource: &effinterp_proto::ResourceExpr) -> Vec<&String> {
    fn file_path(resource: &effinterp_proto::ResourceExpr) -> Option<&String> {
        match resource {
            effinterp_proto::ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            } => Some(path),
            _ => None,
        }
    }
    match resource {
        effinterp_proto::ResourceExpr::Union { alternatives } => alternatives
            .iter()
            .map(file_path)
            .collect::<Option<Vec<_>>>()
            .unwrap_or_default(),
        resource => file_path(resource).into_iter().collect(),
    }
}

fn finish_walked_evidence(walked: WalkedEvidence<'_>) -> Result<EvidencePlan, AdapterRefusal> {
    let WalkedEvidence {
        input,
        ctx,
        host,
        budget,
        sources,
        host_sources,
        site,
        subject,
        withheld_call,
        oversize,
        limits,
        walked,
        ..
    } = walked;
    let root = input.input();
    let fail = |code| adapter_refusal(root, RefusalKind::InvalidInput, code);
    let byte_limit = || adapter_refusal(root, RefusalKind::UnsupportedInput, "input-byte-limit");
    let build_source = |source: &str, language: SourceLanguage, cwd, context| {
        source_subject(root, source, language, cwd, context)
    };
    let initial_sources = sources.unwrap_or_else(|| host_sources.as_ref().unwrap());
    let parent_writes = match input {
        SelectedInput::Startup { code, .. } => code.source_writes.as_ref(),
        _ => None,
    };
    let startup_sources = parent_writes.map(|written| startup_sources::StartupSources {
        initial: initial_sources,
        written,
    });
    let sources = startup_sources
        .as_ref()
        .map_or(initial_sources, |sources| sources as &dyn SourceProvider);
    let plan = Arc::new(finish_walked_plan(root, walked)?);
    // Startup code, what a write puts in a startup file, runs at a later
    // program start, so it is kept for the composition root to judge as a
    // call of its own. A profile's code is also planned here, apart from the
    // effects of the write itself, so policy can choose which content flows
    // justify a handoff.
    let mut written_command_plans = BTreeMap::<usize, Vec<WrittenCommandPlan>>::new();
    let mut git_command_writes = BTreeSet::new();
    let written_context = match &subject {
        effinterp_proto::Subject::Shell { context, .. }
        | effinterp_proto::Subject::Exec { context, .. }
        | effinterp_proto::Subject::Source { context, .. }
        | effinterp_proto::Subject::ToolCall { context, .. } => context,
        _ => unreachable!("the bridge selects shell, exec, source or native input"),
    };
    // A later runtime has its own environment. A PATH observed for the
    // current call, for example, says nothing about how it will find tools.
    let autorun_context = effinterp_proto::HostContext {
        os_dialect: written_context.os_dialect,
        ..Default::default()
    };
    // The profile belongs to this account. Its home and the account database
    // still apply when the shell starts with its own command search path.
    let profile_context = effinterp_proto::HostContext {
        env: BTreeMap::from([(
            "HOME".to_owned(),
            written_context
                .env
                .get("HOME")
                .cloned()
                .unwrap_or_else(|| ctx.home().as_str().to_owned()),
        )]),
        user_homes: written_context.user_homes.clone(),
        absent_users: written_context.absent_users.clone(),
        ..autorun_context.clone()
    };
    let plan_written_command =
        |subject: &effinterp_proto::Subject,
         from_request,
         shell_prompt_hooks,
         sources: &dyn effinterp_engine::SourceResolver| {
            Engine::new()
                .with_causality_detail(true)
                .with_subject_from_request(from_request)
                .with_shell_prompt_hooks(shell_prompt_hooks)
                .analyze_with_deadline(subject, &budget.deadline, Some(sources))
                .map_err(|_| fail("written-shell-content"))
        };
    let mut written_startup = Vec::new();
    let mut startup_code_unread = false;
    let mut startup_target_unlocated = false;
    // Startup code that writes further startup code is judged level by
    // level, and the level past the execution depth is left unread.
    let writer = StartupWriter {
        level: match input {
            SelectedInput::Startup { code, .. } => code.level + 1,
            _ => 1,
        },
        from_request: match input {
            SelectedInput::Startup { code, .. } => code.written_from_request,
            _ => true,
        },
        from_git_hook: matches!(
            input,
            SelectedInput::Startup { code, .. } if code.self_protection_only()
        ),
        max_level: limits.max_execution_depth,
    };
    let mut path_observations = crate::path_observation::host_observation_manifest(&plan);
    // Write targets are looked up apart from the engine's own requests on
    // the host, so a call whose effects used those up still locates its
    // writes.
    let target_observations = budget.observations.clone().unwrap_or_else(|| {
        std::sync::Arc::new(crate::path_observation::HostPathObservations::new(
            site.requested_cwd().clone(),
            budget.deadline.clone(),
            limits.max_observation_requests.saturating_mul(2),
            budget.listings.clone(),
        ))
    });
    let mut privileged_command_shadows =
        host.privileged_command_path
            .as_deref()
            .map_or_else(BTreeSet::new, |path| {
                command_shadow::shadowing_effects(&plan, ctx.platform(), path, |path| {
                    observe_initial_path(
                        &mut path_observations,
                        &*target_observations,
                        path,
                        budget,
                    )
                })
            });
    use nah_proto::labels::host_integrity::{StartupFile, startup_file};
    let mut judged_startup = Vec::new();
    let mut shell_profile_writes = Vec::new();
    let mut powershell_profile_writes = Vec::new();
    let mut unread_startup_writes = BTreeSet::new();
    let mut copied_sources = CopiedSourceObservations::new(sources, &limits);
    for (index, effect) in plan.effects.iter().enumerate() {
        if !matches!(
            effect.operation.as_str(),
            "filesystem.write" | "filesystem.create"
        ) || !effect.realm.is_host()
        {
            continue;
        }
        // A write to one of several known files (PowerShell's `$PROFILE`
        // names both the PowerShell 7 and the Windows PowerShell profile)
        // may land in either, so each is judged as the file it is.
        for path in written_file_paths(&effect.resource) {
            // A write through a link lands in the file the host resolves it to,
            // and a later start may read it under either name, the one the
            // command opened, which the engine already followed to `path`, or
            // the one the link reaches: its code is judged in the format of each
            // startup file it is.
            let mut names = vec![path.clone()];
            names.extend(crate::annotate::spelled_path(effect).map(str::to_owned));
            names.extend(effect.provenance.iter().filter_map(|node| {
                match &plan.provenance.get(node.0 as usize)?.kind {
                    effinterp_proto::ProvenanceKind::HostObservation {
                        outcome:
                            effinterp_proto::ObservationOutcome::Path(effinterp_proto::PathFact {
                                entry,
                                followed: effinterp_proto::Fact::Known(target),
                                ..
                            }),
                        ..
                    } if target.path == *path => Some(entry.clone()),
                    _ => None,
                }
            }));
            let mut files = Vec::new();
            let (write_target, folds_case) =
                write_target(&mut path_observations, &*target_observations, path, budget);
            let identity = PathIdentity::new(ctx.platform(), folds_case);
            match write_target {
                WriteTarget::Linked(target) => names.push(target),
                WriteTarget::Spelled => {}
                // The observation request cap left where the write lands unknown.
                WriteTarget::Unknown => startup_target_unlocated = true,
            }
            if written_config::writes_git_command(&names, path, ctx, identity, effect, sources) {
                git_command_writes.insert(index);
            }
            for command in written_config::autorun_commands(
                &names,
                path,
                ctx,
                identity,
                effect,
                &mut copied_sources,
            ) {
                if budget.deadline_exceeded() {
                    return Err(deadline_refusal(root, "effinterp-engine"));
                }
                let (subject, hidden) = match command {
                    AutorunCommand::Shell(source) => {
                        let hidden = has_hidden_characters(&source);
                        (
                            effinterp_proto::Subject::Shell {
                                source,
                                cwd: None,
                                context: autorun_context.clone(),
                            },
                            hidden,
                        )
                    }
                    AutorunCommand::Exec(argv) => {
                        let hidden = argv.iter().any(|word| has_hidden_characters(word));
                        (
                            effinterp_proto::Subject::Exec {
                                argv,
                                cwd: None,
                                context: autorun_context.clone(),
                            },
                            hidden,
                        )
                    }
                };
                // A configured command is a separate future execution. Planning
                // each in isolation prevents a download in one hook from being
                // attributed to another hook.
                let content_plan = plan_written_command(&subject, true, false, sources)?;
                written_command_plans
                    .entry(index)
                    .or_default()
                    .push(WrittenCommandPlan {
                        plan: content_plan,
                        autorun_hidden_characters: Some(hidden),
                    });
            }
            for name in &names {
                if let Ok(target) = nah_proto::ctx::AbsolutePath::new(ctx.platform(), name)
                    && let Some(file) = startup_file(name, &target, ctx.home(), identity)
                    && !files.contains(&file)
                {
                    files.push(file);
                }
            }
            let copied = if writer.level == 1
                && files
                    .iter()
                    .any(|file| matches!(file, StartupFile::ShellProfile { .. }))
            {
                copied_sources.copied_content(effect)
            } else {
                None
            };
            for file in files {
                // Startup code is judged by its bytes, so a startup file is never
                // written with content Nah did not read.
                if oversize {
                    return Err(byte_limit());
                }
                judged_startup.push((index, file));
                let mut code = match writer.written(file, effect, copied.as_deref()) {
                    WrittenStartup::Code(code) => code,
                    WrittenStartup::Inert => continue,
                    // Startup code that writes a startup file it does not spell
                    // out, such as a copy, writes bytes that exist only at that
                    // later start: it may run anything. A direct write of them
                    // leaves its file's code a gap of the projection.
                    WrittenStartup::Unread => {
                        if effect.attributes.contains_key("written_content")
                            || effect.attributes.contains_key("written_fragment")
                            || matches!(input, SelectedInput::Startup { .. })
                        {
                            startup_code_unread = true;
                        } else {
                            unread_startup_writes.insert(index);
                        }
                        continue;
                    }
                };
                match file {
                    StartupFile::ShellProfile { .. } => {
                        shell_profile_writes.push((index, written_startup.len()));
                    }
                    StartupFile::PowerShellProfile => {
                        powershell_profile_writes.push((index, written_startup.len()));
                    }
                    StartupFile::PythonPathConfiguration | StartupFile::PythonCustomize => {}
                }
                if matches!(
                    file,
                    StartupFile::ShellProfile { .. } | StartupFile::PowerShellProfile
                ) {
                    if matches!(file, StartupFile::ShellProfile { .. }) {
                        code.source_writes = Some(Arc::new(startup_sources::StartupSourceWrites {
                            plan: Arc::clone(&plan),
                            profile_write: index,
                            parent: parent_writes.cloned(),
                        }));
                    }
                    let profile_sources = code.source_writes.as_ref().map(|written| {
                        startup_sources::StartupSources {
                            initial: initial_sources,
                            written,
                        }
                    });
                    let content_plan = plan_written_command(
                        &startup_subject(&code, profile_context.clone(), &build_source)?,
                        code.written_from_request,
                        matches!(
                            file,
                            StartupFile::ShellProfile {
                                runs_before_prompt: true,
                                ..
                            }
                        ),
                        profile_sources.as_ref().map_or(
                            sources as &dyn effinterp_engine::SourceResolver,
                            |sources| sources,
                        ),
                    )?;
                    written_command_plans
                        .entry(index)
                        .or_default()
                        .push(WrittenCommandPlan {
                            plan: content_plan,
                            autorun_hidden_characters: None,
                        });
                }
                written_startup.push(code);
            }
        }
    }
    let (profile_effects, profile_sources): (Vec<_>, Vec<_>) = shell_profile_writes
        .into_iter()
        .filter_map(
            |(effect, startup)| match &written_startup[startup].program {
                StartupProgram::Shell { source, .. } => Some((effect, source.as_str())),
                _ => None,
            },
        )
        .unzip();
    // An unscanned write can still supply a companion alias or replace command.
    let all_profile_writes_scanned = judged_startup
        .iter()
        .filter(|(_, file)| matches!(file, StartupFile::ShellProfile { .. }))
        .count()
        == profile_sources.len();
    privileged_command_shadows.extend(
        command_shadow::privileged_command_rebindings(&profile_sources, all_profile_writes_scanned)
            .into_iter()
            .map(|index| profile_effects[index]),
    );
    privileged_command_shadows.extend(powershell_profile_writes.into_iter().filter_map(
        |(effect, startup)| match &written_startup[startup].program {
            StartupProgram::Source { source, .. }
                if command_shadow::powershell_profile_defines_privileged_command(source) =>
            {
                Some(effect)
            }
            _ => None,
        },
    ));
    let git_config_credentials = git_config_credentials(&plan, sources, ctx.platform());
    let source_observations = sources.observations();
    let base = crate::plan_observation_request(&plan, &site);
    let mut queries = base.queries().to_vec();
    if plan
        .effects
        .iter()
        .any(|effect| command_shadow::candidate(effect, ctx.platform()).is_some())
    {
        queries.push(ObservationQuery::Env {
            key: command_shadow::PATH_KEY.into(),
            name: "PATH".into(),
        });
    }
    let source_queries = source_path_queries(&queries, &source_observations);
    queries.extend(source_queries);
    let worktree_queries = git_worktree_queries(&plan, &queries, site.requested_cwd().as_str());
    queries.extend(worktree_queries);
    queries.extend(git_loss::git_state_queries(&plan, ctx.platform()));
    queries.extend(guard_host_facts::git_hooks_query(&plan));
    queries.extend(git_content_selection::queries(&plan, ctx.platform()));
    let reads = plan.effects.iter().filter(|effect| {
        effect.realm.is_host()
            && matches!(
                effect.operation.as_str(),
                "filesystem.read" | "filesystem.move"
            )
    });
    let credential_paths = reads
        .clone()
        .flat_map(|effect| {
            crate::observation_request::finite_members(&effect.resource)
                .unwrap_or(std::slice::from_ref(&effect.resource))
        })
        .filter_map(|resource| {
            crate::observation_request::observation_bound(resource)
                .map(|(path, _)| path.into_owned())
        })
        .collect::<BTreeSet<_>>();
    // The bridge does not repeat a path lookup the engine already answered
    // from another spelling. In that case the engine gives the identity
    // whose content the observer must classify.
    let mut credential_files = BTreeSet::new();
    for effect in reads {
        use crate::observation_request::{
            effect_path_observation, opens_through_links, recorded_path,
        };
        use nah_proto::{labels::credential_file::CredentialFile, observation::PathKind};
        let Some((requested, effinterp_proto::ObservationOutcome::Path(fact))) =
            effect_path_observation(&plan, effect)
        else {
            continue;
        };
        let Some(path) = recorded_path(fact, ctx.platform()) else {
            continue;
        };
        let follows = opens_through_links(&plan, effect, &effect.resource);
        if path.kind() == PathKind::File || follows && path.target_kind() == Some(PathKind::File) {
            let requested = AbsolutePath::new(ctx.platform(), requested).ok();
            credential_files.extend(
                std::iter::once(path.resolved())
                    .chain(path.realpath())
                    .chain(requested.as_ref())
                    .filter(|path| CredentialFile::at(path.as_str(), ctx.platform()).is_some())
                    .cloned(),
            );
        }
    }
    if !credential_paths.is_empty() || queries.iter().any(|query| matches!(
        query, ObservationQuery::GitRead { selection, .. } if selection.kind.takes_worktree_files()
    )) {
        queries.push(ObservationQuery::CredentialFiles {
            key: "effinterp-credential-files".into(),
            paths: credential_paths,
            files: credential_files,
        });
    }
    if plan
        .effects
        .iter()
        .any(git_content_selection::stages_git_add_selection)
    {
        queries.push(ObservationQuery::CommittedFiles {
            key: "effinterp-committed-files".into(),
        });
    }
    let native_search = input_selection::native_search_reads_ignore_files(root);
    queries.extend(recursive_read_filters::ignored_entries_queries(
        &plan,
        native_search,
    ));
    // The runtime's search leaves out what ignore files name only once the
    // host is known to hand its ripgrep no configuration file, which may
    // turn that off, as label propagation requires.
    let native_search_ignores = native_search
        && host
            .environment
            .get(input_selection::RIPGREP_CONFIGURATION_VARIABLE)
            .is_some_and(|value| value.as_deref().is_none_or(str::is_empty));
    recursive_read_filters::skip_ignored_directories(&plan, native_search_ignores, &mut queries);
    let content_grep = plan
        .effects
        .iter()
        .any(|effect| grep_non_matching::content_grep_search(&plan, effect).is_some());
    if content_grep
        || plan
            .effects
            .iter()
            .any(|effect| grep_non_matching::find_filename_grep(&plan, effect).is_some())
    {
        queries.push(ObservationQuery::Env {
            key: grep_non_matching::OPTIONS_KEY.to_owned(),
            name: grep_non_matching::OPTIONS_VARIABLE.to_owned(),
        });
    }
    if content_grep {
        queries.push(ObservationQuery::Env {
            key: grep_non_matching::POSIX_KEY.to_owned(),
            name: grep_non_matching::POSIX_VARIABLE.to_owned(),
        });
    }
    queries.extend(guard_host_facts::temporary_directory_query(
        &plan,
        ctx.platform(),
    ));
    let repository_queries = guard_host_facts::repository_queries(&plan, root, ctx, &queries);
    let roots = guard_host_facts::temporary_root_queries(&plan, ctx, &queries);
    queries.extend(roots);
    let programs = guard_host_facts::installed_program_queries(&plan, ctx, &queries);
    queries.extend(programs);
    let signing_key = listed_key_reads::signing_key_query(&plan, ctx, &queries);
    queries.extend(signing_key);
    queries.extend(guard_host_facts::initial_archive_member_queries(&plan, ctx));
    let CollectedEnvironmentBindings {
        names,
        users,
        discloses_environment,
        cache_query_path,
        needs_process_identity,
    } = collect_environment_bindings(
        root,
        &host,
        &plan.effects,
        &plan.boundaries,
        &plan.provenance,
        &plan.execution_graph.nodes,
        plan.causality.graph.as_ref(),
    )?;
    if needs_process_identity {
        queries.push(ObservationQuery::ProcessIdentity {
            key: "effinterp-process-identity".into(),
        });
    }
    if cache_query_path && !names.contains("PATH") {
        queries.push(ObservationQuery::Env {
            key: CACHE_QUERY_PATH_KEY.into(),
            name: "PATH".into(),
        });
    }
    // Printing the whole environment names none of its variables, so ask which
    // catalogued credentials it would disclose. Only the translation reads the
    // answers; the engine never plans with them.
    if discloses_environment {
        queries.extend(
            nah_proto::labels::credential_name::CREDENTIAL_NAMES
                .iter()
                .filter(|name| !names.contains(**name))
                .enumerate()
                .map(|(index, name)| ObservationQuery::Env {
                    key: format!("{CREDENTIAL_KEY_PREFIX}{index:04}"),
                    name: (*name).to_owned(),
                }),
        );
    }
    // A call that states text is checked for the values of credential-shaped
    // variables it types out.
    if retyped_credentials::states_text(&plan, root, withheld_call.as_ref()) {
        queries.push(ObservationQuery::CredentialEnvironment {
            key: retyped_credentials::CREDENTIAL_ENVIRONMENT_KEY.into(),
        });
    }
    if guard_host_facts::needs_github_cli_hosts(&plan) {
        queries.push(ObservationQuery::GitHubCliHosts {
            key: "effinterp-github-cli-hosts".into(),
            home: ctx.home().clone(),
        });
    }
    // A dependency the call adds is checked against the packages its project
    // already has.
    queries.extend(lookalike_packages::observation_queries(
        &plan,
        root.cwd(),
        ctx.platform(),
    ));
    queries.extend(
        names
            .into_iter()
            .enumerate()
            .map(|(index, name)| ObservationQuery::Env {
                key: format!("effinterp-env-{index:04}"),
                name,
            }),
    );
    queries.extend(
        users
            .into_iter()
            .enumerate()
            .map(|(index, name)| ObservationQuery::UserHome {
                key: format!("effinterp-user-{index:04}"),
                name,
            }),
    );
    let request = ObservationRequest::new(
        nah_proto::ctx::SchemaVersion::V1,
        "effinterp-evidence-v1",
        queries,
    )
    .map_err(|_| fail("observation-request"))?;
    Ok(EvidencePlan {
        plan,
        written_command_plans,
        git_command_writes,
        privileged_command_shadows,
        written_startup,
        startup_code: matches!(input, SelectedInput::Startup { code, .. } if !code.is_git_hook()),
        root_public: match input {
            SelectedInput::Startup { code, .. } => code.written_from_request,
            _ => true,
        },
        root: root.clone(),
        request,
        repository_queries,
        source_observations,
        path_observations,
        git_config_credentials,
        host,
        withheld_call,
        judged_startup,
        unread_startup_writes,
        startup_code_unread,
        startup_target_unlocated,
    })
}

/// Where a write to a concrete path lands.
enum WriteTarget {
    /// At the path itself, as far as the host shows.
    Spelled,
    /// At the file a link resolves it to.
    Linked(String),
    /// The observation request cap refused the lookup.
    Unknown,
}

/// Where a write to `path` lands, from the engine's outcome when it has one,
/// otherwise asked of the plan's path observer, as it is when only the
/// engine's request limit refused it. A new answer replaces that refusal in
/// the observation manifest, so the projection labels the write from it; a
/// refusal of the observer's own is left out, so the full observation still
/// asks for itself.
fn write_target(
    manifest: &mut Vec<effinterp_proto::ProvenanceKind>,
    observations: &dyn crate::ObservationResolver,
    path: &str,
    budget: &EvidenceBudget,
) -> (WriteTarget, Option<bool>) {
    match observe_initial_path(manifest, observations, path, budget) {
        effinterp_proto::ObservationOutcome::Path(effinterp_proto::PathFact {
            followed: effinterp_proto::Fact::Known(target),
            folds_case,
            ..
        }) if target.path != path => (WriteTarget::Linked(target.path), folds_case),
        effinterp_proto::ObservationOutcome::Path(fact) => (WriteTarget::Spelled, fact.folds_case),
        // A late path observation leaves only the spelled path to judge.
        effinterp_proto::ObservationOutcome::Refused(
            effinterp_proto::ObservationRefusal::Limit { limit },
        ) if limit != "invocation_deadline" => (WriteTarget::Unknown, None),
        _ => (WriteTarget::Spelled, None),
    }
}

fn observe_initial_path(
    manifest: &mut Vec<effinterp_proto::ProvenanceKind>,
    observations: &dyn crate::ObservationResolver,
    path: &str,
    budget: &EvidenceBudget,
) -> effinterp_proto::ObservationOutcome {
    use effinterp_proto::{ObservationOutcome, ObservationRefusal, ProvenanceKind};
    let query = effinterp_proto::ObservationQuery::Path {
        path: path.to_owned(),
    };
    let answered = manifest.iter().find_map(|kind| match kind {
        ProvenanceKind::HostObservation {
            query: asked,
            outcome,
        } if *asked == query
            && !matches!(
                outcome,
                ObservationOutcome::Refused(ObservationRefusal::Limit { .. })
            ) =>
        {
            Some(outcome.clone())
        }
        _ => None,
    });
    answered.unwrap_or_else(|| {
        let outcome = observations.observe(
            &query,
            effinterp_engine::ObservationBudget {
                remaining_requests: 1,
                remaining_bytes: 0,
                expired: budget.deadline_exceeded(),
            },
        );
        if matches!(outcome, ObservationOutcome::Path(_)) {
            manifest.retain(|kind| {
                !matches!(kind, ProvenanceKind::HostObservation { query: asked, .. } if *asked == query)
            });
            manifest.push(ProvenanceKind::HostObservation {
                query,
                outcome: outcome.clone(),
            });
        }
        outcome
    })
}

/// Bytes of one tool call's input the engine analyzes. A larger call is
/// refused unread, except a native write or edit, whose content is withheld.
const INPUT_BYTE_LIMIT: usize = 1024 * 1024;

/// Leave out the content a native write or edit carries, keeping its target.
/// False for any other call: its target is not separable from the input, or,
/// for an unknown tool, nothing about the call is judged at all.
fn withhold_written_content(call: &mut effinterp_proto::ToolCall) -> bool {
    match call {
        effinterp_proto::ToolCall::FileWrite(args) => {
            if let Some(content) = &mut args.content {
                content.clear();
            }
        }
        effinterp_proto::ToolCall::FileEdit(args) => {
            args.old.clear();
            args.new.clear();
        }
        effinterp_proto::ToolCall::FileEditBatch(args) => {
            for edit in &mut args.edits {
                edit.old.clear();
                edit.new.clear();
            }
        }
        _ => return false,
    }
    true
}

/// Whether each configuration file a host filesystem effect reads or moves
/// discloses a credential, by the path the effect names. A path alone
/// cannot say, so its bytes are demanded from `sources` like any other
/// source, which records them in the observation manifest.
///
/// A read or move of a repository's `config` takes the whole file. A read
/// the Git model states for a command that prints configuration values
/// (`printed_configuration`) is of whatever file it names and discloses only
/// the values that command prints. Several effects on one path keep the
/// worst answer. A missing file holds none; `None` is a file whose bytes
/// were not served.
fn git_config_credentials(
    plan: &Plan,
    sources: &dyn SourceProvider,
    platform: Platform,
) -> BTreeMap<String, Option<bool>> {
    use effinterp_engine::{
        SourceNamespace, SourcePurpose, SourceRefusal, SourceRequest, SourceResponse,
        UnavailableReason,
    };
    use effinterp_proto::AttrValue;
    use nah_proto::labels::git_config::{
        PrintedConfiguration, git_config_prints_credential, is_git_config_path,
    };
    let mut credentials = BTreeMap::<String, Option<bool>>::new();
    for effect in plan.effects.iter().filter(|effect| {
        effect.realm.is_host()
            && matches!(
                effect.operation.as_str(),
                "filesystem.read" | "filesystem.move"
            )
    }) {
        let keys = match effect.attributes.get("configuration_keys") {
            Some(AttrValue::List(keys)) => keys
                .iter()
                .filter_map(|key| match key {
                    AttrValue::String(key) => Some(key.clone()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        let printed = match effect.attributes.get("printed_configuration") {
            Some(AttrValue::String(kind)) => Some(match (kind.as_str(), keys.as_slice()) {
                ("remotes", _) => PrintedConfiguration::Remotes,
                ("remote_urls", keys) => PrintedConfiguration::RemoteUrls(keys),
                ("keys", keys) => PrintedConfiguration::Keys(keys),
                ("matching", [word]) => PrintedConfiguration::Matching(word),
                _ => PrintedConfiguration::All,
            }),
            _ => None,
        };
        // The repository's own configuration is found by Git, which may
        // look elsewhere than the path the engine names: a file missing
        // there proves nothing.
        let found_by_git =
            effect.attributes.get("repository_configuration") == Some(&AttrValue::Bool(true));
        for member in crate::observation_request::finite_members(&effect.resource)
            .unwrap_or(std::slice::from_ref(&effect.resource))
        {
            let effinterp_proto::ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            } = member
            else {
                continue;
            };
            if printed.is_none() && !is_git_config_path(path, platform) {
                continue;
            }
            let held = match sources.resolve(SourceRequest {
                path,
                namespace: SourceNamespace::Host,
                purpose: SourcePurpose::InvocationInput,
                requester_language: None,
            }) {
                SourceResponse::Source(bytes) => Some(git_config_prints_credential(
                    &String::from_utf8_lossy(&bytes),
                    printed.as_ref().unwrap_or(&PrintedConfiguration::All),
                )),
                SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing)) => {
                    (!found_by_git).then_some(false)
                }
                SourceResponse::Refused(_) => None,
            };
            credentials
                .entry(path.clone())
                .and_modify(|known| {
                    *known = match (*known, held) {
                        (Some(true), _) | (_, Some(true)) => Some(true),
                        (None, _) | (_, None) => None,
                        _ => Some(false),
                    }
                })
                .or_insert(held);
        }
    }
    credentials
}

/// Bind every observed source identity into the same observation the evidence uses.
/// Paths a filesystem effect already names are not requested twice.
fn source_path_queries(
    queries: &[ObservationQuery],
    source_observations: &[SourceObservation],
) -> Vec<ObservationQuery> {
    let requested = queries
        .iter()
        .filter_map(|query| match query {
            ObservationQuery::Path { requested, .. } => Some(requested.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    source_observations
        .iter()
        .filter_map(SourceObservation::observed_path)
        .filter(|path| !requested.contains(path))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .enumerate()
        .map(|(index, path)| ObservationQuery::Path {
            key: format!("effinterp-source-{index:04}"),
            requested: path.to_owned(),
            cwd_key: crate::observation_request::CWD_KEY.into(),
            inspect_descendants: false,
            symlink_traversal: nah_proto::observation::SymlinkTraversal::None,
            skip_ignored: false,
        })
        .collect()
}

/// A Git request that discovers its repository from a start directory
/// spelled differently from the invocation's (`git -C /tmp/x` run from
/// `/private/tmp/x`) may still name that directory. Observe the start
/// directory so its real path can be compared with the observed cwd.
fn git_worktree_queries(
    plan: &effinterp_proto::Plan,
    queries: &[ObservationQuery],
    invocation_cwd: &str,
) -> Vec<ObservationQuery> {
    let requested = queries
        .iter()
        .filter_map(|query| match query {
            ObservationQuery::Path { requested, .. } => Some(requested.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    plan.effects
        .iter()
        .filter(|effect| {
            effect.realm.is_host()
                && effect.attributes.get("discovers_from_worktree")
                    == Some(&effinterp_proto::AttrValue::Bool(true))
                && effect.attributes.get("root_uses_invocation_cwd")
                    != Some(&effinterp_proto::AttrValue::Bool(true))
        })
        .filter_map(|effect| match &effect.resource {
            effinterp_proto::ResourceExpr::Concrete {
                identity:
                    effinterp_proto::ResourceIdentity::GitRepository {
                        worktree: Some(worktree),
                        ..
                    },
            } => match worktree.as_ref() {
                effinterp_proto::ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::FsPath { path },
                } if path.as_str() != invocation_cwd && !requested.contains(path.as_str()) => {
                    Some(path.as_str())
                }
                _ => None,
            },
            _ => None,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .enumerate()
        .map(|(index, path)| ObservationQuery::Path {
            key: format!("effinterp-git-worktree-{index:04}"),
            requested: path.to_owned(),
            cwd_key: crate::observation_request::CWD_KEY.into(),
            inspect_descendants: false,
            symlink_traversal: nah_proto::observation::SymlinkTraversal::None,
            skip_ignored: false,
        })
        .collect()
}

/// Keys of the credential presence queries a disclosed whole environment adds.
const CREDENTIAL_KEY_PREFIX: &str = "effinterp-credential-";

/// A PATH question whose answer belongs exclusively to cache-query lookup.
const CACHE_QUERY_PATH_KEY: &str = "effinterp-cache-query-path";

/// Whether the environment query keyed `key` is guard evidence, never a value
/// the engine plans with: a credential presence query, grep's option
/// variables, or the temporary directory. The observed host binds none of
/// them, so their answers never re-plan the call.
fn guard_evidence_environment_key(key: &str) -> bool {
    key.starts_with(CREDENTIAL_KEY_PREFIX)
        || key == grep_non_matching::OPTIONS_KEY
        || key == grep_non_matching::POSIX_KEY
        || key == guard_host_facts::TEMPORARY_DIRECTORY_KEY
        || key == command_shadow::PATH_KEY
}

/// Whether `effect` is a host write to /dev/null, which discards its bytes
/// and changes no file.
pub(crate) fn writes_null_device(effect: &effinterp_proto::Effect) -> bool {
    effect.operation.as_str() == "filesystem.write"
        && effect.realm.is_host()
        && matches!(&effect.resource, effinterp_proto::ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        } if path == "/dev/null")
}

/// Extract requested observations: an environment value of None means known
/// unset, Some("") means present but empty, and a missing entry means unknown.
/// A user without an observed home, including one the account database lacks,
/// stays unknown.
pub fn observed_host(
    plan: &EvidencePlan,
    observation: &Observation,
) -> Result<ObservedHost, AdapterRefusal> {
    bound_observed_host(&plan.root, &plan.request, observation)
}

fn finish_walked_plan(
    root: &ToolCallInput,
    walked: effinterp_engine::WalkedPlan,
) -> Result<effinterp_proto::Plan, AdapterRefusal> {
    let plan = walked
        .finish()
        .map_err(|_| adapter_refusal(root, RefusalKind::AnalysisFailed, "analysis-failed"))?;
    effinterp_proto::validate_plan(&plan)
        .map_err(|_| adapter_refusal(root, RefusalKind::InvalidGraph, "engine-plan"))?;
    Ok(plan)
}

fn bound_observed_host(
    root: &ToolCallInput,
    request: &ObservationRequest,
    observation: &Observation,
) -> Result<ObservedHost, AdapterRefusal> {
    observation.bind(request).map_err(|_| {
        adapter_refusal(root, RefusalKind::InvalidObservation, "observation-binding")
    })?;
    let mut host = ObservedHost::default();
    let mut bytes = 0;
    for fact in observation.facts() {
        match (fact.query(), fact.value()) {
            (
                ObservationQuery::ProcessIdentity { .. },
                ObservationValue::ProcessIdentity {
                    observed: Observed::Ok { value },
                },
            ) => {
                bytes += value.user.as_ref().map_or(0, String::len);
                host.process_identity = Some(value.clone());
            }
            (
                ObservationQuery::Env { key, .. },
                ObservationValue::Env {
                    observed:
                        Observed::Ok {
                            value: EnvObservation::Value { text },
                        },
                },
            ) if key == command_shadow::PATH_KEY => {
                bytes += text.len();
                host.privileged_command_path = Some(text.clone());
            }
            (
                ObservationQuery::Env { key, .. },
                ObservationValue::Env {
                    observed:
                        Observed::Ok {
                            value: EnvObservation::Value { text },
                        },
                },
            ) if key == CACHE_QUERY_PATH_KEY => {
                bytes += text.len();
                host.cache_query_path = Some(text.clone());
            }
            (ObservationQuery::Env { key, .. }, ObservationValue::Env { .. })
                if key == CACHE_QUERY_PATH_KEY => {}
            (ObservationQuery::Env { key, name }, ObservationValue::Env { observed })
                if !guard_evidence_environment_key(key) =>
            {
                match observed {
                    Observed::Ok {
                        value: EnvObservation::Unset,
                    } => {
                        bytes += name.len();
                        host.environment.insert(name.clone(), None);
                    }
                    Observed::Ok {
                        value: EnvObservation::Value { text: value },
                    } => {
                        bytes += name.len() + value.len();
                        host.environment.insert(name.clone(), Some(value.clone()));
                    }
                    Observed::Error { .. } => {}
                }
            }
            (
                ObservationQuery::UserHome { name, .. },
                ObservationValue::UserHome {
                    observed: Observed::Ok { value },
                },
            ) => {
                let home = match value {
                    UserHomeObservation::Home { path } => Some(path.as_str().to_owned()),
                    UserHomeObservation::NoSuchUser => None,
                };
                bytes += name.len() + home.as_ref().map_or(0, String::len);
                host.user_homes.insert(name.clone(), home);
            }
            _ => {}
        }
    }
    if bytes > 1024 * 1024 {
        return Err(adapter_refusal(
            root,
            RefusalKind::EnvironmentLimit,
            "environment-values",
        ));
    }
    Ok(host)
}

/// A bound plan projected into guard evidence, waiting for the shipped guard
/// matches. The composition root evaluates the shipped guards over `plan()`,
/// `labels()` and `host_facts()`, then hands their matches to `complete`.
pub struct Projection<'a> {
    written_command_plans: &'a BTreeMap<usize, Vec<WrittenCommandPlan>>,
    git_command_writes: &'a BTreeSet<usize>,
    privileged_command_shadows: &'a BTreeSet<usize>,
    startup_target_unjudged: bool,
    staged_secret_paths: BTreeMap<usize, Vec<String>>,
    committed_environment_staging: BTreeMap<usize, Vec<String>>,
    listed_key_reads: BTreeSet<usize>,
    retyped_credential: bool,
    lookalike_dependency: lookalike_packages::LookalikeDependency,
    startup_code: bool,
    root: &'a ToolCallInput,
    observation: &'a Observation,
    view: crate::plan_view::PlanView<'a>,
    graph: effects::EffectGraph,
    effects: fact_projection::EffectProjection,
    labels: ObservedLabelSets,
    access_unknowns: BTreeMap<usize, (effects::UnknownKind, Option<effects::ResourceId>)>,
}

/// The labels `propagate_sensitivity` resolved, held apart from the view they
/// borrow so the projection can own both.
struct ObservedLabelSets {
    paths: BTreeMap<(effinterp_proto::EffectId, String), BTreeSet<effinterp_matcher::LabelId>>,
    directories: BTreeMap<String, BTreeSet<effinterp_matcher::LabelId>>,
    selections: Vec<(
        effinterp_proto::EffectId,
        effinterp_proto::ResourceExpr,
        BTreeSet<effinterp_matcher::LabelId>,
    )>,
    written: BTreeMap<effinterp_proto::EffectId, Vec<nah_proto::labels::Sensitivity>>,
}

/// Project `plan`, bound to exactly the observation and values used in
/// analysis, into guard evidence up to the shipped guards' matches. Each pass
/// below owns one question; later passes read what earlier ones projected.
pub fn project_guard_evidence<'a>(
    plan: &'a EvidencePlan,
    observation: &'a Observation,
    ctx: &'a Ctx,
    self_protection: &SelfProtectionProjection,
    gap_owners: &ShippedGuardPolicy<'_>,
) -> Result<Projection<'a>, AdapterRefusal> {
    if observed_host(plan, observation)? != *plan.host() {
        return Err(adapter_refusal(
            &plan.root,
            RefusalKind::EnvironmentDrift,
            "environment-drift",
        ));
    }
    let graph_refusal =
        |_| adapter_refusal(&plan.root, RefusalKind::InvalidGraph, "evidence-graph");
    let mut view = crate::plan_view::PlanView::new(&plan.plan, observation, ctx, self_protection);
    if plan.startup_code {
        view.forget_roots_for_startup_code();
    }
    let mut graph =
        project_invocation_calls(&plan.root, plan.content_withheld(), plan.root_public, &view)
            .map_err(graph_refusal)?;
    git_content_selection::add_unavailable_gaps(
        &plan.plan,
        observation,
        &mut graph,
        ctx.platform(),
    );
    if let Some(withheld) = &plan.withheld_call
        && retyped_credentials::withheld_past_scan_budget(withheld)
        && let Some(root) = graph
            .calls
            .iter()
            .find(|call| call.parent.is_none())
            .map(|call| call.id)
    {
        add_gap(
            &mut graph,
            root,
            None,
            effects::GapPhase::Translation,
            "withheld-content-unscanned",
        );
    }
    let mut effects =
        project_effect_facts(&view, observation, plan.root.cwd(), &mut graph, gap_owners);
    openclaw_plugins_tool::state_openclaw_plugin_switch_off(&plan.root, &mut graph);
    // `plan_evidence` judged each write in the format of every startup file
    // its path observer resolved it to. A write this observation resolves to
    // a startup file it did not judge is startup code left unread.
    let mut startup_target_unjudged = false;
    for (index, annotation) in view.annotations().iter().enumerate() {
        let effect = &plan.plan.effects[index];
        if plan.unread_startup_writes.contains(&index) {
            add_gap(
                &mut graph,
                effects::CallId(effect.execution.0),
                Some(effects::Domain::Filesystem),
                effects::GapPhase::Translation,
                "startup-code-content-unavailable",
            );
        }
        if let Some(nah_proto::effect_annotation::PathLabel::Resolved { path, .. }) =
            &annotation.path
            && matches!(
                effect.operation.as_str(),
                "filesystem.write" | "filesystem.create"
            )
            && let Some(file) = nah_proto::labels::host_integrity::startup_file(
                path.as_str(),
                path,
                ctx.home(),
                view.path_identity(path.as_str()),
            )
            && !plan.judged_startup.contains(&(index, file))
        {
            startup_target_unjudged = true;
        }
    }
    project_content_flow(&view, &mut graph, &mut effects);
    moved_tree_delete::reach_moved_sources(&view, &mut graph, &mut effects);
    name_disclosed_credentials(observation, &mut graph);
    add_content_searches(&mut graph, std::mem::take(&mut effects.content_searches));
    let labels = propagate_sensitivity(
        &view,
        observation,
        plan.root.cwd(),
        &plan.git_config_credentials,
        input_selection::native_search_reads_ignore_files(&plan.root),
        &mut graph,
        &effects,
    );
    let staged_secret_paths = labels.staged_secret_paths();
    let committed_environment_staging = labels.staging_only_committed_environment_files();
    let listed_key_reads = listed_key_reads::listed_key_reads(&view);
    let observed_labels::ObservedLabels {
        paths,
        directories,
        selections,
        written,
        ..
    } = labels;
    let access_unknowns = add_access_semantics_gaps(&mut graph, &effects.stated_non_content_access);
    let retyped_credential = retyped_credentials::retypes_credential(
        &plan.plan,
        &plan.root,
        plan.withheld_call.as_ref(),
        observation,
    );
    let lookalike_dependency =
        lookalike_packages::lookalike_dependency(&plan.plan, plan.root.cwd(), observation);
    Ok(Projection {
        written_command_plans: &plan.written_command_plans,
        git_command_writes: &plan.git_command_writes,
        privileged_command_shadows: &plan.privileged_command_shadows,
        startup_target_unjudged,
        staged_secret_paths,
        committed_environment_staging,
        listed_key_reads,
        retyped_credential,
        lookalike_dependency,
        startup_code: plan.startup_code,
        root: &plan.root,
        observation,
        view,
        graph,
        effects,
        labels: ObservedLabelSets {
            paths,
            directories,
            selections,
            written,
        },
        access_unknowns,
    })
}

impl Projection<'_> {
    /// The engine plan the shipped guards query.
    pub fn plan(&self) -> &Plan {
        self.view.plan()
    }

    /// Known hooks the writing call can leave for a future Git invocation.
    pub fn written_git_hooks(&self, input: SelectedInput<'_>) -> Vec<StartupCode> {
        let (level, from_request) = match input {
            SelectedInput::Startup { code, .. } => (code.level + 1, code.written_from_request),
            _ => (1, true),
        };
        if level > self.plan().analysis.limits["max_execution_depth"] {
            return Vec::new();
        }
        git_hook_content::written_hooks(
            &self.view,
            self.observation,
            self.root.cwd(),
            level,
            from_request,
        )
    }

    /// The observation resolved a write to a startup file whose code
    /// `plan_evidence` did not judge, so it was left unread, as
    /// `EvidencePlan::executed_input_limited` reports for a direct write.
    pub fn startup_target_unjudged(&self) -> bool {
        self.startup_target_unjudged
    }

    /// The path labels the bridge observed for the plan's host resources.
    pub fn labels(&self) -> impl effinterp_matcher::LabelProvider + '_ {
        observed_labels::ObservedLabels {
            view: &self.view,
            observation: self.observation,
            invocation_cwd: self.root.cwd(),
            paths: self.labels.paths.clone(),
            directories: self.labels.directories.clone(),
            selections: self.labels.selections.clone(),
            written: self.labels.written.clone(),
        }
    }

    /// The per-effect host facts the shipped guards' host rules read.
    pub fn host_facts(&self) -> impl GuardHostFacts + '_ {
        ConversionHostFacts {
            written_command_plans: self.written_command_plans,
            git_command_writes: self.git_command_writes,
            privileged_command_shadows: self.privileged_command_shadows,
            retyped_credential: self.retyped_credential,
            staged_secret_paths: &self.staged_secret_paths,
            committed_environment_staging: &self.committed_environment_staging,
            listed_key_reads: &self.listed_key_reads,
            lookalike_dependency: self.lookalike_dependency,
            startup_code: self.startup_code,
            view: &self.view,
            observation: self.observation,
            effect_facts: &self.effects.effect_facts,
            reach: &self.effects.reach,
            graph: &self.graph,
            project_directories: guard_host_facts::non_git_project_directories(
                self.root,
                self.observation,
                self.view.authority().home(),
                self.view.authority().platform(),
            ),
            cwd: self.root.cwd(),
        }
    }

    /// Finish the evidence with the gaps the shipped guards named, before
    /// coverage is attributed, and return it with the annotation of every
    /// plan effect, in plan order, for records.
    pub fn complete(
        mut self,
        matches: &ShippedGuardMatches,
    ) -> Result<(effects::GuardEvidence, Vec<EffectAnnotation>), AdapterRefusal> {
        use effects::{GapPhase, GuardEvidence, PublicSelection};
        for gap in &matches.gaps {
            if !self.graph.gaps.iter().any(|existing| {
                existing.call == gap.call
                    && existing.domain == Some(gap.domain)
                    && existing.code == gap.code
            }) {
                add_gap(
                    &mut self.graph,
                    gap.call,
                    Some(gap.domain),
                    GapPhase::Translation,
                    gap.code,
                );
            }
        }
        let attribution =
            project_coverage_attribution(&self.view, &mut self.graph, &self.access_unknowns);
        let private = invocation_calls::private_python_resources(
            self.view.plan(),
            &self.effects.effect_resources,
        );
        let public = PublicSelection::visible_excluding_resources(&self.graph, &private);
        let evidence = GuardEvidence::new(self.graph, public)
            .and_then(|evidence| evidence.with_coverage_attribution(attribution))
            .map_err(|_| adapter_refusal(self.root, RefusalKind::InvalidGraph, "evidence-graph"))?;
        Ok((evidence, self.view.annotations()))
    }
}

/// One selector of a shipped guard clause, with whether its definition names
/// a gap for an indeterminate query.
pub type GapOwner<'a> = (bool, &'a effinterp_matcher::Selector);

/// The shipped guard policy one projection consults, as data. The caller that
/// composes the bridge with `nah_policy` supplies it, so the bridge never
/// depends on policy.
pub struct ShippedGuardPolicy<'a> {
    pub gap_owners: &'a [GapOwner<'a>],
}

impl ShippedGuardPolicy<'_> {
    /// Whether a shipped guard owns the missing-fact gap of `effect`, so the
    /// bridge names none for it. A definition that names a gap for its
    /// indeterminate query owns every effect of its operations. One that
    /// names none owns only the effects its selectors' attributes pick out;
    /// any other effect of that operation keeps the gap the bridge names for
    /// an effect with no typed fact.
    pub(super) fn owns_effect_gap(&self, effect: &effinterp_proto::Effect) -> bool {
        self.gap_owners.iter().any(|(names_gap, selector)| {
            selector.operation.matches(effect.operation.as_str())
                && (*names_gap
                    || selector.attributes.iter().all(|attribute| {
                        attribute.test(&effect.attributes) == effinterp_matcher::Truth::True
                    }))
        })
    }
}
