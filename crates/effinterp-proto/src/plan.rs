use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::effect::Effect;
use crate::execution::{ExecutionGraph, ExecutionNodeRef};
use crate::occurrence::ByteSpan;
use crate::provenance::{ProvenanceNode, ProvenanceRef};
use crate::subject::Subject;

/// The canonical universe of effect domains. Every mechanism that reasons about
/// "all domains" — plan-builder opacity, cross-file composition widening,
/// validation, query classification — consumes this one list, so adding a
/// domain is a single edit rather than a hunt for copied string arrays.
pub const DOMAINS: [&str; 12] = [
    "artifact",
    "filesystem",
    "process",
    "environment",
    "network",
    "database",
    "container",
    "git",
    "cloud",
    "messaging",
    "system",
    "credential",
];

/// An effect domain such as "filesystem" or "process". Open-ended string.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Domain(pub String);

impl Domain {
    pub fn new(domain: impl Into<String>) -> Self {
        Self(domain.into())
    }
}

/// What effect-relevant behavior the analyzer preserved in a domain. Not a
/// claim that arbitrary code was understood.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageLevel {
    /// Every possible effect is bounded; zero effects means none in scope.
    Full,
    /// Useful evidence remains, but the named gaps may hide additional effects.
    Partial,
    /// No usable completeness bound remains; retained effects are possibilities.
    None,
}

/// Coverage by effect domain. A plan must state coverage for every domain it
/// reports effects in; consumers must not infer completeness from an empty
/// effect list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Coverage(pub BTreeMap<Domain, CoverageClaim>);

/// A scoped conservative bound on possible effects, never an assertion of
/// occurrence. Full covers every possible effect in the domain under the
/// subject's execution scope, supplied context and applicable semantic models.
/// Partial/None retain exact boundary references explaining omitted behavior.
/// Scope follows the subject/root, including reachable callees, callbacks,
/// nested realms, and exceptional/cleanup paths, not just traversed paths.
/// Unsupplied input is not evidence of absence. This evidence is not permission.
/// Plans use positional BoundaryRef; repository answers can use stable string IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "R: Deserialize<'de>"))]
pub struct CoverageClaim<R = BoundaryRef> {
    pub level: CoverageLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<R>,
}

impl Coverage {
    pub fn level(&self, domain: &Domain) -> Option<CoverageLevel> {
        self.0.get(domain).map(|claim| claim.level)
    }

    pub fn is_full(&self, domain: &Domain) -> bool {
        self.level(domain) == Some(CoverageLevel::Full)
    }

    /// Empty requirements make no completeness claim. Duplicate domains do
    /// not change the result; absence never implies Full.
    pub fn covers_fully<'a>(&self, required: impl IntoIterator<Item = &'a Domain>) -> bool {
        let mut required = required.into_iter().peekable();
        required.peek().is_some() && required.all(|domain| self.is_full(domain))
    }

    pub fn gaps(&self, domain: &Domain) -> &[BoundaryRef] {
        self.0
            .get(domain)
            .map_or(&[], |claim| claim.gaps.as_slice())
    }
}

/// Configured analysis limits, keyed by a stable limit name. Saturation is
/// reported as a boundary referencing the limit name.
pub type Limits = BTreeMap<String, u64>;

/// Whether an analysis completed or stopped at a hard execution boundary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AnalysisOutcome {
    #[default]
    Complete,
    Refused {
        kind: AnalysisRefusalKind,
    },
}

impl AnalysisOutcome {
    fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }
}

/// Machine-readable hard analysis refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisRefusalKind {
    DeadlineExceeded,
    /// Nested shell groups past the walker's frame bound. The plan holds the
    /// effects established outside that nest; the interior was not read.
    NestingLimit,
    /// Step exhaustion left a function body or nested construct unread.
    StepLimit,
    /// A nested execution sat past the execution depth, or a script an
    /// interpreter launch runs was past the source size, so what it runs was
    /// not read.
    ExecutedInputLimit,
    /// Code a shell runs is read from a file that a write of the same
    /// command reaches at a point the analysis cannot order, such as a
    /// process substitution racing the write, so which bytes run is not
    /// known.
    UnpinnedSource,
}

/// Identity of the analysis that produced a plan. The same subject, engine,
/// model set, and limits must produce byte-identical canonical plans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Analysis {
    pub engine_version: String,
    /// Content identity of the model set used.
    pub model_set: String,
    pub limits: Limits,
    #[serde(default, skip_serializing_if = "AnalysisOutcome::is_complete")]
    pub outcome: AnalysisOutcome,
    /// Regions of request-authored shell source left unentered by a work or
    /// time limit, including nested source buffers. Later evidence limits do
    /// not set this marker. Separate from `outcome` so a hard refusal is not lost.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command_walk_cuts: Vec<CommandWalkCut>,
}

/// An unread region in the shell source held by its execution node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandWalkCut {
    pub execution: ExecutionNodeRef,
    pub span: ByteSpan,
}

/// Index into a plan's `boundaries` list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BoundaryRef(pub u32);

/// Stable machine-readable reason code. The wire vocabulary remains open, but
/// codes are canonical lower snake case and internal emitters use the named
/// values below. Coverage tiers are owned by `crates/effinterp-bench/src/invocation/tiers.rs`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundaryReason(Cow<'static, str>);

impl BoundaryReason {
    /// An operand-less agent CLI starts a session whose model chooses actions from prompts not supplied in the invocation.
    pub const AGENT_SESSION: Self = Self(Cow::Borrowed("agent_session"));
    /// A nested execution or source region has no remaining invocation budget allocation.
    pub const BRANCH_STARVED: Self = Self(Cow::Borrowed("branch_starved"));
    /// A chroot changes the filesystem root used to interpret its child command's paths.
    pub const CHROOT_REROOTS_FILESYSTEM: Self = Self(Cow::Borrowed("chroot_reroots_filesystem"));
    /// A Kubernetes command depends on the live cluster API and its state.
    pub const CLUSTER_API: Self = Self(Cow::Borrowed("cluster_api"));
    /// An import, external definition or registered callback is unavailable for composition across modules.
    pub const CROSS_MODULE: Self = Self(Cow::Borrowed("cross_module"));
    /// Lifecycle callbacks remain pending when the bounded dispatch rounds end.
    pub const DISPATCH_ROUNDS_EXHAUSTED: Self = Self(Cow::Borrowed("dispatch_rounds_exhausted"));
    /// A computed callee or callback value cannot be resolved to a function.
    pub const DYNAMIC_CALL: Self = Self(Cow::Borrowed("dynamic_call"));
    /// A computed PHP class name cannot be resolved to a class.
    pub const DYNAMIC_CLASS: Self = Self(Cow::Borrowed("dynamic_class"));
    /// A receiver, callable binding or registration has no established dispatch target set.
    pub const DYNAMIC_DISPATCH: Self = Self(Cow::Borrowed("dynamic_dispatch"));
    /// A PHP include expression does not resolve to a source path.
    pub const DYNAMIC_INCLUDE: Self = Self(Cow::Borrowed("dynamic_include"));
    /// A registration's identity or the composition of its registration set is unresolved.
    pub const DYNAMIC_REGISTRATION: Self = Self(Cow::Borrowed("dynamic_registration"));
    /// An invocation's source or source-derived input is computed and cannot be recovered statically.
    pub const DYNAMIC_SOURCE: Self = Self(Cow::Borrowed("dynamic_source"));
    /// Nested execution, model delegation or a shell function re-enters an active execution.
    pub const EXECUTION_CYCLE: Self = Self(Cow::Borrowed("execution_cycle"));
    /// An execution walk or model delegation reaches its execution or analysis budget limit.
    pub const EXECUTION_LIMIT: Self = Self(Cow::Borrowed("execution_limit"));
    /// Repository composition recognizes an external call as effect-free.
    pub const EXTERNAL_INERT: Self = Self(Cow::Borrowed("external_inert"));
    /// Repository composition recognizes an external call covered by an effect model.
    pub const EXTERNAL_MODELED: Self = Self(Cow::Borrowed("external_modeled"));
    /// An external API call or import has no applicable effect model.
    pub const EXTERNAL_UNMODELED: Self = Self(Cow::Borrowed("external_unmodeled"));
    /// A language frontend or contributing repository scope reports incomplete effect coverage.
    pub const FRONTEND_PARTIAL: Self = Self(Cow::Borrowed("frontend_partial"));
    /// The source parser cannot parse an invocation, source region or redirection.
    pub const PARSE_ERROR: Self = Self(Cow::Borrowed("parse_error"));
    /// Operands or resource selections depend on contents of runtime input rather than the supplied arguments.
    pub const INPUT_DETERMINED_ARGUMENTS: Self = Self(Cow::Borrowed("input_determined_arguments"));
    /// A PHP include would revisit a source already on the include stack.
    pub const INCLUDE_CYCLE: Self = Self(Cow::Borrowed("include_cycle"));
    /// A command obtains its actions or required operands from interactive input.
    pub const INTERACTIVE_INPUT: Self = Self(Cow::Borrowed("interactive_input"));
    /// Repository launch composition revisits an active entrypoint.
    pub const LAUNCH_CYCLE: Self = Self(Cow::Borrowed("launch_cycle"));
    /// Framework lifecycle composition lacks an object origin, callback target or registration binding.
    pub const LIFECYCLE_UNBOUND: Self = Self(Cow::Borrowed("lifecycle_unbound"));
    /// Analysis, composition or evidence construction has reached a configured bound.
    pub const LIMIT_SATURATED: Self = Self(Cow::Borrowed("limit_saturated"));
    /// The patch parser rejects the supplied patch text.
    pub const PATCH_PARSE_FAILURE: Self = Self(Cow::Borrowed("patch_parse_failure"));
    /// An invocation lacks a required operand or option value.
    pub const MISSING_REQUIRED_ARGUMENTS: Self = Self(Cow::Borrowed("missing_required_arguments"));
    /// An invocation supplies more than one option from a mutually exclusive group.
    pub const MUTUALLY_EXCLUSIVE_ARGUMENTS: Self =
        Self(Cow::Borrowed("mutually_exclusive_arguments"));
    /// A command model recognizes the invocation but leaves part of its behavior unmodeled.
    pub const MODEL_COVERAGE: Self = Self(Cow::Borrowed("model_coverage"));
    /// The selected source has no resolved entrypoint to analyze.
    pub const NO_ENTRY_POINT: Self = Self(Cow::Borrowed("no_entry_point"));
    /// A required host observation is absent, refused or otherwise unusable.
    pub const OBSERVATION_UNAVAILABLE: Self = Self(Cow::Borrowed("observation_unavailable"));
    /// Package-management or publication actions may run project or dependency lifecycle code.
    pub const PACKAGE_SCRIPTS: Self = Self(Cow::Borrowed("package_scripts"));
    /// A source region, callable summary or invocation is only partially analyzed.
    pub const PARTIAL_ANALYSIS: Self = Self(Cow::Borrowed("partial_analysis"));
    /// The daemon's transport and connection behavior depend on the runtime environment.
    pub const DAEMON_TRANSPORT: Self = Self(Cow::Borrowed("daemon_transport"));
    /// Providers and state backends may execute code or perform I/O beyond the invocation.
    pub const PROVIDER_IO: Self = Self(Cow::Borrowed("provider_io"));
    /// Runtime-managed identities, contents, or paths require live inventory.
    pub const LIVE_INVENTORY: Self = Self(Cow::Borrowed("live_inventory"));
    /// Additional configuration, authentication, and transport behavior depends on the environment.
    pub const ENVIRONMENT_CONFIGURATION: Self = Self(Cow::Borrowed("environment_configuration"));
    /// A reviewed invocation surface leaves environmental behavior outside the model.
    pub const REVIEWED_COMMAND_SURFACE: Self = Self(Cow::Borrowed("reviewed_command_surface"));
    /// An exported, inherited or required definition resolves to multiple origins.
    pub const REEXPORT_AMBIGUOUS: Self = Self(Cow::Borrowed("reexport_ambiguous"));
    /// Following re-exports revisits the same module and export name.
    pub const REEXPORT_CYCLE: Self = Self(Cow::Borrowed("reexport_cycle"));
    /// Following re-exports reaches the bounded export chase depth.
    pub const REEXPORT_LIMIT: Self = Self(Cow::Borrowed("reexport_limit"));
    /// Analysis reaches a recursive call whose effects have not been composed to completion.
    pub const RECURSIVE_CALL: Self = Self(Cow::Borrowed("recursive_call"));
    /// A command executes in a remote environment whose execution is not composed.
    pub const REMOTE_COMMAND: Self = Self(Cow::Borrowed("remote_command"));
    /// Text reaches a terminal session the invocation does not own, with live directory, environment and submission state.
    pub const TERMINAL_RECEIVER_STATE: Self = Self(Cow::Borrowed("terminal_receiver_state"));
    /// A runtime receiver falls outside the callable's finite set of admitted types.
    pub const TYPE_NARROWING: Self = Self(Cow::Borrowed("type_narrowing"));
    /// An async call is not known to be polled or awaited.
    pub const UNPOLLED_ASYNC: Self = Self(Cow::Borrowed("unpolled_async"));
    /// A PHP database query call is retained in a summary without composing its query.
    pub const UNCOMPOSED_QUERY: Self = Self(Cow::Borrowed("uncomposed_query"));
    /// A database API call's SQL cannot be composed into database effects.
    pub const UNCOMPOSED_SQL: Self = Self(Cow::Borrowed("uncomposed_sql"));
    /// A subprocess launch is known but its child execution effects are not composed.
    pub const UNCOMPOSED_SUBPROCESS: Self = Self(Cow::Borrowed("uncomposed_subprocess"));
    /// Rust analysis encounters a macro whose expansion is not available.
    pub const UNEXPANDED_MACRO: Self = Self(Cow::Borrowed("unexpanded_macro"));
    /// An executable or directly launched source cannot be analyzed by an applicable command model.
    pub const UNMODELED_COMMAND: Self = Self(Cow::Borrowed("unmodeled_command"));
    /// Registered archive-output reason; no current internal emitter.
    pub const UNMODELED_ARCHIVE_OUTPUT: Self = Self(Cow::Borrowed("unmodeled_archive_output"));
    /// A recognized construct has runtime-dependent behavior or resources the model does not establish.
    pub const UNMODELED_DYNAMIC: Self = Self(Cow::Borrowed("unmodeled_dynamic"));
    /// Dynamic evaluation, reflection or embedded code is outside the source model.
    pub const UNMODELED_DYNAMIC_CODE: Self = Self(Cow::Borrowed("unmodeled_dynamic_code"));
    /// An invocation may run environment-selected VCS or build hooks whose effects are not modeled.
    pub const UNMODELED_HOOKS: Self = Self(Cow::Borrowed("unmodeled_hooks"));
    /// A modeled command accepts inline program text without modeling all of its effects.
    pub const UNMODELED_INLINE_CODE: Self = Self(Cow::Borrowed("unmodeled_inline_code"));
    /// An import's module or imported behavior has no analyzed source or applicable model.
    pub const UNMODELED_IMPORT: Self = Self(Cow::Borrowed("unmodeled_import"));
    /// A recognized command has a subcommand without applicable effect modeling.
    pub const UNMODELED_SUBCOMMAND: Self = Self(Cow::Borrowed("unmodeled_subcommand"));
    /// A command model recognizes an additional subprocess without modeling its invocation.
    pub const UNMODELED_SUBPROCESS: Self = Self(Cow::Borrowed("unmodeled_subprocess"));
    /// A partitioning command's requested operations are not parsed.
    pub const UNPARSED_PARTITION_OPS: Self = Self(Cow::Borrowed("unparsed_partition_ops"));
    /// A command's script or filter is not parsed sufficiently to establish its effects.
    pub const UNPARSED_SCRIPT: Self = Self(Cow::Borrowed("unparsed_script"));
    /// Behavior depends on configuration whose contents are not established.
    pub const UNREAD_CONFIG: Self = Self(Cow::Borrowed("unread_config"));
    /// An invocation's options or operand layout cannot be interpreted by the model.
    pub const UNRECOGNIZED_ARGUMENTS: Self = Self(Cow::Borrowed("unrecognized_arguments"));
    /// Selected source cannot be analyzed using a supported language, format or source selection.
    pub const UNSUPPORTED_SOURCE: Self = Self(Cow::Borrowed("unsupported_source"));
    /// Selected source bytes or other required input contents cannot be recovered.
    pub const UNRECOVERABLE_SOURCE: Self = Self(Cow::Borrowed("unrecoverable_source"));
    /// A Git alias cannot be resolved to an invocation.
    pub const UNRESOLVED_ALIAS: Self = Self(Cow::Borrowed("unresolved_alias"));
    /// A build invocation's selected project, manifest or target cannot be resolved.
    pub const UNRESOLVED_BUILD_TARGET: Self = Self(Cow::Borrowed("unresolved_build_target"));
    /// A call target or its analyzable implementation cannot be resolved.
    pub const UNRESOLVED_CALL: Self = Self(Cow::Borrowed("unresolved_call"));
    /// A command's executable name or invocation text cannot be resolved.
    pub const UNRESOLVED_COMMAND: Self = Self(Cow::Borrowed("unresolved_command"));
    /// A CI workflow step cannot be resolved to an analyzable invocation.
    pub const UNRESOLVED_CI_STEP: Self = Self(Cow::Borrowed("unresolved_ci_step"));
    /// A decorator's callable or effect on its decorated definition cannot be established.
    pub const UNRESOLVED_DECORATOR: Self = Self(Cow::Borrowed("unresolved_decorator"));
    /// A Go interface method call lacks a resolved concrete implementation.
    pub const UNRESOLVED_INTERFACE: Self = Self(Cow::Borrowed("unresolved_interface"));
    /// A selected PHP include path or its source cannot be resolved for analysis.
    pub const UNRESOLVED_INCLUDE: Self = Self(Cow::Borrowed("unresolved_include"));
    /// A requested package script cannot be resolved to a script invocation.
    pub const UNRESOLVED_PACKAGE_SCRIPT: Self = Self(Cow::Borrowed("unresolved_package_script"));
    /// A source path, input value or binding cannot be resolved from the analysis context.
    pub const UNRESOLVED_SOURCE: Self = Self(Cow::Borrowed("unresolved_source"));
    /// The SQL text selected by a command or API call is unavailable for analysis.
    pub const UNRESOLVED_SQL: Self = Self(Cow::Borrowed("unresolved_sql"));
    /// A transfer operand cannot be resolved to its local or remote target.
    pub const UNRESOLVED_TRANSFER_TARGET: Self = Self(Cow::Borrowed("unresolved_transfer_target"));
    /// A native tool invocation names a path that cannot be resolved.
    pub const UNRESOLVED_TOOL_PATH: Self = Self(Cow::Borrowed("unresolved_tool_path"));
    /// A shell trap's action cannot be recovered as source text.
    pub const UNRESOLVED_TRAP_ACTION: Self = Self(Cow::Borrowed("unresolved_trap_action"));
    /// A SQL statement has no supported effect interpretation.
    pub const UNSUPPORTED_SQL: Self = Self(Cow::Borrowed("unsupported_sql"));
    /// A shell construct, expansion or state operation cannot be interpreted by the shell frontend.
    pub const UNSUPPORTED_SHELL_SYNTAX: Self = Self(Cow::Borrowed("unsupported_shell_syntax"));
    /// A native or MCP tool invocation has no applicable model.
    pub const UNSUPPORTED_TOOL: Self = Self(Cow::Borrowed("unsupported_tool"));
    /// An unregistered effect operation has no typed resource contract.
    pub const UNTYPED_RESOURCE: Self = Self(Cow::Borrowed("untyped_resource"));
    /// A callable is passed to a target whose invocation of it cannot be established.
    pub const ESCAPED_CALLABLE: Self = Self(Cow::Borrowed("escaped_callable"));
    /// A Kubernetes resource's API schema or namespace scope cannot be resolved.
    pub const KUBERNETES_TARGET_API: Self = Self(Cow::Borrowed("kubernetes_target_api"));
    /// A framework registration has unresolved surrounding lifecycle or dispatch context.
    pub const REGISTRATION_CONTEXT: Self = Self(Cow::Borrowed("registration_context"));
    /// The IPython frontend encounters a magic command it does not recognize.
    pub const UNKNOWN_IPYTHON_MAGIC: Self = Self(Cow::Borrowed("unknown_ipython_magic"));
    /// A set of Rust command candidates exceeds the value cardinality bound.
    pub const VALUE_WIDENED: Self = Self(Cow::Borrowed("value_widened"));

    pub fn new(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        assert!(
            Self::is_valid_code(&reason),
            "invalid boundary reason {reason:?}"
        );
        Self(Cow::Owned(reason))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn spec(&self) -> Option<&'static BoundaryReasonSpec> {
        Self::registered(self.as_str())
    }

    pub fn registered(reason: &str) -> Option<&'static BoundaryReasonSpec> {
        BOUNDARY_REASONS.iter().find(|spec| spec.reason == reason)
    }

    pub fn is_valid(&self) -> bool {
        Self::is_valid_code(self.as_str())
    }

    pub fn is_valid_code(reason: &str) -> bool {
        reason
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase())
            && reason.split('_').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            })
    }
}

impl fmt::Display for BoundaryReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl PartialEq<str> for BoundaryReason {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for BoundaryReason {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl Serialize for BoundaryReason {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for BoundaryReason {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Self(Cow::Owned(String::deserialize(deserializer)?)))
    }
}

/// A registered boundary reason. Environment scope is a claim that the
/// boundary is behavior the environment adds once the invocation runs, so only
/// reasons that name such behavior may carry it.
#[derive(Debug)]
pub struct BoundaryReasonSpec {
    pub reason: BoundaryReason,
    pub environment: bool,
}

/// The registered writer vocabulary: every reason the engine and its shipped
/// models emit. Readers may retain reasons outside this registry.
pub const BOUNDARY_REASONS: &[BoundaryReasonSpec] = &[
    BoundaryReasonSpec {
        reason: BoundaryReason::AGENT_SESSION,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::BRANCH_STARVED,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::CHROOT_REROOTS_FILESYSTEM,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::CLUSTER_API,
        environment: true,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::CROSS_MODULE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::DAEMON_TRANSPORT,
        environment: true,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::DISPATCH_ROUNDS_EXHAUSTED,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::DYNAMIC_CALL,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::DYNAMIC_CLASS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::DYNAMIC_DISPATCH,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::DYNAMIC_INCLUDE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::DYNAMIC_REGISTRATION,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::DYNAMIC_SOURCE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
        environment: true,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::ESCAPED_CALLABLE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::EXECUTION_CYCLE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::EXECUTION_LIMIT,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::EXTERNAL_INERT,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::EXTERNAL_MODELED,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::EXTERNAL_UNMODELED,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::FRONTEND_PARTIAL,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::INCLUDE_CYCLE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::INPUT_DETERMINED_ARGUMENTS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::INTERACTIVE_INPUT,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::KUBERNETES_TARGET_API,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::LAUNCH_CYCLE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::LIFECYCLE_UNBOUND,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::LIMIT_SATURATED,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::LIVE_INVENTORY,
        environment: true,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::MISSING_REQUIRED_ARGUMENTS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::MODEL_COVERAGE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::MUTUALLY_EXCLUSIVE_ARGUMENTS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::NO_ENTRY_POINT,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::PACKAGE_SCRIPTS,
        environment: true,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::PARSE_ERROR,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::PARTIAL_ANALYSIS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::PATCH_PARSE_FAILURE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::PROVIDER_IO,
        environment: true,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::RECURSIVE_CALL,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::REEXPORT_AMBIGUOUS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::REEXPORT_CYCLE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::REEXPORT_LIMIT,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::REGISTRATION_CONTEXT,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::REMOTE_COMMAND,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::REVIEWED_COMMAND_SURFACE,
        environment: true,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::TERMINAL_RECEIVER_STATE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::TYPE_NARROWING,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNCOMPOSED_QUERY,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNCOMPOSED_SQL,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNCOMPOSED_SUBPROCESS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNEXPANDED_MACRO,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNKNOWN_IPYTHON_MAGIC,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNMODELED_ARCHIVE_OUTPUT,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNMODELED_COMMAND,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNMODELED_DYNAMIC,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNMODELED_DYNAMIC_CODE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNMODELED_HOOKS,
        environment: true,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNMODELED_IMPORT,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNMODELED_INLINE_CODE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNMODELED_SUBCOMMAND,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNMODELED_SUBPROCESS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNPARSED_PARTITION_OPS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNPARSED_SCRIPT,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNPOLLED_ASYNC,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNREAD_CONFIG,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRECOVERABLE_SOURCE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_ALIAS,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_BUILD_TARGET,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_CALL,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_CI_STEP,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_COMMAND,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_DECORATOR,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_INCLUDE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_INTERFACE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_PACKAGE_SCRIPT,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_SOURCE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_SQL,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_TOOL_PATH,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_TRANSFER_TARGET,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNRESOLVED_TRAP_ACTION,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNSUPPORTED_SOURCE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNSUPPORTED_SQL,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNSUPPORTED_TOOL,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::UNTYPED_RESOURCE,
        environment: false,
    },
    BoundaryReasonSpec {
        reason: BoundaryReason::VALUE_WIDENED,
        environment: false,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryClass {
    Unmodeled,
    Unresolved,
    Limit,
    ParseFailure,
    Unsupported,
}

impl fmt::Display for BoundaryClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unmodeled => "unmodeled",
            Self::Unresolved => "unresolved",
            Self::Limit => "limit",
            Self::ParseFailure => "parse_failure",
            Self::Unsupported => "unsupported",
        })
    }
}

/// Whether a boundary leaves the invocation itself incompletely understood,
/// or states what the environment does once the invocation runs: hooks,
/// package scripts, configured endpoints, live inventory. The emitter that
/// raises the boundary decides; validation admits environment scope only for
/// a registered environmental reason on an unmodeled or unresolved boundary
/// that no limit cut short.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryScope {
    #[default]
    Invocation,
    Environment,
}

impl BoundaryScope {
    pub fn is_invocation(&self) -> bool {
        *self == Self::Invocation
    }
}

/// The imported module and symbol named by an unresolved call boundary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CalleeReference {
    pub module: String,
    pub symbol: String,
}

/// A first-class record of analysis that could not continue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Boundary {
    pub reason: BoundaryReason,
    pub class: BoundaryClass,
    #[serde(default, skip_serializing_if = "BoundaryScope::is_invocation")]
    pub scope: BoundaryScope,
    /// Effect domains whose coverage this boundary affects.
    pub domains: Vec<Domain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_resource: Option<crate::ResourceExpr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callee: Option<CalleeReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<ProvenanceRef>,
    /// The configured limit that saturated, when the reason is a limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The top-level analysis result: the unit consumers receive and validate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub schema: String,
    pub subject: Subject,
    pub analysis: Analysis,
    pub effects: Vec<Effect>,
    pub execution_graph: ExecutionGraph,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<ProvenanceNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boundaries: Vec<Boundary>,
    pub coverage: Coverage,
    /// Causal coverage with optional occurrence-based graph detail.
    pub causality: crate::flow::Causality,
}

impl Plan {
    /// The source buffer a command walk cut's byte span addresses.
    pub fn command_walk_source(&self, execution: ExecutionNodeRef) -> Option<&str> {
        match &self
            .execution_graph
            .nodes
            .get(execution.0 as usize)?
            .subject
        {
            Subject::Shell { source, .. } => Some(source),
            _ => None,
        }
    }

    /// The execution the boundary at `index` belongs to: the graph node that
    /// records it, such as an unobserved hook, or else the nearest execution
    /// its provenance crosses. `None` when neither names one.
    pub fn boundary_execution(&self, index: usize) -> Option<crate::ExecutionNodeRef> {
        if let Some(node) = self.execution_graph.nodes.iter().position(|node| {
            node.boundary
                .is_some_and(|boundary| boundary.0 as usize == index)
        }) {
            return Some(crate::ExecutionNodeRef(node as u32));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut queue = self.boundaries[index]
            .provenance
            .iter()
            .copied()
            .collect::<std::collections::VecDeque<_>>();
        while let Some(reference) = queue.pop_front() {
            if !seen.insert(reference.0) {
                continue;
            }
            let node = self.provenance.get(reference.0 as usize)?;
            if let crate::ProvenanceKind::Execution { node } = node.kind {
                return Some(crate::ExecutionNodeRef(node));
            }
            queue.extend(node.antecedents.iter().copied());
        }
        None
    }

    /// Whether the gap at boundary `index` is doubt about how the plan reads
    /// the effects of `execution`: a boundary of that execution, of one that
    /// launches it (a wrapper, or the shell that expands its words), or of
    /// one it launches, such as its hooks. A boundary of a separate command
    /// beside it does not count. Nor does one placed only at a part of the
    /// request's script outside the commands that launch `execution`, such
    /// as `source ./env.sh` or `eval "$(tool)"` before `mv /etc /tmp`. A
    /// boundary that names neither an execution nor a script span, such as a
    /// limit, may stand for any part of the call and counts.
    pub fn boundary_doubts_execution(
        &self,
        index: usize,
        execution: crate::ExecutionNodeRef,
    ) -> bool {
        match self.boundary_execution(index) {
            Some(owner) => {
                self.execution_launches(owner, execution)
                    || self.execution_launches(execution, owner)
            }
            None => {
                let spans = self.boundary_script_spans(index);
                let launch_spans = self.launch_chain_spans(execution);
                boundary_spans_doubt_launch_spans(&spans, &launch_spans)
            }
        }
    }

    /// Whether the boundary at `index` is doubt about which program
    /// `execution`, or a launch it starts, runs, not about how its model
    /// reads the launch. That is the unread answer of the PATH search for
    /// the program, as `PATH="$p" mv /etc /tmp` or `export
    /// PATH="$HOME/.local/bin:$PATH"; mv /etc /tmp` leaves it, and as the
    /// container's `mv` leaves it under `docker run -v /:/host -e PATH=...
    /// alpine mv /host/etc /tmp/e`, whose host effects belong to the
    /// container launcher. It is also the gap of the file a launch runs by
    /// its spelled path when the plan cannot read that file as its program:
    /// bytes an earlier step replaced (`rsync -a remote:d/ tools/;
    /// ./tools/mv /etc /tmp`), or bytes that are no script Nah reads. A
    /// danger check over the model's effects judges the launch as typed
    /// (`ExecutionAssurance::Named`). Gaps inside a program the plan did
    /// read stay the launch's own.
    pub fn boundary_doubts_program_of(
        &self,
        index: usize,
        execution: crate::ExecutionNodeRef,
    ) -> bool {
        self.execution_graph.nodes.iter().any(|node| {
            node.boundary
                .is_some_and(|boundary| boundary.0 as usize == index)
                && node.input.as_ref().is_some_and(|input| {
                    input.role == crate::ExecutionInputRole::ExplicitInvocation
                        && input.phase == crate::ExecutionPhase::Main
                        && self.execution_launches(execution, input.requester)
                        && match input.selector {
                            crate::ExecutionSelector::SearchPath => true,
                            crate::ExecutionSelector::InvocationPath => {
                                self.input_names_launched_program(input)
                            }
                            _ => false,
                        }
                })
        })
    }

    /// Whether `input` selects the file its requester runs as its own
    /// program, rather than a file the program reads as code (`sh ./tool`):
    /// the requester's argv[0] as spelled (`"$d/git"`), the path it spells
    /// joined to its working directory, or the path of its `process.exec`,
    /// which follows the links the call created (`ln -s real tools;
    /// tools/git`).
    fn input_names_launched_program(&self, input: &crate::ExecutionInput) -> bool {
        use crate::{PathPlatform, ResourceExpr, ResourceIdentity};
        let Some(launch) = self.execution_graph.nodes.get(input.requester.0 as usize) else {
            return false;
        };
        if input
            .selected
            .as_ref()
            .is_some_and(ResourceExpr::is_bound_shell_path)
            && let crate::ExecutionSelection::Direct { request } = &input.selection
            && let crate::Subject::Exec { argv, .. } = &launch.subject
        {
            return argv.first() == Some(request);
        }
        let Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: selected },
        }) = &input.selected
        else {
            return false;
        };
        let spelled = match (launch.argv.first(), &launch.cwd) {
            (Some(ResourceExpr::Literal { value }), _)
                if crate::is_absolute_path(value, PathPlatform::Posix) =>
            {
                Some(value.clone())
            }
            (
                Some(ResourceExpr::Literal { value }),
                Some(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: cwd },
                }),
            ) if value.contains('/') => Some(format!("{cwd}/{value}")),
            _ => None,
        };
        spelled.is_some_and(|spelled| {
            crate::normalize_path(&spelled, PathPlatform::Posix) == *selected
        }) || self.effects.iter().any(|effect| {
            effect.execution == input.requester
                && effect.operation.as_str() == "process.exec"
                && matches!(&effect.resource, ResourceExpr::Concrete {
                    identity: ResourceIdentity::Process { path: Some(path), .. },
                } if path == selected)
        })
    }

    /// The spans of the request's script that the provenance of boundary
    /// `index` names.
    fn boundary_script_spans(&self, index: usize) -> Vec<crate::ByteSpan> {
        let mut seen = std::collections::BTreeSet::new();
        let mut pending = self.boundaries[index].provenance.clone();
        let mut spans = Vec::new();
        while let Some(reference) = pending.pop() {
            if !seen.insert(reference.0) {
                continue;
            }
            let Some(node) = self.provenance.get(reference.0 as usize) else {
                continue;
            };
            if let crate::ProvenanceKind::SourceSpan { start, end } = node.kind {
                spans.push(crate::ByteSpan { start, end });
            }
            pending.extend(node.antecedents.iter().copied());
        }
        spans
    }

    /// The script spans of `execution` and of every execution that launches
    /// it.
    fn launch_chain_spans(&self, execution: crate::ExecutionNodeRef) -> Vec<crate::ByteSpan> {
        self.launch_chain(execution)
            .into_iter()
            .filter_map(|node| self.execution_graph.nodes.get(node.0 as usize)?.source_span)
            .collect()
    }

    /// Whether `ancestor` is `node` or launches it, directly or through
    /// other executions.
    fn execution_launches(
        &self,
        ancestor: crate::ExecutionNodeRef,
        node: crate::ExecutionNodeRef,
    ) -> bool {
        self.launch_chain(node).contains(&ancestor)
    }

    /// `node` and every execution that launches it. Cycle edges re-enter an
    /// active node and add no launcher.
    fn launch_chain(
        &self,
        node: crate::ExecutionNodeRef,
    ) -> std::collections::BTreeSet<crate::ExecutionNodeRef> {
        let mut chain = std::collections::BTreeSet::new();
        let mut pending = vec![node];
        while let Some(current) = pending.pop() {
            if chain.insert(current) {
                pending.extend(
                    self.execution_graph
                        .edges
                        .iter()
                        .filter(|edge| edge.to == current && !edge.cycle)
                        .map(|edge| edge.from),
                );
            }
        }
        chain
    }

    /// Derive effect IDs in one batch. Check references before indexing and hash
    /// each referenced subject once; duplicate groups span the entire plan.
    pub fn expected_effect_ids(&self) -> Result<Vec<crate::EffectId>, Vec<crate::ValidationError>> {
        let errors: Vec<_> = self
            .effects
            .iter()
            .enumerate()
            .filter(|(_, effect)| effect.execution.0 as usize >= self.execution_graph.nodes.len())
            .map(
                |(index, effect)| crate::ValidationError::DanglingExecutionRef {
                    context: format!("effects[{index}]"),
                    node: effect.execution.0,
                },
            )
            .collect();
        if !errors.is_empty() {
            return Err(errors);
        }
        let mut subjects = BTreeMap::new();
        let mut ordinals = BTreeMap::<crate::EffectId, u32>::new();
        Ok(self
            .effects
            .iter()
            .map(|effect| {
                let node = &self.execution_graph.nodes[effect.execution.0 as usize];
                let digest = subjects
                    .entry(effect.execution)
                    .or_insert_with(|| crate::canonical_hash(&node.subject));
                let mut identity = crate::EffectIdentity {
                    operation: effect.operation.clone(),
                    resource: crate::normalize_resource(
                        effect.resource.clone(),
                        crate::PathPlatform::Posix,
                    ),
                    realm: effect.realm.clone(),
                    modality: effect.modality,
                    request_assurance: effect.request_assurance,
                    attributes: effect.attributes.clone(),
                    condition: effect.condition.as_ref().map(crate::Condition::identity),
                    occurrence: crate::EffectOccurrence {
                        subject_digest: digest.clone(),
                        realm: node.realm.clone(),
                        ordinal: 0,
                    },
                };
                // Equal identities are those whose first-occurrence IDs are equal.
                let first = crate::EffectId::derive_projected(&identity);
                let ordinal = ordinals.entry(first.clone()).or_default();
                identity.occurrence.ordinal = *ordinal;
                *ordinal += 1;
                if identity.occurrence.ordinal == 0 {
                    first
                } else {
                    crate::EffectId::derive_projected(&identity)
                }
            })
            .collect())
    }

    /// Reseal after effect or execution-subject edits, once ownership and order are final.
    pub fn stamp_effect_ids(&mut self) -> Result<(), Vec<crate::ValidationError>> {
        let ids = self.expected_effect_ids()?;
        for (effect, id) in self.effects.iter_mut().zip(ids) {
            effect.id = id;
        }
        Ok(())
    }
}

/// Whether two half-open byte spans `[start, end)` overlap.
pub(crate) const fn spans_overlap(a: crate::ByteSpan, b: crate::ByteSpan) -> bool {
    a.start < b.end && b.start < a.end
}

/// Whether a span-based boundary (one without an owning execution node) doubts
/// an execution whose launch chain spans `launch_spans`. A boundary with no
/// script spans fails closed (`true`).
pub(crate) fn boundary_spans_doubt_launch_spans(
    boundary_spans: &[crate::ByteSpan],
    launch_spans: &[crate::ByteSpan],
) -> bool {
    boundary_spans.is_empty()
        || launch_spans.iter().any(|launch| {
            boundary_spans
                .iter()
                .any(|span| spans_overlap(*span, *launch))
        })
}

#[cfg(kani)]
mod kani_proofs;
