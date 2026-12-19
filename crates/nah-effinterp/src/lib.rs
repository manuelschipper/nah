// Nah's bridge to the effect engine: plans, annotations, and observations.

mod annotate;
mod bridge;
mod observation_request;
mod plan_view;
// Recognizes runtime-CLI identity over the shared label classifiers.
pub mod runtime_cli;

pub use effinterp_engine::program_roles::package_manager;

#[allow(clippy::disallowed_types)]
mod path_observation;
// Demanded source bytes for the engine. It serves the
// files the engine asks for and nothing else. The engine's resolver contract is
// Send + Sync and calls back re-entrantly during one analysis, so this module owns
// shared state; the filesystem effects themselves stay in nah-observe.
#[allow(clippy::disallowed_types)]
mod source_observation;

pub use {
    annotate::annotate_plan_effects,
    annotate::listed_selection::{FolderLinks, LinkOut, links_leading_out},
    observation_request::plan_observation_request,
};
pub use {
    bridge::startup_code::{StartupCode, StartupProgram},
    bridge::{
        AdapterRefusal, CodexWindowsShellHost, CodexWindowsShellLaunch, DependencyLookalike,
        EvidenceBudget, GapOwner, INSTALLED_PROGRAM_KEY_PREFIX, ObservedEnvValue, ObservedHost,
        Projection, REPLAY_EVIDENCE_BUDGET, RefusalKind, SelectedInput, ShippedGuardPolicy,
        SourceLanguage, WalkedEvidence, dependency_lookalikes, observed_host, plan_evidence,
        project_guard_evidence, resolve_codex_windows_shell_launches, walk_evidence,
    },
    source_observation::{
        DeclaredSource, DeclaredSourceObservations, SourceObservation, SourceProvider,
    },
};

pub fn producer_identity() -> &'static str {
    env!("NAH_EFFINTERP_PRODUCER_IDENTITY")
}

pub use effinterp_engine::program_roles::{
    ProgramCapability, ProgramMode, interpreter_mode, shell_has_capability, wrapper_has_capability,
};

pub use effinterp_engine::{
    ANALYSIS_STACK_BYTES, AnalysisLimits, ArchiveInventory, ArchiveMember, DEFERRED_LAUNCH_MODEL,
    DETACHED_LAUNCH_MODEL, InvocationDeadline, ObservationBudget, ObservationResolver,
    ShellCommandOrder, archive_member_plan, bash_initial_syntax_error, literal_kill_pid,
    positive_pid, read_archive_inventory, resolved_symlink_target, sed_substitution,
    shell_commands_in_walk_cuts, shell_disowned_commands, shell_reported_background_pid,
    systemd_private_tmp_value, systemd_timer_service,
};
