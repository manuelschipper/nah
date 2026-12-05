//! Typed runtime wiring status and mutations shared by the CLI and TUI.

use std::path::{Path, PathBuf};

use clap::ValueEnum;

use crate::managed_mode::{ManagedMarker, read_machine_mode};
use crate::runtime::{FailurePolicy, Runtime};

use super::{
    antigravity_hook_status, antigravity_self_protection_paths, claude_hook_status,
    claude_self_protection_paths, codex_hook_status, codex_self_protection_paths, grok_hook_status,
    grok_self_protection_paths, hermes_hook_status, hermes_self_protection_paths,
    mutate_antigravity_hook, mutate_claude_hook, mutate_codex_hook, mutate_grok_hook,
    mutate_hermes_hook, mutate_openclaw_hook, mutate_opencode_hook, mutate_pi_hook,
    openclaw_hook_installed, openclaw_hook_status, openclaw_self_protection_paths,
    opencode_hook_status, opencode_self_protection_paths, pi_hook_status, pi_self_protection_paths,
};

type RuntimeInspector = fn(&nah_proto::ctx::AbsolutePath) -> Result<RuntimeHookInspection, String>;

pub(super) fn reject_unsupported_windows_runtime(
    platform: nah_proto::ctx::Platform,
) -> Result<(), String> {
    if platform == nah_proto::ctx::Platform::Windows {
        Err("runtime-platform-unsupported".into())
    } else {
        Ok(())
    }
}

pub(crate) fn check_runtime_hook_platform(runtime: Runtime) -> Result<(), String> {
    match runtime {
        Runtime::Hermes | Runtime::OpenCode => {
            reject_unsupported_windows_runtime(crate::live_state::host_platform())
        }
        _ => Ok(()),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RuntimeHookStatus {
    WiringCurrent,
    WiringCurrentFailClosed,
    NotConfigured,
    NeedsReinstall,
    NeedsReinstallFailClosed,
}

impl RuntimeHookStatus {
    pub(crate) const fn stale(policy: FailurePolicy) -> Self {
        match policy {
            FailurePolicy::Delegate => Self::NeedsReinstall,
            FailurePolicy::Block => Self::NeedsReinstallFailClosed,
        }
    }

    pub(crate) const fn failure_policy(self) -> FailurePolicy {
        match self {
            Self::WiringCurrentFailClosed | Self::NeedsReinstallFailClosed => FailurePolicy::Block,
            Self::WiringCurrent | Self::NotConfigured | Self::NeedsReinstall => {
                FailurePolicy::Delegate
            }
        }
    }
}

/// User wiring status and the distinct previous program paths it still runs.
pub(crate) struct RuntimeHookInspection {
    pub(super) status: RuntimeHookStatus,
    pub(super) previous_programs: Vec<String>,
}

impl RuntimeHookInspection {
    pub(super) fn new(status: RuntimeHookStatus, previous_programs: Vec<String>) -> Self {
        Self {
            status: if !previous_programs.is_empty() {
                RuntimeHookStatus::stale(status.failure_policy())
            } else {
                status
            },
            previous_programs,
        }
    }
}

impl From<RuntimeHookStatus> for RuntimeHookInspection {
    fn from(status: RuntimeHookStatus) -> Self {
        Self::new(status, Vec::new())
    }
}

/// Returns distinct configured program paths other than the program installing
/// or inspecting the hook. No old executable needs to exist or be run.
pub(super) fn previous_hook_programs(
    programs: impl IntoIterator<Item = impl AsRef<str>>,
    executable: &Path,
) -> Vec<String> {
    let mut programs = programs
        .into_iter()
        .filter(|program| Path::new(program.as_ref()) != executable)
        .map(|program| program.as_ref().to_owned())
        .collect::<Vec<_>>();
    programs.sort_unstable();
    programs.dedup();
    programs
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RuntimeMutation {
    action: &'static str,
    subject: &'static str,
    path: PathBuf,
    follow_up: Option<&'static str>,
    pub(super) coverage_notice: Option<&'static str>,
    failure_policy: Option<FailurePolicy>,
    pub(super) replaced_programs: Vec<String>,
}

impl RuntimeMutation {
    pub(crate) fn new(
        installed: bool,
        subject: &'static str,
        path: PathBuf,
        follow_up: Option<&'static str>,
    ) -> Self {
        Self {
            action: if installed {
                "installed"
            } else {
                "uninstalled"
            },
            subject,
            path,
            follow_up: if installed { follow_up } else { None },
            coverage_notice: None,
            failure_policy: None,
            replaced_programs: Vec::new(),
        }
    }

    /// The failure policy an install wrote; `None` for an uninstall.
    pub(crate) fn failure_policy(&self) -> Option<FailurePolicy> {
        self.failure_policy
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "{} {} in {}",
            self.action,
            self.subject,
            self.path.display()
        )];
        for program in &self.replaced_programs {
            lines.push(format!("replaced older nah hook at {program}"));
        }
        if let Some(follow_up) = self.follow_up {
            lines.push(follow_up.to_owned());
        }
        if let Some(notice) = self.coverage_notice {
            lines.push(notice.to_owned());
        }
        lines
    }

    pub(crate) fn summary(&self) -> String {
        self.lines().join(" ")
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RuntimeEntry {
    pub(crate) runtime: Runtime,
    pub(crate) name: &'static str,
    pub(crate) docs_topic: &'static str,
    /// The user-level wiring, reported separately by hook status.
    pub(crate) status: Result<RuntimeHookStatus, String>,
    /// Program paths that user wiring still names instead of this executable.
    pub(crate) previous_programs: Vec<String>,
    /// Present only when the machine's managed marker names this runtime.
    pub(crate) managed: Option<ManagedRuntimeStatus>,
    pub(crate) coverage_notice: Option<&'static str>,
    /// Set only on a managed machine whose managed marker names the runtime.
    pub(crate) last_managed_decision: Option<LastManagedDecision>,
    /// Why a user-level Nah hook of this runtime never decides here, whatever
    /// its wiring: see [`user_wiring_ignored_reason`]. `None` leaves status
    /// as a user install shows it.
    pub(crate) user_wiring_ignored: Option<String>,
}

/// The managed vendor wiring inspection shared by hook status and the TUI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ManagedRuntimeStatus {
    pub(crate) wiring: ManagedWiringStatus,
    /// The policy recorded by the managed marker, even when wiring is stale.
    pub(crate) failure_policy: FailurePolicy,
    pub(crate) lines: Vec<String>,
    pub(crate) accounts: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(
    not(any(test, target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
pub(crate) enum ManagedWiringStatus {
    Current,
    NeedsReinstall,
    NotChecked(String),
}

impl ManagedRuntimeStatus {
    /// Combines the vendor inspection with the marker's recorded install and accounts.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) fn new(
        wiring: ManagedWiringStatus,
        install: &crate::managed_mode::ManagedRuntimeInstall,
        marker: &crate::managed_mode::ManagedMarker,
        lines: Vec<String>,
    ) -> Self {
        Self {
            wiring,
            failure_policy: install.failure_policy,
            lines,
            accounts: marker
                .accounts
                .iter()
                .map(|account| account.name.clone())
                .collect(),
        }
    }

    /// Projects the installed managed policy onto the shared runtime status.
    fn runtime_status(&self) -> Result<RuntimeHookStatus, &str> {
        match &self.wiring {
            ManagedWiringStatus::Current => Ok(match self.failure_policy {
                FailurePolicy::Delegate => RuntimeHookStatus::WiringCurrent,
                FailurePolicy::Block => RuntimeHookStatus::WiringCurrentFailClosed,
            }),
            ManagedWiringStatus::NeedsReinstall => {
                Ok(RuntimeHookStatus::stale(self.failure_policy))
            }
            ManagedWiringStatus::NotChecked(error) => Err(error),
        }
    }
}

impl RuntimeEntry {
    /// The wiring the TUI controls: managed where the marker names the runtime,
    /// otherwise the user-level wiring. Never substitute the user-level status
    /// for stale or unreadable managed wiring.
    pub(crate) fn effective_status(&self) -> Result<RuntimeHookStatus, &str> {
        match &self.managed {
            Some(managed) => managed.runtime_status(),
            None => self.status.as_ref().copied().map_err(String::as_str),
        }
    }

    /// Operator command arguments for a managed runtime. A reinstall names
    /// every recorded agent account and keeps the recorded install options
    /// unless the operator explicitly switches failure policy.
    pub(crate) fn managed_hook_arguments(
        &self,
        install: bool,
        failure_policy: Option<FailurePolicy>,
    ) -> Option<Vec<String>> {
        let managed = self.managed.as_ref()?;
        let mut words = vec![
            "hook".to_owned(),
            self.runtime.cli_name().to_owned(),
            if install { "install" } else { "uninstall" }.to_owned(),
            "--managed".to_owned(),
        ];
        if install {
            for account in &managed.accounts {
                words.extend(["--user".to_owned(), account.clone()]);
            }
            if let Some(policy) = failure_policy {
                words.push(format!("--{}", policy.cli_name()));
            }
        }
        Some(words)
    }
}

/// The last decision a managed runtime's managed wiring produced, read from
/// the calling account's audit log: whether the managed hook is actually
/// deciding. A shadowing vendor source stops managed decisions without any
/// warning from the runtime, so this is the one signal Nah has.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum LastManagedDecision {
    /// The record's RFC 3339 timestamp.
    At(String),
    Never,
    /// The log could not be read; the audit error code.
    Unreadable(String),
}

/// What the last managed decision line can and cannot show, printed beneath
/// it.
pub(crate) const LAST_MANAGED_DECISION_CAVEAT: &str = "a diagnostic, not proof: this account can edit its own audit log, a session that made no call leaves no record, and no record shows the runtime loaded nah's managed file";

impl LastManagedDecision {
    /// The status line `nah hook <runtime> status` and the TUI show.
    pub(crate) fn status_line(&self) -> String {
        match self {
            Self::At(timestamp) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|duration| duration.as_secs());
                match now
                    .zip(crate::records::timestamp_seconds(timestamp))
                    .and_then(|(now, then)| now.checked_sub(then))
                {
                    Some(age) => format!(
                        "last managed decision: {timestamp} ({})",
                        crate::records::age(age)
                    ),
                    None => format!("last managed decision: {timestamp}"),
                }
            }
            Self::Never => "last managed decision: never".to_owned(),
            Self::Unreadable(error) => {
                format!("last managed decision: unknown; the audit log could not be read: {error}")
            }
        }
    }
}

/// The last managed decision of `runtime` when this machine's managed marker
/// names it; `None` in user mode, which leaves status unchanged.
fn last_managed_decision(
    runtime: Runtime,
    marker: Option<&ManagedMarker>,
) -> Option<LastManagedDecision> {
    if !marker?.manages(runtime) {
        return None;
    }
    let platform = crate::live_state::host_platform();
    let read = crate::live_state::account_home(platform).and_then(|home| {
        crate::records::last_managed_decision(&home, platform, runtime)
            .map_err(|error| error.to_string())
    });
    Some(match read {
        Ok(Some(timestamp)) => LastManagedDecision::At(timestamp),
        Ok(None) => LastManagedDecision::Never,
        Err(error) => LastManagedDecision::Unreadable(error),
    })
}

/// One runtime list using the same managed marker snapshot for every entry.
pub(crate) fn runtime_entries(marker: Option<&ManagedMarker>) -> Vec<RuntimeEntry> {
    nah_proto::runtime::HOOK_RUNTIME_NAMES
        .iter()
        .map(|name| Runtime::from_str(name, false).expect("hook runtime is a CLI runtime"))
        .map(|runtime| runtime_entry(runtime, marker))
        .collect()
}

/// Inspects user wiring and, when named by the supplied marker, managed wiring.
pub(crate) fn runtime_entry(runtime: Runtime, marker: Option<&ManagedMarker>) -> RuntimeEntry {
    let (status, previous_programs) = match runtime_hook_status(runtime, || {
        crate::live_state::session_home(crate::live_state::host_platform())
    }) {
        Ok(inspection) => (Ok(inspection.status), inspection.previous_programs),
        Err(error) => (Err(error), Vec::new()),
    };
    let coverage_notice = if runtime == Runtime::Codex
        && status
            .as_ref()
            .is_ok_and(|status| *status != RuntimeHookStatus::NotConfigured)
    {
        super::codex_installation::codex_coverage_notice(crate::live_state::host_platform())
    } else {
        None
    };
    RuntimeEntry {
        runtime,
        name: runtime.display_name(),
        docs_topic: runtime.docs_topic(),
        status,
        previous_programs,
        managed: managed_runtime_status(runtime, marker),
        coverage_notice,
        last_managed_decision: last_managed_decision(runtime, marker),
        user_wiring_ignored: user_wiring_ignored_reason(runtime, marker),
    }
}

/// Inspects the managed vendor wiring only when the marker names this runtime.
fn managed_runtime_status(
    runtime: Runtime,
    marker: Option<&ManagedMarker>,
) -> Option<ManagedRuntimeStatus> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Some(marker) = marker
        && let Some(install) = marker.runtime_install(runtime)
    {
        match runtime {
            Runtime::Claude => return Some(super::claude_managed_status(install, marker)),
            Runtime::Codex => return Some(super::codex_managed_status(install, marker)),
            _ => {}
        }
    }
    let _ = (runtime, marker);
    None
}

/// Why a user-level Nah hook of `runtime` never decides on this machine,
/// as one sentence that names the cause and its effect: Claude Code's
/// managed file tier sets `allowManagedHooksOnly`, or Codex's system
/// `requirements.toml` sets `allow_managed_hooks_only`, so the runtime skips
/// user-level hooks (read on every machine, since an administrator's own
/// managed file can set it); or this machine's managed marker names the
/// runtime, so user wiring steps aside for the managed hook
/// (`user_wiring_steps_aside` in `dispatch.rs`).
fn user_wiring_ignored_reason(runtime: Runtime, marker: Option<&ManagedMarker>) -> Option<String> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let vendor = match runtime {
            Runtime::Claude => super::claude_managed_hooks_only_source().map(|file| {
                format!(
                    "{} sets allowManagedHooksOnly: true, so Claude Code runs only managed hooks and skips user-level ones",
                    file.display()
                )
            }),
            Runtime::Codex => super::codex_managed_hooks_only_source().map(|file| {
                format!(
                    "{} sets allow_managed_hooks_only = true, so Codex runs only managed hooks and skips user-level ones",
                    file.display()
                )
            }),
            _ => None,
        };
        if vendor.is_some() {
            return vendor;
        }
    }
    marker.is_some_and(|marker| marker.manages(runtime))
        .then(|| {
            format!(
                "this machine's managed install runs nah for {}, so a user-level nah hook steps aside and records nothing",
                runtime.display_name()
            )
        })
}

pub(crate) fn set_runtime_configured(
    runtime: Runtime,
    install: bool,
    failure_policy: Option<FailurePolicy>,
) -> Result<RuntimeMutation, String> {
    check_runtime_hook_platform(runtime)?;
    // The TUI may stay open across an operator's install or uninstall.
    let mode = read_machine_mode();
    // On a managed machine the managed hook of a runtime `managed.json`
    // names decides, and a user install of it would only step aside.
    if install && mode.marker().is_some_and(|marker| marker.manages(runtime)) {
        return Err(format!(
            "user install refused: {} is managed on this machine, so its managed hook decides and a user install would never run: user-install-shadowed-by-managed",
            runtime.display_name()
        ));
    }
    let failure_policy = match (install, failure_policy) {
        (true, Some(policy)) => policy,
        // Status is only a preservation hint. The installer still owns error
        // reporting and safety checks when existing wiring cannot be inspected.
        (true, None) => runtime_entry(runtime, mode.marker())
            .status
            .map(RuntimeHookStatus::failure_policy)
            .unwrap_or(FailurePolicy::Delegate),
        (false, _) => FailurePolicy::Delegate,
    };
    let mutation = match runtime {
        Runtime::Antigravity => mutate_antigravity_hook(install, failure_policy),
        Runtime::Claude => mutate_claude_hook(install, failure_policy),
        Runtime::Codex => mutate_codex_hook(install, failure_policy),
        Runtime::Grok => mutate_grok_hook(install, failure_policy),
        Runtime::Hermes => mutate_hermes_hook(install, failure_policy),
        Runtime::OpenClaw => mutate_openclaw_hook(install, failure_policy),
        Runtime::OpenCode => mutate_opencode_hook(install, failure_policy),
        Runtime::Pi => mutate_pi_hook(install, failure_policy),
    }?;
    Ok(RuntimeMutation {
        failure_policy: install.then_some(failure_policy),
        ..mutation
    })
}

/// The paths self-protection guards for a call `runtime` sends, under the
/// account home of `ctx`. Where the session home differs from it, as when a
/// managed install's caller moved `HOME`, the account's `.nah/` records are
/// added too: self-protection's own `~/.nah` rule reads the session home.
pub(crate) fn runtime_self_protection(
    runtime: Runtime,
    ctx: &nah_proto::ctx::Ctx,
) -> Result<nah_proto::runtime_protection::SelfProtectionProjection, String> {
    let home = ctx.account_home();
    // The deciding runtime keeps today's failure: a projection that cannot be
    // built is an evaluation failure. Every other runtime contributes only
    // when its hook is installed and its paths can be built. An absent Hermes
    // home, for example, stays NotConfigured and adds nothing, instead of
    // failing a Claude decision with `hermes-home-unavailable`.
    let mut protected_paths = self_protection_path_bufs(runtime, home)?;
    for other in Runtime::value_variants() {
        if *other == runtime {
            continue;
        }
        if !installed_hook(*other, home) {
            continue;
        }
        if let Ok(more) = self_protection_path_bufs(*other, home) {
            protected_paths.extend(more);
        }
    }
    if home != ctx.home() {
        protected_paths.push(PathBuf::from(home.as_str()).join(".nah"));
    }
    let platform = crate::live_state::host_platform();
    let protected_paths = protected_paths
        .into_iter()
        .map(|path| {
            path.to_str()
                .ok_or_else(|| "runtime-self-protection-path-not-utf8".to_owned())
                .and_then(|path| {
                    nah_proto::ctx::AbsolutePath::new(platform, path)
                        .map_err(|error| error.to_string())
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(nah_proto::runtime_protection::SelfProtectionProjection::new(protected_paths))
}

fn self_protection_path_bufs(
    runtime: Runtime,
    home: &nah_proto::ctx::AbsolutePath,
) -> Result<Vec<PathBuf>, String> {
    match runtime {
        Runtime::Antigravity => antigravity_self_protection_paths(home),
        Runtime::Claude => claude_self_protection_paths(home),
        Runtime::Codex => codex_self_protection_paths(home),
        Runtime::Grok => grok_self_protection_paths(home),
        Runtime::Hermes => hermes_self_protection_paths(home),
        Runtime::OpenClaw => openclaw_self_protection_paths(home),
        Runtime::OpenCode => opencode_self_protection_paths(home),
        Runtime::Pi => pi_self_protection_paths(home),
    }
}

/// A hook Nah can see on disk under `home`, the home self-protection
/// projects from. Status that cannot be read, and a runtime that was never
/// installed, contribute no paths.
fn installed_hook(runtime: Runtime, home: &nah_proto::ctx::AbsolutePath) -> bool {
    // OpenClaw's status asks OpenClaw's CLI, which every hook call cannot wait for.
    if runtime == Runtime::OpenClaw {
        return check_runtime_hook_platform(runtime).is_ok() && openclaw_hook_installed(home);
    }
    matches!(
        runtime_hook_status(runtime, || Ok(home.clone())),
        Ok(inspection) if inspection.status != RuntimeHookStatus::NotConfigured
    )
}

/// The user-level wiring of `runtime` under the home `home` gives. A
/// runtime this platform does not support is not configured, whatever the
/// home.
fn runtime_hook_status(
    runtime: Runtime,
    home: impl FnOnce() -> Result<nah_proto::ctx::AbsolutePath, String>,
) -> Result<RuntimeHookInspection, String> {
    let inspect: RuntimeInspector = match runtime {
        Runtime::Antigravity => antigravity_hook_status,
        Runtime::Claude => claude_hook_status,
        Runtime::Codex => codex_hook_status,
        Runtime::Grok => grok_hook_status,
        Runtime::Hermes => hermes_hook_status,
        Runtime::OpenClaw => openclaw_hook_status,
        Runtime::OpenCode => opencode_hook_status,
        Runtime::Pi => pi_hook_status,
    };
    if check_runtime_hook_platform(runtime).is_ok() {
        inspect(&home()?)
    } else {
        Ok(RuntimeHookStatus::NotConfigured.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_entries_cover_every_cli_runtime_in_order() {
        if crate::live_state::reran_in_temporary_home() {
            return;
        }
        let entries = runtime_entries(read_machine_mode().marker());
        let runtimes = entries
            .iter()
            .map(|entry| entry.runtime)
            .collect::<Vec<_>>();

        assert_eq!(runtimes, Runtime::value_variants());
    }

    #[test]
    fn unsupported_windows_runtimes_share_one_installation_error() {
        assert_eq!(
            reject_unsupported_windows_runtime(nah_proto::ctx::Platform::Windows),
            Err("runtime-platform-unsupported".into())
        );
        for platform in [
            nah_proto::ctx::Platform::Linux,
            nah_proto::ctx::Platform::Macos,
        ] {
            assert_eq!(reject_unsupported_windows_runtime(platform), Ok(()));
        }
    }

    /// On a managed machine whose caller moved `HOME`, self-protection
    /// finds another runtime's wiring under the account home, where it
    /// protects it, and protects the account's `.nah` records; nothing comes
    /// from the session home.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn self_protection_finds_other_runtimes_under_the_account_home() {
        let platform = crate::live_state::host_platform();
        let homes = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let [session, account] = homes.each_ref().map(|home| {
            let home = std::fs::canonicalize(home.path()).unwrap();
            nah_proto::ctx::AbsolutePath::new(platform, home.to_str().unwrap()).unwrap()
        });
        let ctx = nah_proto::ctx::Ctx::new(platform, session.clone(), Default::default())
            .and_then(|ctx| ctx.with_account_home(account.clone()))
            .unwrap();
        let extension = pi_self_protection_paths(&account).unwrap().remove(0);
        std::fs::create_dir_all(extension.parent().unwrap()).unwrap();
        // A Pi extension Nah wrote, from another Nah build.
        std::fs::write(
            &extension,
            "// Managed by nah.\nnahExecutable, [\"hook\", \"pi\", \"run\"]\n",
        )
        .unwrap();
        let projection = runtime_self_protection(Runtime::Claude, &ctx).unwrap();
        let paths = projection
            .protected_paths()
            .iter()
            .map(nah_proto::ctx::AbsolutePath::as_str)
            .collect::<Vec<_>>();
        assert!(paths.contains(&extension.to_str().unwrap()), "{paths:?}");
        assert!(
            paths.contains(&format!("{}/.nah", account.as_str()).as_str()),
            "{paths:?}"
        );
        assert!(
            !paths.iter().any(|path| path.starts_with(session.as_str())),
            "{paths:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn unsupported_windows_runtime_status_is_not_configured() {
        for runtime in [Runtime::Hermes, Runtime::OpenCode] {
            assert_eq!(
                runtime_entry(runtime, read_machine_mode().marker()).status,
                Ok(RuntimeHookStatus::NotConfigured),
                "{runtime:?}"
            );
        }
    }
}
