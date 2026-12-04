//! The managed install's shared core: what every runtime's
//! `sudo nah hook <runtime> install --managed` and `uninstall --managed`
//! check and write apart from the runtime's own vendor file.
//!
//! A runtime's managed installer (`install_claude_managed_hook` in
//! `claude_installation.rs`, `install_codex_managed_hook` in
//! `codex_installation.rs`) runs, in order: [`check_managed_install`], which
//! makes the refusals every runtime shares, in the order the design lists
//! them; its own vendor checks; then [`commit_managed_install`], which
//! creates the managed directory, takes `install.lock`, writes the vendor
//! file and only then records the runtime in `managed.json`, then puts the
//! program on every account's `PATH` (`managed_program_path.rs`), which the
//! uninstall that leaves no runtime managed undoes. A vendor file
//! without a marker makes the managed hook block every call
//! (`managed-marker-missing`); a marker without the vendor file would make
//! the user wiring step aside with no hook deciding.
//!
//! Every refusal reads `nah: managed install refused: <detail>: <code>` and
//! every warning `nah: warning: <detail>: <code>`. Production finds the
//! managed locations and their owner (root) from compiled-in constants
//! ([`ManagedHost::this_machine`]), never from anything an agent can set;
//! tests pass a temporary location and their own uid.
//!
//! Unsupported: Windows, WSL (`managed-wsl-unsupported`, where Claude Code's
//! managed directory is user-writable), and the runtimes with no documented
//! managed hook layer (`managed-unsupported-runtime`). Rule switches are
//! never imported from an agent account, and naps never are.
//!
//! With tamper evidence on (`nah tamper-evidence on`), an install also sets
//! up the named accounts' append-only records and the rotation job, and
//! the uninstall that leaves no runtime managed removes the job and clears
//! the records' append-only flags (`tamper_evidence_setting/`).

use std::ffi::{CStr, CString, OsStr};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::catalog::{is_on, rule_ids};
use crate::managed_mode::{
    MANAGED_INSTALL_LOCK, MANAGED_MARKER_FILE, MachineMode, ManagedAccount, ManagedMarker,
    ManagedRuntimeInstall, detect_machine_mode,
};
use crate::operator_hint::OperatorHint;
use crate::runtime::{FailurePolicy, HookRuntime, Runtime};
use crate::shipped_state::ShippedState;
use crate::state_protection::check_owned_path;

#[cfg(target_os = "macos")]
use super::hardened_runtime::{
    ProgramHardening, SystemIntegrityProtection, inspect_program_hardening,
    sign_with_hardened_runtime, system_integrity_protection,
};
use super::hook_paths::{
    HookFileWriteErrorCodes, HookLockErrorCodes, acquire_hook_lock_in_unlinked_directory,
    write_managed_file_atomically,
};
mod managed_program_path;

use managed_program_path::{
    MANAGED_PROGRAM_PATH_FILE, remove_managed_program_path, write_managed_program_path,
};

use super::tamper_evidence_setting::managed_records::{
    ManagedRecordsHost, start_managed_records, stop_managed_records,
};

/// Why a managed install or uninstall stopped.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ManagedFailure {
    /// A refusal before anything was written, with its stable code.
    Refused { code: &'static str, detail: String },
    /// A write that failed; the detail ends with its operational code.
    Failed(String),
}

impl ManagedFailure {
    pub(crate) fn refused(code: &'static str, detail: impl Into<String>) -> Self {
        Self::Refused {
            code,
            detail: detail.into(),
        }
    }

    /// The refusal's stable code; `None` for a failed write.
    #[cfg(test)]
    pub(crate) fn code(&self) -> Option<&'static str> {
        match self {
            Self::Refused { code, .. } => Some(code),
            Self::Failed(_) => None,
        }
    }
}

impl std::fmt::Display for ManagedFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { code, detail } => {
                write!(formatter, "nah: managed install refused: {detail}: {code}")
            }
            Self::Failed(detail) => write!(formatter, "nah: managed install failed: {detail}"),
        }
    }
}

/// A warning a managed install prints and goes on, with its stable code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ManagedWarning {
    pub(crate) code: &'static str,
    detail: String,
}

impl ManagedWarning {
    pub(crate) fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for ManagedWarning {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "nah: warning: {}: {}", self.detail, self.code)
    }
}

/// What a managed install or uninstall reports: lines for stdout, warnings
/// for stderr.
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct ManagedReport {
    pub(crate) lines: Vec<String>,
    pub(crate) warnings: Vec<ManagedWarning>,
}

/// Where a managed install lives and whom it belongs to.
pub(crate) struct ManagedHost {
    /// Nah's managed directory, which holds `managed.json`.
    pub(crate) directory: PathBuf,
    /// The account every managed file and directory must belong to, and the
    /// effective uid an install must run as: root in production.
    pub(crate) owner: u32,
    /// The running program, which the vendor files name.
    pub(crate) program: PathBuf,
    /// The file that puts `program`'s directory on every account's `PATH`
    /// (`managed_program_path.rs`).
    pub(crate) program_path_file: PathBuf,
    under_wsl: bool,
    /// Whether an unprivileged process can create a user namespace, in which
    /// it can bind-mount its own directory over a runtime's managed one.
    unprivileged_user_namespaces: bool,
    /// What `csrutil` says of System Integrity Protection, without which
    /// macOS does not enforce the managed program's hardened runtime.
    #[cfg(target_os = "macos")]
    system_integrity_protection: SystemIntegrityProtection,
    accounts: AccountDatabase,
    /// Where tamper evidence keeps the accounts' append-only records and
    /// its rotation job, which an install sets up while the setting is on
    /// and the uninstall of the last runtime releases.
    records: ManagedRecordsHost,
}

/// Where `--user` names are looked up.
enum AccountDatabase {
    /// The machine's account database (`getpwnam_r`), never the environment.
    System,
    #[cfg(test)]
    Fixture(Vec<AgentAccount>),
}

impl ManagedHost {
    /// This machine's managed install: the compiled-in managed directory,
    /// owner root, and the running program.
    pub(crate) fn this_machine() -> Result<Self, ManagedFailure> {
        let program = std::env::current_exe().map_err(|_| {
            ManagedFailure::Failed(
                "the running program's path is unavailable: nah-executable-path-unavailable"
                    .to_owned(),
            )
        })?;
        Ok(Self {
            directory: crate::managed_mode::managed_install_directory(
                crate::managed_mode::MANAGED_DIRECTORY,
            ),
            owner: crate::managed_mode::ROOT_UID,
            records: ManagedRecordsHost::this_machine(
                &std::fs::canonicalize(&program).unwrap_or_else(|_| program.clone()),
            ),
            program,
            program_path_file: crate::managed_mode::managed_install_directory(
                MANAGED_PROGRAM_PATH_FILE,
            ),
            under_wsl: running_under_wsl(),
            unprivileged_user_namespaces: unprivileged_user_namespaces_enabled(),
            #[cfg(target_os = "macos")]
            system_integrity_protection: system_integrity_protection(),
            accounts: AccountDatabase::System,
        })
    }

    /// A managed install in `directory`, owned by the test's own uid, run by
    /// `program`, whose agent accounts are `accounts`.
    #[cfg(test)]
    pub(crate) fn fixture(directory: &Path, program: &Path, accounts: Vec<AgentAccount>) -> Self {
        Self {
            directory: directory.to_owned(),
            // SAFETY: `getuid` has no preconditions and cannot fail.
            owner: unsafe { libc::getuid() },
            program: program.to_owned(),
            program_path_file: managed_program_path::fixture_program_path_file(directory),
            under_wsl: false,
            unprivileged_user_namespaces: false,
            #[cfg(target_os = "macos")]
            system_integrity_protection: SystemIntegrityProtection::Enabled,
            accounts: AccountDatabase::Fixture(accounts),
            // Beside the managed directory, which a test may expect absent.
            records: ManagedRecordsHost::fixture(
                &directory.with_extension("tamper-evidence"),
                program,
            ),
        }
    }

    fn lookup_account(&self, name: &str) -> Result<Option<AgentAccount>, String> {
        match &self.accounts {
            AccountDatabase::System => account_by_name(name),
            #[cfg(test)]
            AccountDatabase::Fixture(accounts) => Ok(accounts
                .iter()
                .find(|account| account.name == name)
                .cloned()),
        }
    }

    fn marker_path(&self) -> PathBuf {
        self.directory.join(MANAGED_MARKER_FILE)
    }

    /// The operator's command that reinstalls `runtime`'s managed hook,
    /// which a status line names when its vendor file is missing or stale.
    pub(crate) fn managed_reinstall_command(&self, runtime: Runtime) -> String {
        self.operator_hint().command(&[
            "hook",
            runtime.cli_name(),
            "install",
            "--managed",
            "--user",
            "NAME",
        ])
    }

    /// How the installer's hints spell an operator command: the root
    /// command for `program` when it passes the owned-path check for
    /// `owner`, which a first install's program does before any managed
    /// install exists.
    pub(crate) fn operator_hint(&self) -> OperatorHint {
        crate::managed_authority::root_program_operator_hint(self.owner, Some(self.program.clone()))
    }
}

/// An agent account the operator named with `--user`, as the account
/// database records it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AgentAccount {
    pub(crate) name: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// The account database's home, not any `HOME`.
    pub(crate) home: PathBuf,
}

/// The options of `nah hook <runtime> install --managed`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ManagedInstallRequest {
    /// The `--user` names; there is no default.
    pub(crate) users: Vec<String>,
    /// `--exclusive` or `--no-exclusive`; without either, a reinstall keeps
    /// what `managed.json` records and a first install is not exclusive.
    pub(crate) exclusive: Option<bool>,
    /// `--fail-closed` or `--fail-open`; without either, a reinstall keeps
    /// the policy `managed.json` records and a first install is fail-open.
    pub(crate) failure_policy: Option<FailurePolicy>,
}

/// A managed install that passed the refusals every runtime shares.
#[derive(Debug)]
pub(crate) struct CheckedManagedInstall {
    pub(crate) accounts: Vec<AgentAccount>,
    pub(crate) failure_policy: FailurePolicy,
    pub(crate) exclusive: bool,
    pub(crate) warnings: Vec<ManagedWarning>,
    /// The vendor keys `managed.json` records Nah set at the runtime's last
    /// install, which a reinstall keeps as Nah's.
    pub(crate) recorded_vendor_keys_set: Vec<String>,
    /// Whether the commit signs the program with the hardened runtime first.
    #[cfg(target_os = "macos")]
    pub(crate) program_hardening: ProgramHardening,
}

/// The refusal of `--managed` for a runtime this build does not install
/// managed, naming why.
pub(crate) fn managed_runtime_unsupported(runtime: HookRuntime) -> ManagedFailure {
    let reason = match runtime {
        HookRuntime::Supported(Runtime::Grok) => {
            "managed install for Grok Build is not in this version".to_owned()
        }
        HookRuntime::Supported(
            runtime @ (Runtime::Antigravity | Runtime::OpenClaw | Runtime::Pi),
        ) => format!("{} has no managed hook layer", runtime.display_name()),
        HookRuntime::Supported(runtime @ (Runtime::Hermes | Runtime::OpenCode)) => format!(
            "{}'s managed configuration does not document how it runs hooks",
            runtime.display_name()
        ),
        HookRuntime::Supported(runtime @ (Runtime::Claude | Runtime::Codex)) => format!(
            "managed install for {} is not in this build",
            runtime.display_name()
        ),
        HookRuntime::Retired(runtime) => {
            format!("nah 2.0 no longer supports {}", runtime.display_name())
        }
    };
    ManagedFailure::refused("managed-unsupported-runtime", reason)
}

/// The refusals every runtime's managed install shares, in this order:
/// WSL, not root, a program path others can write, on macOS a program that
/// is not a single-architecture Mach-O or that an identity signed without
/// the hardened runtime (`managed-program-not-hardened`; a local build
/// passes and the commit signs it), an unsafe managed directory, no `--user`, an unknown `--user`, and a user-level install of
/// the same runtime in a named account (`user_install_present`, which reads
/// the account's runtime files under its account-database home). Then warns
/// about each named account that can use sudo, on Linux when unprivileged
/// user namespaces are enabled, and on macOS when System Integrity
/// Protection is disabled or not confirmed enabled.
pub(crate) fn check_managed_install(
    host: &ManagedHost,
    runtime: Runtime,
    request: &ManagedInstallRequest,
    user_install_present: impl Fn(&AgentAccount) -> Result<bool, String>,
) -> Result<CheckedManagedInstall, ManagedFailure> {
    if host.under_wsl {
        return Err(ManagedFailure::refused(
            "managed-wsl-unsupported",
            "under WSL the runtimes' managed directories are user-writable, so a managed install there is not tamper-proof",
        ));
    }
    let mut command = vec![
        "hook".to_owned(),
        runtime.cli_name().to_owned(),
        "install".to_owned(),
        "--managed".to_owned(),
    ];
    for user in &request.users {
        command.extend(["--user".to_owned(), user.clone()]);
    }
    command.extend(request.exclusive.map(|exclusive| {
        if exclusive {
            "--exclusive".to_owned()
        } else {
            "--no-exclusive".to_owned()
        }
    }));
    command.extend(
        request
            .failure_policy
            .map(|policy| format!("--{}", policy.cli_name())),
    );
    require_root_program(host, &command)?;
    #[cfg(target_os = "macos")]
    let program_hardening = inspect_program_hardening(&host.program)
        .map_err(|detail| ManagedFailure::refused("managed-program-not-hardened", detail))?;
    let marker = read_managed_marker(host)?;
    if request.users.is_empty() {
        return Err(ManagedFailure::refused(
            "managed-user-required",
            "name each agent account the managed hook guards with --user NAME; the account that runs sudo is not assumed",
        ));
    }
    let mut accounts: Vec<AgentAccount> = Vec::new();
    for name in &request.users {
        let account = host
            .lookup_account(name)
            .map_err(|error| ManagedFailure::refused("managed-user-unknown", error))?
            .ok_or_else(|| {
                ManagedFailure::refused(
                    "managed-user-unknown",
                    format!("no account named `{name}` is in the account database"),
                )
            })?;
        if !accounts.contains(&account) {
            accounts.push(account);
        }
    }
    for account in &accounts {
        let detail = match user_install_present(account) {
            Ok(false) => continue,
            Ok(true) => format!(
                "account `{}` has a user-level {} install of nah, which would run nah a second time per call; remove it first, from the operator account: {}",
                account.name,
                runtime.display_name(),
                host.operator_hint().command(&[
                    "hook",
                    runtime.cli_name(),
                    "uninstall",
                    "--user",
                    &account.name,
                ])
            ),
            Err(error) => format!(
                "account `{}`'s {} configuration could not be checked for a user-level install of nah ({error})",
                account.name,
                runtime.display_name()
            ),
        };
        return Err(ManagedFailure::refused(
            "managed-user-install-present",
            detail,
        ));
    }
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let mut warnings: Vec<ManagedWarning> = accounts
        .iter()
        .filter_map(|account| {
            let reason = account_sudo_reason(account, euid)?;
            Some(ManagedWarning::new(
                "managed-agent-account-can-sudo",
                format!(
                    "agent account `{}` {reason}, so an agent running as it can become root and undo the managed install; run agents in an account without sudo",
                    account.name
                ),
            ))
        })
        .collect();
    if host.unprivileged_user_namespaces {
        warnings.push(ManagedWarning::new(
            "managed-user-namespaces-enabled",
            "unprivileged user namespaces are enabled, so an agent can bind-mount its own directory over the runtime's managed one inside a namespace and run the runtime there without nah's hook; set user.max_user_namespaces=0 (sysctl) unless something on this machine needs them",
        ));
    }
    #[cfg(target_os = "macos")]
    match &host.system_integrity_protection {
        SystemIntegrityProtection::Enabled => {}
        SystemIntegrityProtection::Disabled => warnings.push(ManagedWarning::new(
            "managed-system-integrity-protection-disabled",
            "System Integrity Protection is disabled, so macOS does not enforce the hardened runtime and whatever sets an agent's environment can load its own code into nah with DYLD_INSERT_LIBRARIES and decide every call; turn it on with `csrutil enable` in macOS Recovery",
        )),
        SystemIntegrityProtection::Unconfirmed(status) => warnings.push(ManagedWarning::new(
            "managed-system-integrity-protection-unconfirmed",
            format!(
                "System Integrity Protection is not confirmed enabled in full ({}), so nah cannot rely on macOS enforcing the hardened runtime against DYLD_INSERT_LIBRARIES; enable it in full with `csrutil enable` in macOS Recovery",
                status.lines().next().unwrap_or_default()
            ),
        )),
    }
    let recorded = marker
        .as_ref()
        .and_then(|marker| marker.runtime_install(runtime));
    Ok(CheckedManagedInstall {
        accounts,
        failure_policy: request
            .failure_policy
            .or(recorded.map(|install| install.failure_policy))
            .unwrap_or(FailurePolicy::Delegate),
        exclusive: request
            .exclusive
            .or(recorded.map(|install| install.exclusive))
            .unwrap_or(false),
        warnings,
        recorded_vendor_keys_set: recorded
            .map(|install| install.vendor_keys_set.clone())
            .unwrap_or_default(),
        #[cfg(target_os = "macos")]
        program_hardening,
    })
}

/// On macOS first signs a local build of the program with the hardened
/// runtime, as `check_managed_install` found it needs. Then creates the
/// managed directory (root, 0755) when absent, takes
/// `install.lock`, runs `write_vendor_file`, which returns the vendor keys
/// Nah set, and then records `runtime`'s install and the named accounts in
/// `managed.json`, adding them to the accounts it already names, and puts the
/// program's directory on every account's `PATH`. Returns the
/// report lines: the program signed, the `PATH` file, the marker, the managed accounts, and each rule a named
/// account's own rule switches turn off, which is not imported.
pub(crate) fn commit_managed_install(
    host: &ManagedHost,
    runtime: Runtime,
    checked: &CheckedManagedInstall,
    write_vendor_file: impl FnOnce() -> Result<Vec<String>, ManagedFailure>,
) -> Result<Vec<String>, ManagedFailure> {
    let mut lines = Vec::new();
    #[cfg(target_os = "macos")]
    if checked.program_hardening == ProgramHardening::SignLocalBuild {
        sign_with_hardened_runtime(&host.program).map_err(|detail| {
            ManagedFailure::Failed(format!("{detail}: managed-program-signing-failed"))
        })?;
        lines.push(format!(
            "signed {} ad hoc with the hardened runtime",
            host.program.display()
        ));
    }
    create_root_directory(&host.directory, host.owner)
        .map_err(|detail| ManagedFailure::refused("managed-state-directory-unsafe", detail))?;
    let lock = acquire_hook_lock_in_unlinked_directory(
        &host.directory.join(MANAGED_INSTALL_LOCK),
        &INSTALL_LOCK_ERRORS,
    )
    .map_err(|code| ManagedFailure::Failed(format!("{}: {code}", host.directory.display())))?;
    let mut marker = read_managed_marker(host)?.unwrap_or_else(|| ManagedMarker {
        runtimes: Vec::new(),
        accounts: Vec::new(),
    });
    let vendor_keys_set = write_vendor_file()?;
    marker.runtimes.retain(|install| install.runtime != runtime);
    marker.runtimes.push(ManagedRuntimeInstall {
        runtime,
        exclusive: checked.exclusive,
        failure_policy: checked.failure_policy,
        vendor_keys_set,
    });
    for account in &checked.accounts {
        marker.accounts.retain(|known| known.name != account.name);
        marker.accounts.push(ManagedAccount {
            name: account.name.clone(),
            uid: account.uid,
        });
    }
    write_managed_marker(host, &marker)?;
    lines.push(write_managed_program_path(
        &host.program_path_file,
        &host.program,
        host.owner,
    )?);
    if tamper_evidence_on(host)? {
        lines.extend(
            start_managed_records(&host.records, &marker.accounts)
                .map_err(ManagedFailure::Failed)?,
        );
    }
    drop(lock);
    lines.extend([
        format!("managed marker: {}", host.marker_path().display()),
        format!(
            "managed accounts: {}",
            marker
                .accounts
                .iter()
                .map(|account| account.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ]);
    for account in &checked.accounts {
        lines.extend(not_imported_rule_lines(host, account));
    }
    Ok(lines)
}

/// Removes a managed runtime: as root, under `install.lock` when the managed
/// directory exists, runs `remove_vendor_file` with the runtime's install as
/// `managed.json` records it (the vendor keys Nah set), which returns its
/// report lines, and then drops `runtime` from `managed.json`. When no
/// runtime stays managed it also takes the program off `PATH`. The managed
/// directory stays, and the report names it.
pub(crate) fn uninstall_managed(
    host: &ManagedHost,
    runtime: Runtime,
    remove_vendor_file: impl FnOnce(
        Option<&ManagedRuntimeInstall>,
    ) -> Result<Vec<String>, ManagedFailure>,
) -> Result<ManagedReport, ManagedFailure> {
    require_root_program(
        host,
        &[
            "hook".to_owned(),
            runtime.cli_name().to_owned(),
            "uninstall".to_owned(),
            "--managed".to_owned(),
        ],
    )?;
    if read_managed_marker(host)?.is_none() && !host.directory.exists() {
        return Ok(ManagedReport {
            lines: remove_vendor_file(None)?,
            warnings: Vec::new(),
        });
    }
    let lock = acquire_hook_lock_in_unlinked_directory(
        &host.directory.join(MANAGED_INSTALL_LOCK),
        &INSTALL_LOCK_ERRORS,
    )
    .map_err(|code| ManagedFailure::Failed(format!("{}: {code}", host.directory.display())))?;
    let marker = read_managed_marker(host)?;
    let mut lines = remove_vendor_file(
        marker
            .as_ref()
            .and_then(|marker| marker.runtime_install(runtime)),
    )?;
    if let Some(mut marker) = marker {
        if marker.manages(runtime) {
            marker.runtimes.retain(|install| install.runtime != runtime);
            write_managed_marker(host, &marker)?;
        }
        if marker.runtimes.is_empty() {
            lines.extend(
                stop_managed_records(&host.records, &marker.accounts)
                    .map_err(ManagedFailure::Failed)?,
            );
            lines.extend(remove_managed_program_path(&host.program_path_file)?);
            lines.push(format!(
                "no runtime is managed now; this machine stays in managed mode until the operator deletes {}",
                host.directory.display()
            ));
        }
    }
    drop(lock);
    lines.push(format!(
        "managed directory kept: {}",
        host.directory.display()
    ));
    Ok(ManagedReport {
        lines,
        warnings: Vec::new(),
    })
}

/// Status lines for each agent account `marker` names that has a user-level
/// install of `runtime` (`user_install_present`), or whose configuration
/// this account cannot read.
pub(crate) fn named_account_user_install_lines(
    host: &ManagedHost,
    marker: &ManagedMarker,
    runtime: Runtime,
    user_install_present: impl Fn(&AgentAccount) -> Result<bool, String>,
) -> Vec<String> {
    let mut lines = Vec::new();
    for named in &marker.accounts {
        let account = match host.lookup_account(&named.name) {
            Ok(Some(account)) => account,
            _ => {
                lines.push(format!(
                    "warning: managed account `{}` is not in the account database",
                    named.name
                ));
                continue;
            }
        };
        match user_install_present(&account) {
            Ok(false) => {}
            Ok(true) => lines.push(format!(
                "warning: managed account `{}` also has a user-level {} install of nah; remove it from the operator account: {}",
                account.name,
                runtime.display_name(),
                host.operator_hint().command(&[
                    "hook",
                    runtime.cli_name(),
                    "uninstall",
                    "--user",
                    &account.name,
                ])
            )),
            Err(error) => lines.push(format!(
                "note: managed account `{}`'s user-level {} wiring cannot be checked from this account ({error})",
                account.name,
                runtime.display_name()
            )),
        }
    }
    lines
}

/// Creates `path` and its missing ancestors, each root-owned (the account
/// running the install) and 0755, and checks the result as
/// [`inspect_root_directory`] does. Returns why it is unsafe.
pub(crate) fn create_root_directory(path: &Path, owner: u32) -> Result<(), String> {
    if inspect_root_directory(path, owner)? {
        return Ok(());
    }
    let missing = path
        .ancestors()
        .take_while(|ancestor| std::fs::symlink_metadata(ancestor).is_err())
        .collect::<Vec<_>>();
    for directory in missing.into_iter().rev() {
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(directory)
            .and_then(|()| {
                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755))
            })
            .map_err(|error| format!("{} cannot be created: {error}", directory.display()))?;
    }
    if inspect_root_directory(path, owner)? {
        Ok(())
    } else {
        Err(format!("{} cannot be created", path.display()))
    }
}

/// Whether the managed directory `path` exists: `Ok(true)` when it passes
/// the owned-path check against `owner` and every account can read it,
/// `Ok(false)` when it is absent and its nearest existing ancestor passes
/// the check. Returns why it is unsafe.
pub(crate) fn inspect_root_directory(path: &Path, owner: u32) -> Result<bool, String> {
    let owned_directory = |path: &Path| {
        let (real, metadata) = check_owned_path(path, owner).map_err(|error| error.to_string())?;
        if metadata.is_dir() {
            Ok(metadata)
        } else {
            Err(format!("{} is not a directory", real.display()))
        }
    };
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            if owned_directory(path)?.mode() & 0o005 != 0o005 {
                return Err(format!(
                    "{} is not readable by every account, so the agent accounts' runtimes would skip what it holds",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let existing = path
                .ancestors()
                .skip(1)
                .find(|ancestor| std::fs::symlink_metadata(ancestor).is_ok())
                .ok_or_else(|| format!("{} has no existing ancestor", path.display()))?;
            owned_directory(existing).map(|_| false)
        }
        Err(_) => Err(format!("{} cannot be examined", path.display())),
    }
}

pub(super) const INSTALL_LOCK_ERRORS: HookLockErrorCodes = HookLockErrorCodes {
    invalid_path: "invalid-managed-install-lock-path",
    failed: "managed-install-lock-failed",
    permissions: "managed-install-lock-permissions-failed",
};

const MARKER_WRITE_ERRORS: HookFileWriteErrorCodes = HookFileWriteErrorCodes {
    invalid_path: "invalid-managed-marker-path",
    write_failed: "managed-marker-write-failed",
    permissions: "managed-marker-permissions-failed",
    sync_failed: "managed-marker-sync-failed",
};

/// The root gate the authority commands share
/// ([`crate::managed_authority::require_root_program`]): this process runs as
/// `host.owner`, root in production, from `host.program`, which passes the
/// owned-path check. `command` is the words after `nah`, which a refusal
/// repeats as the command to run.
fn require_root_program(host: &ManagedHost, command: &[String]) -> Result<(), ManagedFailure> {
    crate::managed_authority::require_root_program(host.owner, &host.program, command)
        .map_err(|refusal| ManagedFailure::refused(refusal.code, refusal.detail))
}

/// Whether the managed tamper evidence setting is on.
fn tamper_evidence_on(host: &ManagedHost) -> Result<bool, ManagedFailure> {
    crate::tamper_evidence::read_tamper_evidence_setting(
        &host
            .directory
            .join(crate::tamper_evidence::TAMPER_EVIDENCE_FILE),
    )
    .map_err(ManagedFailure::Failed)
}

/// The marker in the managed directory: `None` when the directory or the
/// marker is absent. An unsafe directory, or a marker that leaves the
/// machine broken, refuses.
fn read_managed_marker(host: &ManagedHost) -> Result<Option<ManagedMarker>, ManagedFailure> {
    let unsafe_directory =
        |detail: String| ManagedFailure::refused("managed-state-directory-unsafe", detail);
    if !inspect_root_directory(&host.directory, host.owner).map_err(unsafe_directory)? {
        return Ok(None);
    }
    match detect_machine_mode(&host.directory, host.owner) {
        MachineMode::User => Ok(None),
        MachineMode::Managed(install) => Ok(Some(install.marker().clone())),
        MachineMode::Broken(error) => Err(unsafe_directory(error.to_string())),
    }
}

fn write_managed_marker(host: &ManagedHost, marker: &ManagedMarker) -> Result<(), ManagedFailure> {
    let path = host.marker_path();
    write_managed_file_atomically(
        &path,
        &marker.to_file_bytes(),
        |written| ManagedMarker::parse(written).as_ref() == Some(marker),
        &MARKER_WRITE_ERRORS,
    )
    .map_err(|code| ManagedFailure::Failed(format!("{}: {code}", path.display())))
}

/// The largest agent-account rule switches file the installer reads.
const MAX_ACCOUNT_RULE_SWITCHES_BYTES: u64 = 64 * 1024;

/// One line for each rule `account`'s own `~/.nah/built-ins.json` turns
/// off, which the managed install does not import: the machine-wide rule
/// switches start at shipped defaults. The file is read as data only: no
/// link is followed, it must belong to the account, and it is size-capped.
fn not_imported_rule_lines(host: &ManagedHost, account: &AgentAccount) -> Vec<String> {
    let path = account.home.join(".nah").join("built-ins.json");
    let settings = match read_account_rule_switches(&path, account.uid) {
        Ok(Some(settings)) => settings,
        Ok(None) => return Vec::new(),
        Err(why) => {
            return vec![format!(
                "not imported: account `{}`'s {} was not read: {why}",
                account.name,
                path.display()
            )];
        }
    };
    let defaults = ShippedState::defaults();
    rule_ids()
        .iter()
        .filter(|rule| is_on(defaults.settings(), rule) && !is_on(settings.settings(), rule))
        .map(|rule| {
            format!(
                "not imported: account `{}`'s {} turns {rule} off; managed rule switches start at shipped defaults, so to keep it off run: {}",
                account.name,
                path.display(),
                host.operator_hint().command(&["rule", "off", rule])
            )
        })
        .collect()
}

fn read_account_rule_switches(path: &Path, uid: u32) -> Result<Option<ShippedState>, String> {
    let directory = path.parent().expect("the file sits in `.nah`");
    match std::fs::symlink_metadata(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
        Ok(metadata) if !metadata.is_dir() => {
            return Err(format!("{} is not a directory", directory.display()));
        }
        Ok(_) => {}
    }
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("it is a link or cannot be opened".to_owned()),
        Ok(file) => file,
    };
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("it is not a regular file".to_owned());
    }
    if metadata.uid() != uid {
        return Err("it belongs to another account".to_owned());
    }
    let mut contents = String::new();
    file.take(MAX_ACCOUNT_RULE_SWITCHES_BYTES + 1)
        .read_to_string(&mut contents)
        .map_err(|_| "it is not UTF-8 text".to_owned())?;
    if contents.len() as u64 > MAX_ACCOUNT_RULE_SWITCHES_BYTES {
        return Err("it is larger than nah reads".to_owned());
    }
    ShippedState::parse_deferring_import(&contents, rule_ids())
        .map(|(state, _)| Some(state))
        .map_err(|error| error.to_string())
}

/// The administrator groups of this platform, whose members can use sudo.
#[cfg(target_os = "macos")]
const ADMINISTRATOR_GROUPS: &[&str] = &["admin"];
#[cfg(target_os = "linux")]
const ADMINISTRATOR_GROUPS: &[&str] = &["sudo", "wheel"];

/// Why `account` can use sudo, or `None`: it belongs to an administrator
/// group, or, when the installer runs as root (`euid` 0), `sudo -l -U NAME`
/// lists a privilege for it.
fn account_sudo_reason(account: &AgentAccount, euid: u32) -> Option<String> {
    for group in ADMINISTRATOR_GROUPS {
        if group_has_member(group, account) {
            return Some(format!("is in the `{group}` group"));
        }
    }
    (euid == 0 && sudo_lists_privileges(&account.name))
        .then(|| format!("has sudo privileges (`sudo -l -U {}`)", account.name))
}

/// Whether root's `sudo -l -U NAME` lists any privilege for the account.
/// Never prompts; a missing sudo lists none.
fn sudo_lists_privileges(name: &str) -> bool {
    std::process::Command::new("/usr/bin/sudo")
        .args(["-n", "-l", "-U", name])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .contains("may run the following commands")
        })
}

/// Whether the group named `group` lists `account` as a member or is its
/// primary group, from the group database (`getgrnam_r`).
fn group_has_member(group: &str, account: &AgentAccount) -> bool {
    let Ok(group) = CString::new(group) else {
        return false;
    };
    let mut buffer = vec![0_u8; 4096];
    loop {
        let mut entry = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: entry and buffer are writable for the call, and the
        // reentrant form writes only into them; both outlive every read below.
        let status = unsafe {
            libc::getgrnam_r(
                group.as_ptr(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || found.is_null() {
            return false;
        }
        // SAFETY: a successful lookup fills `found`, whose member list is a
        // NULL-terminated array of NUL-terminated strings inside `buffer`.
        unsafe {
            if (*found).gr_gid == account.gid {
                return true;
            }
            let mut member = (*found).gr_mem;
            while !member.is_null() && !(*member).is_null() {
                if CStr::from_ptr(*member).to_bytes() == account.name.as_bytes() {
                    return true;
                }
                member = member.add(1);
            }
        }
        return false;
    }
}

/// The account database's record of `name` (`getpwnam_r`); `None` when
/// there is no such account.
pub(super) fn account_by_name(name: &str) -> Result<Option<AgentAccount>, String> {
    let lookup_failed = || format!("account `{name}` could not be looked up");
    let Ok(c_name) = CString::new(name) else {
        return Ok(None);
    };
    let mut buffer = vec![0_u8; 4096];
    loop {
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: entry and buffer are writable for the call, and the
        // reentrant form writes only into them; both outlive every read below.
        let status = unsafe {
            libc::getpwnam_r(
                c_name.as_ptr(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 {
            return Err(lookup_failed());
        }
        if found.is_null() {
            return Ok(None);
        }
        // SAFETY: a successful lookup points `pw_dir` at a NUL-terminated
        // string inside `buffer`.
        let (uid, gid, home) = unsafe {
            (
                (*found).pw_uid,
                (*found).pw_gid,
                PathBuf::from(OsStr::from_bytes(
                    CStr::from_ptr((*found).pw_dir).to_bytes(),
                )),
            )
        };
        if !home.is_absolute() {
            return Err(format!(
                "account `{name}` has no absolute home in the account database"
            ));
        }
        return Ok(Some(AgentAccount {
            name: name.to_owned(),
            uid,
            gid,
            home,
        }));
    }
}

/// Whether this Linux runs under WSL, read from the kernel's release.
#[cfg(target_os = "linux")]
fn running_under_wsl() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").is_ok_and(|release| {
        let release = release.to_ascii_lowercase();
        release.contains("microsoft") || release.contains("wsl")
    })
}

#[cfg(target_os = "macos")]
const fn running_under_wsl() -> bool {
    false
}

/// Whether an unprivileged process may create a user namespace: the kernel
/// allows any (`user.max_user_namespaces` above 0), and Debian's
/// `kernel.unprivileged_userns_clone`, where the kernel has it, is not 0.
/// A kernel without either file has no user namespaces.
#[cfg(target_os = "linux")]
fn unprivileged_user_namespaces_enabled() -> bool {
    let read = |path: &str| {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
    };
    read("/proc/sys/user/max_user_namespaces").is_some_and(|limit| limit > 0)
        && read("/proc/sys/kernel/unprivileged_userns_clone") != Some(0)
}

#[cfg(target_os = "macos")]
const fn unprivileged_user_namespaces_enabled() -> bool {
    false
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An agent account named `name` whose home is `home`, owned by the
    /// test's own uid.
    pub(crate) fn fixture_account(name: &str, home: &Path) -> AgentAccount {
        // SAFETY: `getuid` and `getgid` have no preconditions and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        AgentAccount {
            name: name.to_owned(),
            uid,
            gid,
            home: home.to_owned(),
        }
    }

    /// The program a fixture install runs: a regular file in a directory
    /// that passes the owned-path check for the test's own uid. On macOS it
    /// is a C program the linker signed ad hoc, as `cargo build` leaves Nah,
    /// so an install signs it with the hardened runtime.
    pub(crate) fn fixture_program(directory: &Path) -> PathBuf {
        let bin = directory.join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let program = bin.join("nah");
        #[cfg(target_os = "macos")]
        crate::commands::hardened_runtime::tests::compile_c(
            "int main(void) { return 0; }\n",
            &program,
            &[],
        );
        #[cfg(not(target_os = "macos"))]
        std::fs::write(&program, "").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        program
    }

    fn request(users: &[&str]) -> ManagedInstallRequest {
        ManagedInstallRequest {
            users: users.iter().map(|user| (*user).to_owned()).collect(),
            ..ManagedInstallRequest::default()
        }
    }

    /// The shared refusals come in the design's order: each test state
    /// passes the refusals before it and fails at its own.
    #[test]
    fn shared_refusals_come_in_order() {
        let fixture = crate::managed_mode::test_fixture_directory();
        let program = fixture_program(fixture.path());
        let home = fixture.path().join("agent-home");
        std::fs::create_dir(&home).unwrap();
        let accounts = vec![fixture_account("agent", &home)];
        let directory = fixture.path().join("Nah");
        let code = |host: &ManagedHost, request: &ManagedInstallRequest, present: bool| {
            check_managed_install(host, Runtime::Claude, request, |_| Ok(present))
                .unwrap_err()
                .code()
                .unwrap()
        };

        let mut host = ManagedHost::fixture(&directory, &program, accounts.clone());
        host.under_wsl = true;
        assert_eq!(code(&host, &request(&[]), true), "managed-wsl-unsupported");
        host.under_wsl = false;
        host.owner += 1;
        assert_eq!(code(&host, &request(&[]), true), "managed-not-root");
        host.owner -= 1;

        // A program others can write, then one reached through a directory
        // others can write.
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(
            code(&host, &request(&[]), true),
            "managed-program-path-writable"
        );
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = program.parent().unwrap();
        std::fs::set_permissions(bin, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            code(&host, &request(&[]), true),
            "managed-program-path-writable"
        );
        std::fs::set_permissions(bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        // On macOS, a program whose hardened runtime is not established:
        // Apple's own `true`, a universal binary signed by an identity
        // without it.
        #[cfg(target_os = "macos")]
        {
            let local_build = std::fs::read(&program).unwrap();
            std::fs::copy("/usr/bin/true", &program).unwrap();
            assert_eq!(
                code(&host, &request(&[]), true),
                "managed-program-not-hardened"
            );
            std::fs::write(&program, local_build).unwrap();
        }

        // A managed directory others can write, then one holding a marker
        // that leaves the machine broken.
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            code(&host, &request(&[]), true),
            "managed-state-directory-unsafe"
        );
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(directory.join(MANAGED_MARKER_FILE), "{").unwrap();
        assert_eq!(
            code(&host, &request(&[]), true),
            "managed-state-directory-unsafe"
        );
        std::fs::remove_file(directory.join(MANAGED_MARKER_FILE)).unwrap();

        assert_eq!(code(&host, &request(&[]), true), "managed-user-required");
        assert_eq!(
            code(&host, &request(&["agent", "nobody-here"]), true),
            "managed-user-unknown"
        );
        assert_eq!(
            code(&host, &request(&["agent"]), true),
            "managed-user-install-present"
        );
        // It names the operator's root command that removes that wiring.
        let present =
            check_managed_install(&host, Runtime::Claude, &request(&["agent"]), |_| Ok(true))
                .unwrap_err()
                .to_string();
        let uninstall = format!(
            "sudo {} hook claude uninstall --user agent",
            std::fs::canonicalize(&program).unwrap().display()
        );
        assert!(present.contains(&uninstall), "{present}");
        let checked =
            check_managed_install(&host, Runtime::Claude, &request(&["agent"]), |_| Ok(false))
                .unwrap();
        assert_eq!(checked.accounts, accounts);
        assert_eq!(checked.failure_policy, FailurePolicy::Delegate);

        // Unprivileged user namespaces warn, never refuse.
        let user_namespaces_warned = |host: &ManagedHost| {
            check_managed_install(host, Runtime::Claude, &request(&["agent"]), |_| Ok(false))
                .unwrap()
                .warnings
                .iter()
                .any(|warning| warning.code == "managed-user-namespaces-enabled")
        };
        assert!(!user_namespaces_warned(&host));
        host.unprivileged_user_namespaces = true;
        assert!(user_namespaces_warned(&host));

        // So does System Integrity Protection that is disabled, or that
        // `csrutil` does not confirm enabled, each under its own code.
        #[cfg(target_os = "macos")]
        {
            let integrity_protection_warnings = |host: &ManagedHost| {
                check_managed_install(host, Runtime::Claude, &request(&["agent"]), |_| Ok(false))
                    .unwrap()
                    .warnings
                    .into_iter()
                    .map(|warning| warning.code)
                    .filter(|code| code.starts_with("managed-system-integrity-protection-"))
                    .collect::<Vec<_>>()
            };
            assert!(integrity_protection_warnings(&host).is_empty());
            host.system_integrity_protection = SystemIntegrityProtection::Disabled;
            assert_eq!(
                integrity_protection_warnings(&host),
                ["managed-system-integrity-protection-disabled"]
            );
            host.system_integrity_protection = SystemIntegrityProtection::Unconfirmed(
                "System Integrity Protection status: unknown (Custom Configuration).".to_owned(),
            );
            assert_eq!(
                integrity_protection_warnings(&host),
                ["managed-system-integrity-protection-unconfirmed"]
            );
        }
    }

    /// The real account database knows the account running the tests and
    /// not a made-up one.
    #[test]
    fn agent_accounts_come_from_the_account_database() {
        // SAFETY: `getuid` has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        let mut buffer = vec![0_u8; 16 * 1024];
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: as in `account_by_name`.
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        assert!(status == 0 && !found.is_null());
        // SAFETY: a successful lookup points `pw_name` into `buffer`.
        let name = unsafe { CStr::from_ptr((*found).pw_name) }
            .to_str()
            .unwrap()
            .to_owned();
        let account = account_by_name(&name).unwrap().unwrap();
        assert_eq!((account.name.as_str(), account.uid), (name.as_str(), uid));
        assert!(account.home.is_absolute());
        assert_eq!(account_by_name("nah-no-such-account-7f3a"), Ok(None));
    }

    /// An agent account's own rule switches are reported, never imported,
    /// and only a regular file that account owns, read without following a
    /// link, is read.
    #[test]
    fn an_agent_accounts_rule_switches_are_reported_not_imported() {
        let fixture = crate::managed_mode::test_fixture_directory();
        // A program path with a space, which the root command quotes.
        let programs = fixture.path().join("Program Files");
        std::fs::create_dir(&programs).unwrap();
        std::fs::set_permissions(&programs, std::fs::Permissions::from_mode(0o755)).unwrap();
        let program = fixture_program(&programs);
        let home = fixture.path().join("agent-home");
        std::fs::create_dir_all(home.join(".nah")).unwrap();
        let account = fixture_account("agent", &home);
        let host = ManagedHost::fixture(&fixture.path().join("Nah"), &program, Vec::new());
        assert!(not_imported_rule_lines(&host, &account).is_empty());

        let rule = rule_ids()
            .iter()
            .find(|rule| crate::catalog::on_by_default(rule))
            .unwrap();
        let switches = home.join(".nah/built-ins.json");
        std::fs::write(
            &switches,
            format!("{{\"v\":4,\"rules\":{{\"{rule}\":\"off\"}}}}\n"),
        )
        .unwrap();
        let lines = not_imported_rule_lines(&host, &account);
        assert_eq!(lines.len(), 1, "{lines:?}");
        let real = std::fs::canonicalize(&program).unwrap();
        assert!(
            lines[0].ends_with(&format!("run: sudo '{}' rule off {rule}", real.display())),
            "{lines:?}"
        );

        let other_owner = AgentAccount {
            uid: account.uid + 1,
            ..account.clone()
        };
        assert!(
            not_imported_rule_lines(&host, &other_owner)[0].contains("was not read"),
            "a file another account owns is not read"
        );
        let elsewhere = fixture.path().join("elsewhere.json");
        std::fs::rename(&switches, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &switches).unwrap();
        assert!(
            not_imported_rule_lines(&host, &account)[0].contains("was not read"),
            "a link is not followed"
        );
    }
}
