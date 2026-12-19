//! Managed mode: whether the machine's administrator installed Nah for its
//! agent accounts, decided from the machine and never from the environment.
//!
//! The managed directory is compiled in per platform, so nothing an agent can
//! set (an environment variable, a flag, a file in a user directory) moves
//! it. Its `managed.json` (the managed marker) decides the mode of every Nah
//! process on the machine, whichever wiring started it:
//!
//! - absent: user mode, where Nah reads all its state through `HOME`;
//! - a regular file that passes the owned-path check with owner root
//!   ([`crate::state_protection::check_owned_path`]) and parses: managed
//!   mode, where the authority state (rule switches, nap) is read only from
//!   the managed directory and the per-user records are found through the
//!   account database (`live_state::account_home`);
//! - anything else: broken, and every hook call blocks, so an
//!   administrator's mistake never becomes a silent downgrade to user mode.
//!
//! Root writes everything here (`sudo nah ...`); the hook only reads, and
//! takes no lock to read. Unsupported: managed mode on Windows, which has no
//! managed directory yet, and fleet policy in the marker (`naps: false`,
//! locked rules), which a later marker version adds.

use std::path::{Path, PathBuf};
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
use std::sync::OnceLock;
use std::sync::{Arc, LazyLock, RwLock};

use serde::{Deserialize, Serialize};

use crate::runtime::{FailurePolicy, Runtime};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::state_protection::{OwnedPathError, check_owned_path};

/// The managed directory: root-owned, mode 0755, its files 0644 and its
/// locks 0600.
#[cfg(target_os = "macos")]
pub(crate) const MANAGED_DIRECTORY: &str = "/Library/Application Support/Nah";
#[cfg(target_os = "linux")]
pub(crate) const MANAGED_DIRECTORY: &str = "/etc/nah";

/// The managed marker, written by `sudo nah hook <runtime> install --managed`.
pub(crate) const MANAGED_MARKER_FILE: &str = "managed.json";
/// The machine-wide rule switches, in the format of a user install's
/// `~/.nah/built-ins.json`.
pub(crate) const MANAGED_RULE_SWITCHES_FILE: &str = "built-ins.json";
/// The machine-wide nap, naming the agent accounts it pauses (`nap.rs`).
pub(crate) const MANAGED_NAP_FILE: &str = "nap.json";
/// The locks root writers of the managed directory take; readers take none.
/// The rule switch, rule advice and nap writers take theirs beside the file
/// they write (`built-ins.lock`, `rule-advice.lock`, `nap.lock`).
#[allow(dead_code)]
pub(crate) const MANAGED_RULE_SWITCHES_LOCK: &str = "built-ins.lock";
#[allow(dead_code)]
pub(crate) const MANAGED_NAP_LOCK: &str = "nap.lock";
pub(crate) const MANAGED_INSTALL_LOCK: &str = "install.lock";

/// Where this machine keeps a compiled-in directory of a managed install:
/// Nah's managed directory, its managed records directory, or Claude Code's
/// or Codex's managed configuration directory.
///
/// Test builds see a machine with no managed install: under `cfg(test)` and
/// the `test-unmanaged-host` feature, which only the test harnesses enable
/// (dev-dependencies of `nah-cli` and `nah-corpus`), every such directory
/// lies below [`TEST_UNMANAGED_HOST_ROOT`], which does not exist, so a
/// developer's own managed install never changes what a test sees. A test of
/// managed mode builds its own fixture (`ManagedHost::fixture`,
/// `test_install`). A release build has no such switch: nothing set at run
/// time moves these directories, and the `release` gate
/// (`release_build_reads_the_real_managed_install`) keeps the feature out of
/// a plain build.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn managed_install_directory(compiled_in: &str) -> PathBuf {
    #[cfg(any(test, feature = "test-unmanaged-host"))]
    return Path::new(TEST_UNMANAGED_HOST_ROOT).join(compiled_in.trim_start_matches('/'));
    #[cfg(not(any(test, feature = "test-unmanaged-host")))]
    PathBuf::from(compiled_in)
}

/// The absent root below which test builds look for a managed install.
#[cfg(all(
    any(test, feature = "test-unmanaged-host"),
    any(target_os = "macos", target_os = "linux")
))]
const TEST_UNMANAGED_HOST_ROOT: &str = "/nonexistent/nah-test-unmanaged-host";

/// The account the managed directory and its ancestors must belong to.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) const ROOT_UID: u32 = 0;

/// The largest managed marker Nah reads; a larger one is invalid.
const MAX_MARKER_BYTES: u64 = 64 * 1024;

/// This machine's mode, which every Nah process shares.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum MachineMode {
    /// No managed marker: Nah reads its state through `HOME`.
    User,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    Managed(ManagedInstall),
    /// The marker is present but fails its checks or does not parse.
    Broken(ManagedMarkerError),
}

impl MachineMode {
    pub(crate) const fn is_user(&self) -> bool {
        matches!(self, Self::User)
    }

    /// The managed marker of a managed machine; `None` in user mode and on a
    /// broken machine, whose marker Nah does not read.
    pub(crate) const fn marker(&self) -> Option<&ManagedMarker> {
        match self {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            Self::Managed(install) => Some(&install.marker),
            Self::User | Self::Broken(_) => None,
        }
    }
}

/// A managed install: the managed directory, the account its files must
/// belong to (root), and its marker.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ManagedInstall {
    /// The compiled-in managed directory, as spelled: a marker reached
    /// through a link does not move the rest of the authority state.
    directory: PathBuf,
    owner: u32,
    marker: ManagedMarker,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl ManagedInstall {
    /// The machine-wide rule switches to read or write
    /// ([`Self::state_file_path`]).
    pub(crate) fn rule_switches_path(&self) -> Result<PathBuf, OwnedPathError> {
        self.state_file_path(MANAGED_RULE_SWITCHES_FILE)
    }

    /// The machine-wide custom rule advice to read or write
    /// ([`Self::state_file_path`], `crate::rule_advice`).
    pub(crate) fn rule_advice_path(&self) -> Result<PathBuf, OwnedPathError> {
        self.state_file_path(crate::rule_advice::RULE_ADVICE_FILE)
    }

    /// The machine-wide nap to read or write ([`Self::state_file_path`]).
    pub(crate) fn nap_path(&self) -> Result<PathBuf, OwnedPathError> {
        self.state_file_path(MANAGED_NAP_FILE)
    }

    /// The machine-wide tamper evidence setting to read or write
    /// ([`Self::state_file_path`], `crate::tamper_evidence`).
    pub(crate) fn tamper_evidence_path(&self) -> Result<PathBuf, OwnedPathError> {
        self.state_file_path(crate::tamper_evidence::TAMPER_EVIDENCE_FILE)
    }

    /// The managed directory, as compiled in.
    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    /// The account the managed files must belong to: root in production.
    pub(crate) const fn owner(&self) -> u32 {
        self.owner
    }

    /// A state file of the managed directory: its real path when it passes
    /// the owned-path check and is a regular file, or, when it is absent,
    /// its path in the managed directory once the directory passes the
    /// check. An absent file reads as no state. The caller falls back to
    /// shipped defaults, or stays awake, on an error.
    fn state_file_path(&self, name: &str) -> Result<PathBuf, OwnedPathError> {
        let path = self.directory.join(name);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let (_, metadata) = check_owned_path(&self.directory, self.owner)?;
                return if metadata.is_dir() {
                    Ok(path)
                } else {
                    Err(OwnedPathError::Unexamined(self.directory.clone()))
                };
            }
            _ => {}
        }
        let (real, metadata) = check_owned_path(&path, self.owner)?;
        if metadata.is_file() {
            Ok(real)
        } else {
            Err(OwnedPathError::NotRegularFile(path))
        }
    }

    pub(crate) const fn marker(&self) -> &ManagedMarker {
        &self.marker
    }
}

/// The read model of `managed.json`, version 1: the runtimes the operator
/// installed Nah's managed hook for, and the named agent accounts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ManagedMarker {
    pub(crate) runtimes: Vec<ManagedRuntimeInstall>,
    pub(crate) accounts: Vec<ManagedAccount>,
}

/// One managed runtime's install options.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ManagedRuntimeInstall {
    pub(crate) runtime: Runtime,
    /// `--exclusive`: only managed hooks run.
    pub(crate) exclusive: bool,
    pub(crate) failure_policy: FailurePolicy,
    /// What Nah itself added to the vendor's files, so that uninstall removes
    /// only those: Claude's drop-in keys, and Codex's hook handlers (by event
    /// and command), `allow_managed_hooks_only`, its pin's line or
    /// `[features]` table, and `requirements.toml` itself when Nah created it.
    pub(crate) vendor_keys_set: Vec<String>,
}

/// An agent account the operator named with `--user`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManagedAccount {
    pub(crate) name: String,
    pub(crate) uid: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredMarkerV1 {
    v: u32,
    runtimes: Vec<StoredRuntimeInstallV1>,
    accounts: Vec<ManagedAccount>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredRuntimeInstallV1 {
    /// The runtime's CLI name, `claude` or `codex`.
    runtime: String,
    exclusive: bool,
    /// `fail-open` or `fail-closed`, as the install flags spell it.
    failure_policy: String,
    vendor_keys_set: Vec<String>,
}

/// The runtimes a version 1 marker can manage, the only ones whose hook
/// run takes the `--managed` marker.
pub(crate) const MANAGED_RUNTIMES: [Runtime; 2] = [Runtime::Claude, Runtime::Codex];

impl ManagedMarker {
    /// Whether the operator installed Nah's managed hook for `runtime`.
    pub(crate) fn manages(&self, runtime: Runtime) -> bool {
        self.runtimes
            .iter()
            .any(|install| install.runtime == runtime)
    }

    /// The marker's file bytes, version 1, which `parse` reads back.
    pub(crate) fn to_file_bytes(&self) -> Vec<u8> {
        let stored = StoredMarkerV1 {
            v: 1,
            runtimes: self
                .runtimes
                .iter()
                .map(|install| StoredRuntimeInstallV1 {
                    runtime: install.runtime.cli_name().to_owned(),
                    exclusive: install.exclusive,
                    failure_policy: install.failure_policy.cli_name().to_owned(),
                    vendor_keys_set: install.vendor_keys_set.clone(),
                })
                .collect(),
            accounts: self.accounts.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&stored).expect("a marker serializes");
        bytes.push(b'\n');
        bytes
    }

    /// The install options of `runtime`, when the marker names it.
    pub(crate) fn runtime_install(&self, runtime: Runtime) -> Option<&ManagedRuntimeInstall> {
        self.runtimes
            .iter()
            .find(|install| install.runtime == runtime)
    }

    /// Parses a marker; `None` for any other version or an invalid one.
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        let stored: StoredMarkerV1 = serde_json::from_slice(bytes).ok()?;
        if stored.v != 1 {
            return None;
        }
        let mut runtimes = Vec::new();
        for install in stored.runtimes {
            let runtime = MANAGED_RUNTIMES
                .into_iter()
                .find(|runtime| runtime.cli_name() == install.runtime)?;
            let failure_policy = [FailurePolicy::Delegate, FailurePolicy::Block]
                .into_iter()
                .find(|policy| policy.cli_name() == install.failure_policy)?;
            if runtimes
                .iter()
                .any(|known: &ManagedRuntimeInstall| known.runtime == runtime)
            {
                return None;
            }
            runtimes.push(ManagedRuntimeInstall {
                runtime,
                exclusive: install.exclusive,
                failure_policy,
                vendor_keys_set: install.vendor_keys_set,
            });
        }
        Some(Self {
            runtimes,
            accounts: stored.accounts,
        })
    }
}

/// Why the managed marker leaves the machine broken. Its message ends with
/// its stable code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ManagedMarkerError {
    code: &'static str,
    detail: String,
}

impl ManagedMarkerError {
    #[cfg(test)]
    pub(crate) const fn code(&self) -> &'static str {
        self.code
    }
}

impl std::fmt::Display for ManagedMarkerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}; every hook call blocks until the administrator repairs it: {}",
            self.detail, self.code
        )
    }
}

static MACHINE_MODE: LazyLock<RwLock<Arc<MachineMode>>> =
    LazyLock::new(|| RwLock::new(Arc::new(read_machine_mode())));

/// A snapshot of this machine's mode, detected once for a CLI invocation.
/// The long-lived TUI renews the shared snapshot on explicit refresh.
pub(crate) fn machine_mode() -> Arc<MachineMode> {
    Arc::clone(&MACHINE_MODE.read().expect("machine mode lock"))
}

/// Renews the TUI's machine mode snapshot for all readers, including the
/// account home, rule switches, nap, runtime status and operator hints.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn refresh_machine_mode() -> Arc<MachineMode> {
    let mode = Arc::new(read_machine_mode());
    *MACHINE_MODE.write().expect("machine mode lock") = Arc::clone(&mode);
    mode
}

/// Reads this machine's mode afresh for long-lived operator screens.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn read_machine_mode() -> MachineMode {
    #[cfg(test)]
    if let Some(machine) = TEST_MACHINE.get() {
        return detect_machine_mode(&machine.directory, test_uid());
    }
    detect_machine_mode(&managed_install_directory(MANAGED_DIRECTORY), ROOT_UID)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) fn read_machine_mode() -> MachineMode {
    MachineMode::User
}

/// The mode the marker in `directory` gives, its owner checked against
/// `owner` (root in production, the test's own uid in tests).
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn detect_machine_mode(directory: &Path, owner: u32) -> MachineMode {
    use std::io::Read;

    let marker = directory.join(MANAGED_MARKER_FILE);
    match std::fs::symlink_metadata(&marker) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return MachineMode::User,
        _ => {}
    }
    let unsafe_marker = |detail: String| {
        MachineMode::Broken(ManagedMarkerError {
            code: "managed-marker-unsafe",
            detail,
        })
    };
    let (real, metadata) = match check_owned_path(&marker, owner) {
        Ok(checked) => checked,
        Err(error) => return unsafe_marker(format!("{}: {error}", marker.display())),
    };
    if !metadata.is_file() {
        return unsafe_marker(format!(
            "{}: {}",
            marker.display(),
            OwnedPathError::NotRegularFile(real)
        ));
    }
    let mut bytes = Vec::new();
    let parsed = std::fs::File::open(&real)
        .and_then(|file| file.take(MAX_MARKER_BYTES + 1).read_to_end(&mut bytes))
        .ok()
        .filter(|&read| read as u64 <= MAX_MARKER_BYTES)
        .and_then(|_| ManagedMarker::parse(&bytes));
    match parsed {
        Some(marker) => MachineMode::Managed(ManagedInstall {
            directory: directory.to_owned(),
            owner,
            marker,
        }),
        None => MachineMode::Broken(ManagedMarkerError {
            code: "managed-marker-invalid",
            detail: format!("{}: not a managed marker this nah reads", marker.display()),
        }),
    }
}

/// A stand-in machine for a test rerun in its own temporary-home process.
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
struct TestMachine {
    directory: PathBuf,
    account_home: PathBuf,
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
static TEST_MACHINE: OnceLock<TestMachine> = OnceLock::new();

/// Gives a temporary-home test process its own managed marker directory and
/// account database home, so neither can reach the developer's real install.
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(crate) fn set_test_machine(directory: PathBuf, account_home: PathBuf) {
    assert!(
        TEST_MACHINE
            .set(TestMachine {
                directory,
                account_home
            })
            .is_ok()
    );
}

/// The account database home of the stand-in test machine, when installed.
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(crate) fn test_account_home() -> Option<PathBuf> {
    TEST_MACHINE
        .get()
        .map(|machine| machine.account_home.clone())
}

/// A managed install at `directory`, its files owned by the test's own uid,
/// whose marker names `accounts` and no runtime, for tests of what managed
/// mode reads and writes.
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(crate) fn test_install(directory: &Path, accounts: &[(&str, u32)]) -> ManagedInstall {
    ManagedInstall {
        directory: directory.to_owned(),
        owner: test_uid(),
        marker: ManagedMarker {
            runtimes: Vec::new(),
            accounts: accounts
                .iter()
                .map(|(name, uid)| ManagedAccount {
                    name: (*name).to_owned(),
                    uid: *uid,
                })
                .collect(),
        },
    }
}

/// A fixture directory whose ancestors pass the owned-path check for the
/// test's own uid. The system temporary directory may not (Linux's `/tmp` is
/// world-writable), so it sits beside the test binary.
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(crate) fn test_fixture_directory() -> tempfile::TempDir {
    let binary = std::env::current_exe().unwrap();
    tempfile::tempdir_in(binary.parent().unwrap()).unwrap()
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
fn test_uid() -> u32 {
    // SAFETY: `getuid` has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const MARKER: &str = r#"{"v":1,"runtimes":[{"runtime":"claude","exclusive":true,"failure_policy":"fail-closed","vendor_keys_set":["allowManagedHooksOnly"]},{"runtime":"codex","exclusive":false,"failure_policy":"fail-open","vendor_keys_set":[]}],"accounts":[{"name":"agents","uid":502}]}"#;

    /// The marker decides the mode: absent is user mode, a safe and valid
    /// one is managed, and every other state is broken, never user mode.
    #[test]
    fn managed_marker_decides_the_machine_mode() {
        let fixture = test_fixture_directory();
        let directory = fixture.path().join("Nah");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        let owner = test_uid();
        assert_eq!(detect_machine_mode(&directory, owner), MachineMode::User);
        assert_eq!(
            detect_machine_mode(&fixture.path().join("absent"), owner),
            MachineMode::User
        );

        let marker = directory.join(MANAGED_MARKER_FILE);
        std::fs::write(&marker, MARKER).unwrap();
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644)).unwrap();
        let MachineMode::Managed(install) = detect_machine_mode(&directory, owner) else {
            panic!("a safe, valid marker is managed mode");
        };
        assert_eq!(
            install.rule_switches_path(),
            Ok(directory.join(MANAGED_RULE_SWITCHES_FILE))
        );
        let claude = &install.marker().runtimes[0];
        assert_eq!(
            (claude.runtime, claude.exclusive, claude.failure_policy),
            (Runtime::Claude, true, FailurePolicy::Block)
        );
        assert_eq!(claude.vendor_keys_set, ["allowManagedHooksOnly"]);
        assert_eq!(install.marker().runtimes[1].runtime, Runtime::Codex);
        assert_eq!(
            install.marker().accounts,
            [ManagedAccount {
                name: "agents".into(),
                uid: 502
            }]
        );

        let broken = |directory: &Path, owner: u32| match detect_machine_mode(directory, owner) {
            MachineMode::Broken(error) => error.code(),
            mode => panic!("expected a broken mode, got {mode:?}"),
        };
        // Another owner: the uid the check expects is not the file's. A root
        // runner's fixture is root-owned, which the check trusts whatever
        // owner it expects, so only another runner can show this.
        if owner != ROOT_UID {
            assert_eq!(broken(&directory, owner + 1), "managed-marker-unsafe");
        }
        // A writable marker, then a writable directory.
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(broken(&directory, owner), "managed-marker-unsafe");
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(broken(&directory, owner), "managed-marker-unsafe");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Markers that do not parse: another version, an unmanaged runtime,
        // an unknown field.
        for invalid in [
            MARKER.replace(r#""v":1"#, r#""v":2"#),
            MARKER.replace(r#""runtime":"codex""#, r#""runtime":"cursor""#),
            MARKER.replace(r#""accounts""#, r#""naps":false,"accounts""#),
            "{".to_owned(),
        ] {
            std::fs::write(&marker, invalid).unwrap();
            assert_eq!(broken(&directory, owner), "managed-marker-invalid");
        }
        // A directory under the marker's name.
        std::fs::remove_file(&marker).unwrap();
        std::fs::create_dir(&marker).unwrap();
        assert_eq!(broken(&directory, owner), "managed-marker-unsafe");
        std::fs::remove_dir(&marker).unwrap();
        // A link to a safe marker is followed; a dangling one is broken.
        let elsewhere = fixture.path().join("marker.json");
        std::fs::write(&elsewhere, MARKER).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &marker).unwrap();
        let MachineMode::Managed(install) = detect_machine_mode(&directory, owner) else {
            panic!("a link to a safe marker is managed mode");
        };
        // The rule switches stay in the managed directory, not beside the
        // marker the link reaches.
        let switches = directory.join(MANAGED_RULE_SWITCHES_FILE);
        assert_eq!(install.rule_switches_path(), Ok(switches.clone()));
        std::fs::write(&switches, "{}").unwrap();
        std::fs::set_permissions(&switches, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            install.rule_switches_path(),
            Ok(std::fs::canonicalize(&switches).unwrap())
        );
        std::fs::remove_file(&switches).unwrap();
        std::fs::remove_file(&elsewhere).unwrap();
        assert_eq!(broken(&directory, owner), "managed-marker-unsafe");
    }
}
