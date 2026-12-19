//! Live context construction: the session home and the account home, the
//! machine's mode, and the authority state that mode reads.

use nah_proto::ctx::{AbsolutePath, Ctx, Platform};

use crate::catalog::rule_ids;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::managed_mode::ManagedInstall;
use crate::managed_mode::{MachineMode, machine_mode};
use crate::nap::{self, ActiveNap, NapMode};
use crate::rule_advice::{self, CustomRuleAdvice};
use crate::shipped_state::{ShippedState, ShippedStateError, state_path};
use crate::state_protection::ensure_nah_state_directory;

#[derive(Clone)]
pub(crate) struct LiveState {
    pub(crate) ctx: Ctx,
    pub(crate) nap: Option<ActiveNap>,
    pub(crate) shipped_state_error: Option<ShippedStateError>,
    /// The operator's own advice for block messages. What of it cannot be
    /// used is only a warning: text never changes a verdict.
    pub(crate) custom_advice: CustomRuleAdvice,
    pub(crate) warnings: Vec<String>,
    /// What the 1.x import asks the converting command to print. A decision
    /// records these from the pending file instead, so two first decisions
    /// cannot each record them.
    pub(crate) import_reports: Vec<String>,
}

/// Damaged state must never be treated better than absent state: guards keep
/// running on safe defaults, with state failures reported on each decision.
/// A broken managed marker fails the load.
pub(crate) fn load() -> Result<LiveState, String> {
    let platform = host_platform();
    match machine_mode().as_ref() {
        MachineMode::User => load_user(platform, session_home(platform)?),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        MachineMode::Managed(install) => load_managed(
            platform,
            install,
            session_home(platform)?,
            account_home(platform)?,
        ),
        MachineMode::Broken(error) => Err(error.to_string()),
    }
}

/// A user install's state: everything under `<home>/.nah/`, converted from
/// nah 1.x on first load.
fn load_user(platform: Platform, home: AbsolutePath) -> Result<LiveState, String> {
    let mut warnings = Vec::new();
    let (import_error, import_reports) = match crate::legacy_import::import_once(&home, platform) {
        Ok(reports) => (None, reports),
        Err(error) => (Some(error), Vec::new()),
    };
    let nap = match nap::load(&home, platform) {
        Ok(nap) => nap,
        Err(error) => {
            warnings.push(format!("{error}; self-protection remains awake"));
            None
        }
    };
    let mut diagnostics = Vec::new();
    let settings_path = state_path(&home, platform);
    let loaded = match import_error {
        None => ShippedState::load(&settings_path, rule_ids()),
        // Another Nah process holds the state, so the 1.x import waits for a
        // later call. This call still enforces the settings as they stand,
        // which no reader needs the lock for.
        Some(ShippedStateError::Contended) => {
            diagnostics.push(
                "~/.nah/built-ins.json: another nah process holds it, so the nah 1.x import finishes on a later call".to_owned(),
            );
            ShippedState::load_deferring_import(&settings_path, rule_ids())
        }
        Some(error) => Err(error),
    };
    let (shipped_state, shipped_state_error) = match loaded {
        Ok((shipped_state, ignored)) => {
            diagnostics.extend(ignored);
            (shipped_state, None)
        }
        Err(error) => {
            let import = if import_error.is_some() {
                "; the nah 1.x configuration was not imported"
            } else {
                ""
            };
            warnings.push(format!(
                "~/.nah/built-ins.json: {error}{import}; shipped defaults apply"
            ));
            (ShippedState::defaults(), Some(error))
        }
    };
    warnings.extend(diagnostics);
    let (custom_advice, ignored_advice) =
        rule_advice::load_rule_advice(&rule_advice::user_rule_advice_path(&home, platform));
    warnings.extend(ignored_advice);
    let mut settings = shipped_state.settings().clone();
    pause_napped_rules(&mut settings, nap.as_ref());
    let ctx = Ctx::new(platform, home, settings).map_err(|error| error.to_string())?;
    Ok(LiveState {
        ctx,
        nap,
        shipped_state_error,
        custom_advice,
        warnings,
        import_reports,
    })
}

/// Pauses the guards and rules a guard nap names. A guard nap removes
/// exactly those before evaluation; every other rule, self-protection, and
/// the permanent layers still run. A napped rule is paused, so its switch
/// cannot re-enable it.
fn pause_napped_rules(settings: &mut nah_proto::ctx::GuardSettings, nap: Option<&ActiveNap>) {
    let Some(NapMode::Guards(names)) = nap.map(ActiveNap::mode) else {
        return;
    };
    for rule in nap::napped_rules(names) {
        settings.pause(rule);
    }
}

/// A managed install's state. The rule switches, the custom rule advice and
/// the nap come from the managed directory alone; a switches file there that is unloadable, or
/// that an account other than root could have written, falls back to
/// shipped defaults, and a nap that cannot be read leaves Nah awake. The
/// nap applies only when it names this account and started after the
/// account's wake marker. The hook writes nothing there: the 1.x import
/// never runs, and a user install's `~/.nah/built-ins.json` and nap are
/// ignored.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn load_managed(
    platform: Platform,
    install: &ManagedInstall,
    session_home: AbsolutePath,
    account_home: AbsolutePath,
) -> Result<LiveState, String> {
    let mut warnings = Vec::new();
    let loaded = match install.rule_switches_path() {
        Ok(path) => ShippedState::load(&path, rule_ids())
            .map_err(|error| (format!("{}: {error}", path.display()), error)),
        Err(unsafe_path) => Err((unsafe_path.to_string(), ShippedStateError::UnsafeOwnership)),
    };
    let (shipped_state, shipped_state_error) = match loaded {
        Ok((shipped_state, ignored)) => {
            warnings.extend(ignored);
            (shipped_state, None)
        }
        Err((message, error)) => {
            warnings.push(format!("{message}; shipped defaults apply"));
            (ShippedState::defaults(), Some(error))
        }
    };
    let nap = match nap::load_managed(install, &account_home, platform) {
        Ok(nap) => nap,
        Err(error) => {
            warnings.push(format!("{error}; self-protection remains awake"));
            None
        }
    };
    let (custom_advice, ignored_advice) = rule_advice::load_managed_rule_advice(install);
    warnings.extend(ignored_advice);
    let mut settings = shipped_state.settings().clone();
    pause_napped_rules(&mut settings, nap.as_ref());
    let ctx = Ctx::new(platform, session_home, settings)
        .and_then(|ctx| ctx.with_account_home(account_home))
        .map_err(|error| error.to_string())?;
    Ok(LiveState {
        ctx,
        nap,
        shipped_state_error,
        custom_advice,
        warnings,
        import_reports: Vec::new(),
    })
}

/// The session home: what `~` means in the command being judged, the
/// canonical `HOME` (`USERPROFILE` first on Windows). On Windows, also
/// creates and protects the Nah state directory through
/// [`crate::state_protection::ensure_nah_state_directory`]. A managed
/// machine takes the account home when `HOME` is unset or empty, so neither
/// fails the context.
pub(crate) fn session_home(platform: Platform) -> Result<AbsolutePath, String> {
    if !machine_mode().is_user() {
        return match std::env::var_os("HOME") {
            Some(home) if !home.is_empty() => resolved_home(platform, home),
            _ => account_home(platform),
        };
    }
    resolved_home(
        platform,
        configured_home(platform, |name| std::env::var_os(name))?,
    )
}

/// The account home: where Nah keeps the calling account's records under
/// `.nah/` (audit log, sessions, ignored projects, 1.x activations) and the
/// root of the paths self-protection guards. In user mode it is the session
/// home. A managed machine reads it from the account database for the real
/// uid, so `HOME` cannot move it.
pub(crate) fn account_home(platform: Platform) -> Result<AbsolutePath, String> {
    if machine_mode().is_user() {
        return session_home(platform);
    }
    resolved_home(platform, account_database_home()?.into_os_string())
}

/// The home directory the account database records for the real uid.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn account_database_home() -> Result<std::path::PathBuf, String> {
    #[cfg(test)]
    if let Some(home) = crate::managed_mode::test_account_home() {
        return Ok(home);
    }
    real_account_record()
        .map(|account| account.home)
        .filter(|home| home.is_absolute())
        .ok_or_else(|| "account home is unavailable from the account database".to_owned())
}

/// The real uid's login name from the account database, not the environment
/// or a possibly incomplete managed marker.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn account_database_name() -> Result<String, String> {
    real_account_record()
        .and_then(|account| account.name)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "account name is unavailable from the account database".to_owned())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct RealAccountRecord {
    name: Option<String>,
    home: std::path::PathBuf,
}

/// The account database's record for the real uid (`getpwuid_r(getuid())`).
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn real_account_record() -> Option<RealAccountRecord> {
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;

    // SAFETY: `getuid` has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    let mut buffer = vec![0_u8; 4096];
    loop {
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: entry and buffer are writable for the call, and the
        // reentrant form writes only into them; both outlive every read below.
        let status = unsafe {
            libc::getpwuid_r(
                uid,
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
            return None;
        }
        // SAFETY: a successful lookup points `pw_name` and `pw_dir` at
        // NUL-terminated strings inside `buffer`.
        let (name, home) = unsafe {
            (
                CStr::from_ptr((*found).pw_name)
                    .to_str()
                    .ok()
                    .map(str::to_owned),
                std::path::PathBuf::from(OsStr::from_bytes(
                    CStr::from_ptr((*found).pw_dir).to_bytes(),
                )),
            )
        };
        return Some(RealAccountRecord { name, home });
    }
}

/// Only macOS and Linux have managed mode, so no other host asks.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn account_database_home() -> Result<std::path::PathBuf, String> {
    Err("account home is unavailable from the account database".to_owned())
}

/// `home`, canonicalized and checked as an absolute path of `platform`.
fn resolved_home(platform: Platform, home: std::ffi::OsString) -> Result<AbsolutePath, String> {
    let home =
        std::fs::canonicalize(home).map_err(|_| "home directory cannot be resolved".to_owned())?;
    // Unit tests run inside the developer's session: one that resolved their
    // real home would read their guard configuration and append to their
    // audit log. A test that reaches live state starts with
    // `reran_in_temporary_home`.
    #[cfg(test)]
    assert!(
        home.starts_with(std::fs::canonicalize(std::env::temp_dir()).unwrap()),
        "a unit test resolved a home outside the temporary directory; start it with `live_state::reran_in_temporary_home`"
    );
    let home = home
        .to_str()
        .ok_or_else(|| "home directory is not UTF-8".to_owned())?;
    let home = if platform == Platform::Windows {
        nah_observe::normalize_windows_observed_path(home)
    } else {
        home.to_owned()
    };
    let home = AbsolutePath::new(platform, home).map_err(|error| error.to_string())?;
    if platform == Platform::Windows {
        ensure_nah_state_directory(&home, platform)
            .map_err(|_| "nah-state-protection-failed".to_owned())?;
    }
    Ok(home)
}

/// The running nah executable's paths, as launched and with links resolved,
/// so a call that runs this same binary is recognized as nah wherever it is
/// installed.
pub(crate) fn nah_executable_paths(platform: Platform) -> Vec<AbsolutePath> {
    let Ok(executable) = std::env::current_exe() else {
        return Vec::new();
    };
    let canonical = std::fs::canonicalize(&executable).ok();
    [Some(executable), canonical]
        .into_iter()
        .flatten()
        .filter_map(|path| {
            let path = path.to_str()?;
            let path = if platform == Platform::Windows {
                nah_observe::normalize_windows_observed_path(path)
            } else {
                path.to_owned()
            };
            AbsolutePath::new(platform, path).ok()
        })
        .collect()
}

pub(crate) fn configured_home<F>(
    platform: Platform,
    mut get: F,
) -> Result<std::ffi::OsString, String>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    if platform == Platform::Windows {
        get("USERPROFILE").or_else(|| get("HOME"))
    } else {
        get("HOME")
    }
    .ok_or_else(|| "home directory is unavailable".to_owned())
}

/// Reruns the calling unit test in a child test process whose only home,
/// through `HOME` and `USERPROFILE`, is a temporary directory, the way the
/// integration tests run `nah`. Returns `true` in the parent once the child
/// passed, so the test returns at once, and `false` in the child, which runs
/// the test's body.
#[cfg(test)]
pub(crate) fn reran_in_temporary_home() -> bool {
    const CHILD: &str = "NAH_UNIT_TEST_TEMPORARY_HOME";
    if std::env::var_os(CHILD).is_some() {
        return false;
    }
    let current = std::thread::current();
    let test = current.name().expect("libtest names each test's thread");
    let home = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact"])
        .env(CHILD, "1")
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{test} failed in its temporary home:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

pub(crate) const fn host_platform() -> Platform {
    if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else {
        Platform::Linux
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use super::*;

    /// Two first loads of one 1.x state file must leave the import notice
    /// where exactly one decision can record it. The loads themselves must
    /// not carry the notice: the pending file is the only channel, and a
    /// failed audit puts the lines back for the next decision.
    #[test]
    fn concurrent_first_loads_leave_the_import_notice_for_one_decision() {
        if reran_in_temporary_home() {
            return;
        }
        let home = std::env::var("HOME").unwrap();
        let directory = std::path::Path::new(&home).join(".nah");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("built-ins.json"),
            "{\"v\":2,\"overrides\":{\"git-hard-reset\":false}}\n",
        )
        .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let workers = (0..2)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    load().unwrap()
                })
            })
            .collect::<Vec<_>>();
        let states = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();
        for state in &states {
            assert!(
                !state
                    .warnings
                    .iter()
                    .any(|warning| { warning.contains("imported the nah 1.x configuration") }),
                "{:?}",
                state.warnings
            );
            assert!(
                state.import_reports.is_empty()
                    || state
                        .import_reports
                        .iter()
                        .any(|report| report.contains("imported the nah 1.x configuration")),
                "{:?}",
                state.import_reports
            );
        }
        let path = crate::shipped_state::state_path(states[0].ctx.home(), states[0].ctx.platform());
        let first = crate::shipped_state::take_pending_reports(&path);
        let second = crate::shipped_state::take_pending_reports(&path);
        assert!(
            first
                .iter()
                .any(|line| line.contains("imported the nah 1.x configuration")),
            "{first:?}"
        );
        assert!(second.is_empty(), "{second:?}");
        crate::shipped_state::restore_pending_reports(&path, &first);
        assert_eq!(crate::shipped_state::take_pending_reports(&path), first);
        // Reports restored while another process holds the state still reach
        // a later decision.
        let held = std::fs::File::open(path.with_extension("lock")).unwrap();
        held.lock().unwrap();
        crate::shipped_state::restore_pending_reports(&path, &first);
        // A file Nah did not write under a pending report's name is not one.
        let lookalike = path.with_file_name("1x-import-pending-backup.txt");
        std::fs::write(&lookalike, "not a report\n").unwrap();
        assert_eq!(crate::shipped_state::take_pending_reports(&path), first);
        assert!(lookalike.is_file());
    }

    /// A managed machine takes its rule switches from the managed
    /// directory alone: a user install's `built-ins.json`, in either home,
    /// is neither read nor converted. Its custom rule advice follows the same
    /// rule. Records stay under the account home
    /// while `~` stays the session home.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn managed_load_reads_rule_switches_from_the_managed_directory_only() {
        let homes = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let [session, account] = homes.each_ref().map(|home| {
            AbsolutePath::new(
                host_platform(),
                std::fs::canonicalize(home.path())
                    .unwrap()
                    .to_str()
                    .unwrap(),
            )
            .unwrap()
        });
        let legacy = "{\"v\":2,\"overrides\":{\"git-hard-reset\":false}}\n";
        for home in &homes {
            std::fs::create_dir(home.path().join(".nah")).unwrap();
            std::fs::write(home.path().join(".nah/built-ins.json"), legacy).unwrap();
            std::fs::write(
                home.path().join(".nah/rule-advice.json"),
                format!("{{\"v\":1,\"rules\":{{\"{}\":\"Own.\"}}}}", rule_ids()[1]),
            )
            .unwrap();
        }
        let managed = crate::managed_mode::test_fixture_directory();
        let install = crate::managed_mode::test_install(managed.path(), &[]);
        let switches = managed.path().join("built-ins.json");
        let rule = rule_ids()[0];
        std::fs::write(
            &switches,
            format!("{{\"v\":4,\"rules\":{{\"{rule}\":\"off\"}}}}\n"),
        )
        .unwrap();
        set_mode(&switches, 0o644);
        let advice = managed.path().join("rule-advice.json");
        std::fs::write(
            &advice,
            format!("{{\"v\":1,\"rules\":{{\"{rule}\":\"Managed.\"}}}}"),
        )
        .unwrap();
        set_mode(&advice, 0o644);
        let state =
            load_managed(host_platform(), &install, session.clone(), account.clone()).unwrap();
        assert_eq!(
            state.custom_advice,
            CustomRuleAdvice::of(&[(rule, "Managed.")])
        );
        set_mode(&advice, 0o666);
        let unsafe_advice =
            load_managed(host_platform(), &install, session.clone(), account.clone()).unwrap();
        assert_eq!(unsafe_advice.custom_advice, CustomRuleAdvice::default());
        assert!(
            unsafe_advice.warnings[0].contains("unsafe-rule-advice-ownership"),
            "{:?}",
            unsafe_advice.warnings
        );
        assert_eq!(
            state
                .ctx
                .guard_settings()
                .rules()
                .iter()
                .collect::<Vec<_>>(),
            [(&rule.to_owned(), &nah_proto::ctx::RuleSwitch::Off)]
        );
        assert!(state.nap.is_none() && state.import_reports.is_empty());
        assert_eq!(
            (state.ctx.home(), state.ctx.account_home()),
            (&session, &account)
        );
        for home in &homes {
            assert_eq!(
                std::fs::read_dir(home.path().join(".nah")).unwrap().count(),
                2,
                "the 1.x import ran"
            );
        }
        // A file an account other than the owner could have written, and an
        // unloadable one, fall back to shipped defaults.
        let defaults = |error| {
            let state =
                load_managed(host_platform(), &install, session.clone(), account.clone()).unwrap();
            assert!(state.ctx.guard_settings().rules().is_empty());
            assert_eq!(state.shipped_state_error, Some(error));
        };
        set_mode(&switches, 0o666);
        defaults(ShippedStateError::UnsafeOwnership);
        set_mode(&switches, 0o644);
        std::fs::write(&switches, "{").unwrap();
        defaults(ShippedStateError::InvalidState);

        // A managed nap naming this account pauses its rules, until the
        // account's own wake marker, under the account home, ends it.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let napped = rule_ids()
            .iter()
            .copied()
            .find(|rule| crate::catalog::on_by_default(rule))
            .unwrap();
        let nap = managed.path().join("nap.json");
        std::fs::write(
            &nap,
            format!(
                "{{\"v\":4,\"mode\":{{\"guards\":[\"{napped}\"]}},\"started_at_ns\":{},\"expires_at\":{},\"accounts\":[{}]}}\n",
                now * 1_000_000_000,
                now + 600,
                crate::managed_authority::real_uid()
            ),
        )
        .unwrap();
        set_mode(&nap, 0o644);
        let state =
            load_managed(host_platform(), &install, session.clone(), account.clone()).unwrap();
        assert!(state.nap.is_some(), "{:?}", state.warnings);
        assert!(!crate::catalog::is_on(state.ctx.guard_settings(), napped));
        crate::nap::write_wake_marker(&account, host_platform()).unwrap();
        let state =
            load_managed(host_platform(), &install, session.clone(), account.clone()).unwrap();
        assert!(state.nap.is_none());
        assert!(crate::catalog::is_on(state.ctx.guard_settings(), napped));
        // A nap another account could have written leaves Nah awake.
        std::fs::remove_file(account_marker(&account)).unwrap();
        set_mode(&nap, 0o666);
        let state = load_managed(host_platform(), &install, session, account).unwrap();
        assert!(state.nap.is_none());
        assert!(
            state
                .warnings
                .iter()
                .any(|warning| warning.contains("unsafe-nap-state-ownership")),
            "{:?}",
            state.warnings
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn account_marker(account: &AbsolutePath) -> std::path::PathBuf {
        std::path::Path::new(account.as_str()).join(".nah/woke-at")
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn set_mode(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn windows_home_prefers_userprofile_and_falls_back_to_home() {
        let selected = configured_home(Platform::Windows, |name| match name {
            "USERPROFILE" => Some(r"C:\Users\test".into()),
            "HOME" => Some(r"C:\fallback".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(selected, std::ffi::OsString::from(r"C:\Users\test"));

        let fallback = configured_home(Platform::Windows, |name| {
            (name == "HOME").then(|| r"C:\fallback".into())
        })
        .unwrap();
        assert_eq!(fallback, std::ffi::OsString::from(r"C:\fallback"));
    }
}
