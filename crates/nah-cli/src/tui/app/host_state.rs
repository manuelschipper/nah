//! Host state the TUI reads and writes outside nah's own configuration
//! commands: the decision log, the nap and notes from the Nah 1.x import,
//! and on a managed machine the program the operator runs changes with.
//! These functions read or write state under the real home directory.

use super::NapStatus;
use crate::managed_mode::{MachineMode, machine_mode};
use crate::nap;
use crate::records::DecisionLogView;
use crate::{live_state, records};

/// Bounds the browsable window so huge decision logs stay responsive.
const LOG_LIMIT: usize = 200;

/// Reads the newest window of the live decision log. Browsing
/// can archive and rewrite a log holding an invalid record; see
/// `records::recent_decisions` for that recovery contract.
pub(super) fn recent_log() -> Result<DecisionLogView, String> {
    let platform = live_state::host_platform();
    let home = live_state::account_home(platform)?;
    records::recent_decisions(&home, platform, LOG_LIMIT).map_err(|error| error.to_string())
}

/// Reads the same global nap state the decision path enforces, so an expired
/// or absent nap reads as none without a write, and says whether the nap
/// file holds a nap another Nah version wrote.
pub(super) fn nap_status() -> (Option<NapStatus>, bool) {
    let platform = live_state::host_platform();
    let Ok(home) = live_state::account_home(platform) else {
        return (None, false);
    };
    match nap::load(&home, platform) {
        Ok(nap) => (nap.map(NapStatus::of), false),
        Err(error) => (None, error == nap::NapError::UnsupportedVersion),
    }
}

/// The mutation behind `nah wake`; it only ever restores enforcement. On a
/// managed machine it writes this account's wake marker, which ends the nap
/// for this account's hooks: the TUI never writes authority state there.
pub(super) fn wake_nap() -> Result<(), String> {
    let platform = live_state::host_platform();
    let home = live_state::account_home(platform)?;
    let result = match machine_mode() {
        MachineMode::User => nap::wake(&home, platform).map(|_| ()),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        MachineMode::Managed(_) => nap::write_wake_marker(&home, platform),
        MachineMode::Broken(error) => return Err(error.to_string()),
    };
    result.map_err(|error| error.to_string())
}

/// On a managed machine, the managed program's real path, which every
/// command the TUI shows the operator for a change names under `sudo`, or
/// why this program cannot be the managed one. `None` on a user install.
pub(super) fn operator_program(mode: &MachineMode) -> Option<Result<std::path::PathBuf, String>> {
    match mode {
        MachineMode::User => None,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        MachineMode::Managed(install) => Some(crate::managed_authority::operator_program(install)),
        MachineMode::Broken(error) => Some(Err(error.to_string())),
    }
}

/// Size of the live decision log, used to notice appended decisions.
pub(super) fn log_size() -> Option<u64> {
    let platform = live_state::host_platform();
    let home = live_state::account_home(platform).ok()?;
    records::decision_log_size(&home, platform)
}

/// Says that the nah 1.x import could not carry some choices exactly.
/// `nah guards` prints each one, so this only counts them.
/// The TUI line naming the nah 1.x custom guards that no longer run.
pub(super) fn stopped_custom_guards() -> Option<String> {
    let platform = live_state::host_platform();
    let home = live_state::account_home(platform).ok()?;
    crate::legacy_custom_guards::StoppedCustomGuards::find(&home, platform)
        .map(|stopped| stopped.banner())
}

pub(super) fn import_notice() -> Option<String> {
    // A managed machine converts no nah 1.x configuration.
    if !machine_mode().is_user() {
        return None;
    }
    let platform = live_state::host_platform();
    let home = live_state::account_home(platform).ok()?;
    let notices =
        crate::shipped_state::import_notices(&crate::shipped_state::state_path(&home, platform))
            .ok()??;
    let count = notices.lines().filter(|line| !line.is_empty()).count();
    (count > 0).then(|| {
        format!(
            "the nah 1.x import could not carry {count} choice(s) exactly; `nah guards` lists them"
        )
    })
}
