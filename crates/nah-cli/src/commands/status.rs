//! `nah status`: whether Nah is awake for the calling account's hooks, read
//! the way the decision path reads it, for an operator or a tool that wraps
//! or sits beside nah's hook.

use nah_proto::nap_status::NapStatus;
use serde::Serialize;

use crate::live_state;
use crate::managed_mode::{MachineMode, machine_mode};
use crate::nap::{self, ActiveNap};

/// The machine contract `nah status --json` prints, which `docs/cli.md`
/// defines. Within a schema version fields and codes are only added.
#[derive(Serialize)]
struct StatusOutput {
    schema: &'static str,
    v: u32,
    /// As `nah --version` prints it.
    version: &'static str,
    /// `user`, `managed`, or `broken`: a managed install whose marker fails
    /// its checks, where every hook call blocks.
    mode: &'static str,
    /// `awake`, `napping`, or `unavailable`: the hooks cannot load their
    /// context either, so Nah is neither awake nor napping.
    state: &'static str,
    /// Set exactly while napping.
    nap: Option<NapStatus>,
    /// Why nap state was ignored, which leaves Nah awake, or could not be
    /// looked for.
    nap_error: Option<&'static str>,
}

/// What the calling account's hooks would find.
enum AccountStatus {
    Awake { ignored_nap: Option<nap::NapError> },
    Napping(ActiveNap),
    HomeUnavailable(String),
    BrokenInstall(String),
}

/// `nah status`'s output, ending in a newline, and whether the status could
/// be established. Reading never writes: an expired nap reads as none.
pub(crate) fn status(json: bool) -> (String, bool) {
    render_status(machine_mode().as_ref(), json)
}

fn render_status(mode: &MachineMode, json: bool) -> (String, bool) {
    let status = account_status(mode);
    let established = matches!(
        status,
        AccountStatus::Awake { .. } | AccountStatus::Napping(_)
    );
    let output = if json {
        let output = serde_json::to_string(&status_output(mode, &status));
        output.expect("status serializes") + "\n"
    } else {
        status_text(&status)
    };
    (output, established)
}

fn account_status(mode: &MachineMode) -> AccountStatus {
    // `nap::load` finds no nap on a broken install, whose hooks block every
    // call instead of running awake.
    if let MachineMode::Broken(error) = mode {
        return AccountStatus::BrokenInstall(error.to_string());
    }
    let platform = live_state::host_platform();
    // The hooks need both homes to load their context.
    let home = live_state::session_home(platform).and_then(|_| live_state::account_home(platform));
    match home.map(|home| nap::load(&home, platform)) {
        Ok(Ok(Some(active))) => AccountStatus::Napping(active),
        Ok(Ok(None)) => AccountStatus::Awake { ignored_nap: None },
        Ok(Err(error)) => AccountStatus::Awake {
            ignored_nap: Some(error),
        },
        Err(error) => AccountStatus::HomeUnavailable(error),
    }
}

fn status_output(mode: &MachineMode, status: &AccountStatus) -> StatusOutput {
    let (state, nap, nap_error) = match status {
        AccountStatus::Awake { ignored_nap } => {
            ("awake", None, ignored_nap.map(nap::NapError::code))
        }
        AccountStatus::Napping(active) => ("napping", Some(active.status()), None),
        AccountStatus::HomeUnavailable(_) => ("unavailable", None, Some("home-unavailable")),
        AccountStatus::BrokenInstall(_) => ("unavailable", None, Some("managed-install-broken")),
    };
    StatusOutput {
        schema: "nah/status/v1",
        v: 1,
        version: env!("NAH_VERSION"),
        mode: match mode {
            MachineMode::User => "user",
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            MachineMode::Managed(_) => "managed",
            MachineMode::Broken(_) => "broken",
        },
        state,
        nap,
        nap_error,
    }
}

fn status_text(status: &AccountStatus) -> String {
    match status {
        AccountStatus::Napping(active) => format!(
            "nah {} is napping, {} left\nrun `nah wake` to resume sooner\n",
            active.mode().scope(),
            remaining_text(active.remaining())
        ),
        AccountStatus::Awake { ignored_nap: None } => "nah is awake\n".to_owned(),
        AccountStatus::Awake {
            ignored_nap: Some(error),
        } => format!("nah is awake; nap state ignored: {error}\n"),
        AccountStatus::HomeUnavailable(error) => {
            format!("nah status is unavailable: {error}\n")
        }
        AccountStatus::BrokenInstall(error) => {
            format!("nah status is unavailable: the managed install is broken: {error}\n")
        }
    }
}

fn remaining_text(seconds: u64) -> String {
    match seconds / 60 {
        0 => format!("{seconds}s"),
        minutes => format!("{minutes}m {:02}s", seconds % 60),
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::managed_mode::{MANAGED_MARKER_FILE, ROOT_UID, detect_machine_mode};

    /// Every hook call blocks on a broken managed install, so a tool must
    /// not read its status as awake.
    #[test]
    fn a_broken_managed_install_never_reads_as_awake() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(MANAGED_MARKER_FILE), "not a marker").unwrap();
        let mode = detect_machine_mode(directory.path(), ROOT_UID);

        let (output, established) = render_status(&mode, true);
        assert!(!established);
        let output: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(output["mode"], "broken");
        assert_eq!(output["state"], "unavailable");
        assert_eq!(output["nap_error"], "managed-install-broken");
        assert!(!render_status(&mode, false).0.contains("awake"));
    }
}
