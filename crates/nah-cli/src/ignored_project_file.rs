//! Nah is a per-user tool: no file in a repository changes what it enforces.
//! Earlier releases read a project's `.nah/project.toml` to turn on rules
//! there, so Nah says once per project file that it does not affect enforcement,
//! naming the rules that replaced its enabled guards: in the
//! first hook reply that shows the user a notice (`hook_adapter::once_report`)
//! or the first `nah hook <runtime> status`, whichever meets the file first.
//! A live decision only finds the file ([`find`]); a decision no reply
//! delivers, such as `nah test`'s, tells nothing and records nothing.
//!
//! Each told file is one empty file under `~/.nah/ignored-projects/`, named
//! by the SHA-256 of the project file's path bytes. Creating it is the
//! claim: `create_new` succeeds for exactly one of any processes racing on
//! the first meeting, and none of them waits on a lock.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nah_proto::ctx::{AbsolutePath, Platform, SchemaVersion};
use nah_proto::observation::{
    Observation, ObservationQuery, ObservationRequest, ObservationValue, Observed, RootKind,
};
use sha2::{Digest, Sha256};

use crate::live_state;
use crate::private_files::restrict_file_to_owner;
use crate::state_protection::nah_state_file_path;

/// How long a reply waits for the claim and notice read on `nah_observe`'s
/// bounded threads. A directory or file that does not answer costs the reply
/// no more than this.
pub(crate) const CLAIM_WAIT: Duration = Duration::from_millis(250);

/// The project file of the project `observation` found, looked for on
/// `nah_observe`'s bounded threads and abandoned at `deadline`.
pub(crate) fn find(observation: &Observation, deadline: Instant) -> Option<PathBuf> {
    let root = project_root(observation)?;
    nah_observe::observe_within_deadline(deadline, move || {
        nah_observe::ignored_project_file(&root)
    })?
}

/// The notice for `file`, if this call is the first to claim it.
pub(crate) fn claim_notice(file: &Path) -> Option<String> {
    let platform = live_state::host_platform();
    let home = live_state::account_home(platform).ok()?;
    let told = nah_state_file_path(&home, platform, "ignored-projects");
    let marker = told.join(format!(
        "{:x}",
        Sha256::digest(file.as_os_str().as_encoded_bytes())
    ));
    let deadline = Instant::now() + CLAIM_WAIT;
    let claimed = nah_observe::observe_within_deadline(deadline, move || claim(&marker))?;
    claimed.then(|| {
        let path = file.to_owned();
        let bytes = nah_observe::observe_within_deadline(deadline, move || {
            nah_observe::read_ignored_project_file(&path)
        })
        .flatten();
        let mut notice = format!(
            "{} is not read for enforcement: nah 2.0 has no per-project rules.",
            file.display()
        );
        let Some(names) = bytes.as_deref().and_then(legacy_enabled_guards) else {
            notice.push_str(" Its 1.x enable-guards declaration is unreadable or malformed.");
            return notice;
        };
        let mut rules = BTreeSet::new();
        let mut unmatched = BTreeSet::new();
        for name in names {
            let replacements = crate::catalog::rules_replacing(&name);
            if replacements.is_empty() {
                unmatched.insert(name);
            } else {
                rules.extend(replacements);
            }
        }
        if !rules.is_empty() {
            let hint = crate::operator_hint::operator_hint();
            let commands = rules
                .into_iter()
                .map(|rule| format!("`{}`", hint.command(&["rule", "on", rule])))
                .collect::<Vec<_>>();
            notice.push_str(&format!(" To enable its rules: {}.", commands.join(", ")));
        }
        if !unmatched.is_empty() {
            let names = unmatched
                .into_iter()
                .map(|name| format!("{name:?}"))
                .collect::<Vec<_>>();
            notice.push_str(&format!(" No 2.0 counterpart: {}.", names.join(", ")));
        }
        notice
    })
}

/// Mirrors the 1.x all-or-nothing declaration grammar: malformed files
/// enabled no project guards, so they must not produce migration commands.
fn legacy_enabled_guards(bytes: &[u8]) -> Option<BTreeSet<String>> {
    let table = std::str::from_utf8(bytes)
        .ok()?
        .parse::<toml::Table>()
        .ok()?;
    if table.len() != 1 {
        return None;
    }
    let mut names = BTreeSet::new();
    for value in table.get("enable-guards")?.as_array()? {
        let name = value.as_str()?;
        if name.is_empty() || !names.insert(name.to_owned()) {
            return None;
        }
    }
    Some(names)
}

/// The notice for the project file of the project `directory` is in, as a
/// call made there finds that project, if this is the first to claim it.
pub(crate) fn status_notice(directory: &Path, platform: Platform) -> Option<String> {
    let cwd = std::fs::canonicalize(directory).ok()?;
    let cwd = cwd.to_str()?;
    let cwd = if platform == Platform::Windows {
        nah_observe::normalize_windows_observed_path(cwd)
    } else {
        cwd.to_owned()
    };
    let request = ObservationRequest::new(
        SchemaVersion::V1,
        "ignored-project-file",
        vec![
            ObservationQuery::Cwd {
                key: "cwd".into(),
                requested: AbsolutePath::new(platform, cwd).ok()?,
            },
            ObservationQuery::Roots {
                key: "roots".into(),
                cwd_key: "cwd".into(),
            },
        ],
    )
    .ok()?;
    let observation = nah_observe::fulfill_observation_request(&request).ok()?;
    let file = nah_observe::ignored_project_file(&project_root(&observation)?)?;
    claim_notice(&file)
}

fn project_root(observation: &Observation) -> Option<PathBuf> {
    observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            ObservationValue::Roots {
                observed: Observed::Ok { value },
            } => value
                .iter()
                .find(|root| root.kind() == RootKind::Project)
                .map(|root| PathBuf::from(root.path().as_str())),
            _ => None,
        })
}

/// Whether this call created `marker`. A marker that cannot be written for
/// another reason still tells, since telling twice is better than never.
pub(crate) fn claim(marker: &Path) -> bool {
    if let Some(parent) = marker.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(marker) {
        Ok(file) => {
            let _ = restrict_file_to_owner(&file);
            true
        }
        Err(error) => error.kind() != std::io::ErrorKind::AlreadyExists,
    }
}
