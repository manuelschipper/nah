//! A managed machine's nap: `nap.json` in the managed directory, written by
//! root alone through [`ManagedRoot`], so it carries no MAC and no key. It
//! names the uids of the agent accounts it pauses; a hook pauses only when
//! its own uid is named. An account ends a nap for itself with its wake
//! marker, `<account home>/.nah/woke-at`, which only ever ends one. The
//! nap's start and the marker are in Unix nanoseconds, so a nap the operator
//! starts in the same second as an account's wake still runs for it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use nah_proto::ctx::{AbsolutePath, Platform};
use serde::{Deserialize, Serialize};

use super::{
    ActiveNap, DURATION_SECONDS, NapError, NapMode, reject_symlink, remove_nap, save,
    stored_version, timed, unix_seconds, with_lock,
};
use crate::managed_authority::{ManagedRoot, real_uid};
use crate::managed_mode::ManagedInstall;
use crate::private_files::{StateFileReaders, restrict_file_to_owner, sync_parent_directory};
use crate::state_protection::nah_state_file_path;

/// The managed nap's version. A user install's nap is version 3, so neither
/// reads the other's, and an older program ignores this one, staying awake.
const MANAGED_VERSION: u32 = 4;
/// The wake marker in an account's `.nah`: the time, in Unix nanoseconds,
/// that account last ran `nah wake` on a managed machine.
const WAKE_MARKER_FILE: &str = "woke-at";

/// A managed machine's nap: no MAC, and the uids of the accounts it pauses.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredManagedNap {
    v: u32,
    mode: NapMode,
    /// Unix nanoseconds, compared with an account's wake marker.
    started_at_ns: u64,
    /// Unix seconds.
    expires_at: u64,
    /// Sorted and unique.
    accounts: Vec<u32>,
}

/// The managed nap in `install`'s directory as it applies to the calling
/// account, whose wake marker is under its account home `home`.
pub(crate) fn load_managed(
    install: &ManagedInstall,
    home: &AbsolutePath,
    platform: Platform,
) -> Result<Option<ActiveNap>, NapError> {
    let path = install.nap_path().map_err(|_| NapError::UnsafeOwnership)?;
    load_managed_at(
        &path,
        real_uid(),
        &wake_marker_path(home, platform),
        unix_seconds(),
    )
}

/// The managed nap's expiry (Unix seconds) for a start time in Unix
/// nanoseconds, or `None` on overflow.
pub(crate) fn managed_nap_expires_at(started_at_ns: u64) -> Option<u64> {
    (started_at_ns / NANOS_PER_SECOND).checked_add(DURATION_SECONDS)
}

/// Whether a stored managed nap applies at `now` (Unix seconds) to an account
/// whose presence in `accounts` is `account_named` and whose wake marker is
/// `woke_at_ns`.
pub(crate) fn managed_nap_applies(
    mode: NapMode,
    started_at_ns: u64,
    expires_at: u64,
    account_named: bool,
    woke_at_ns: Option<u64>,
    now: u64,
) -> Result<Option<ActiveNap>, NapError> {
    let started_at = started_at_ns / NANOS_PER_SECOND;
    let Some(active) = timed(mode, started_at, expires_at, now)? else {
        return Ok(None);
    };
    if !account_named {
        return Ok(None);
    }
    // A nap that started at or before the account's last wake is over for
    // it.
    if woke_at_ns.is_some_and(|woke_at_ns| started_at_ns <= woke_at_ns) {
        return Ok(None);
    }
    Ok(Some(active))
}

/// The managed nap at `path` as it applies at `now` to the account `uid`,
/// whose wake marker is `marker`: none unless the nap names `uid` and
/// started after the marker's time.
fn load_managed_at(
    path: &Path,
    uid: u32,
    marker: &Path,
    now: u64,
) -> Result<Option<ActiveNap>, NapError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(NapError::Io),
    };
    if stored_version(&bytes) != Some(u64::from(MANAGED_VERSION)) {
        return Err(NapError::UnsupportedVersion);
    }
    let stored: StoredManagedNap =
        serde_json::from_slice(&bytes).map_err(|_| NapError::InvalidState)?;
    let started_at = stored.started_at_ns / NANOS_PER_SECOND;
    let Some(active) = timed(stored.mode.clone(), started_at, stored.expires_at, now)? else {
        return Ok(None);
    };
    if !stored.accounts.contains(&uid) {
        return Ok(None);
    }
    let woke_at_ns = read_wake_marker(marker)?;
    drop(active);
    managed_nap_applies(
        stored.mode,
        stored.started_at_ns,
        stored.expires_at,
        true,
        woke_at_ns,
        now,
    )
}

/// Starts the managed nap for the agent accounts `accounts` (uids), as root,
/// and says whether it replaced a nap another Nah version wrote.
pub(crate) fn start_managed(
    root: &ManagedRoot,
    mode: NapMode,
    accounts: Vec<u32>,
) -> Result<(ActiveNap, bool), NapError> {
    let path = root
        .install()
        .nap_path()
        .map_err(|_| NapError::UnsafeOwnership)?;
    start_managed_at(&path, mode, accounts, unix_nanos())
}

/// Writes the managed nap at `path` under `nap.lock`, readable by every
/// account's hook. A nap in any other version is one another Nah version
/// wrote.
fn start_managed_at(
    path: &Path,
    mode: NapMode,
    mut accounts: Vec<u32>,
    now_ns: u64,
) -> Result<(ActiveNap, bool), NapError> {
    let expires_at = managed_nap_expires_at(now_ns).ok_or(NapError::InvalidState)?;
    accounts.sort_unstable();
    accounts.dedup();
    let stored = StoredManagedNap {
        v: MANAGED_VERSION,
        mode: mode.clone(),
        started_at_ns: now_ns,
        expires_at,
        accounts,
    };
    let replaced_other_version = with_lock(path, None, || {
        let replaced_other_version = holds_other_version(path);
        save(path, &stored, StateFileReaders::Everyone)?;
        Ok(replaced_other_version)
    })?;
    Ok((ActiveNap { mode, expires_at }, replaced_other_version))
}

/// Ends the managed nap for every account, as root, and says whether the
/// nap it removed was written by another Nah version.
pub(crate) fn wake_managed(root: &ManagedRoot) -> Result<bool, NapError> {
    let path = root
        .install()
        .nap_path()
        .map_err(|_| NapError::UnsafeOwnership)?;
    with_lock(&path, None, || {
        let other_version = holds_other_version(&path);
        remove_nap(&path)?;
        Ok(other_version)
    })
}

/// Whether the managed nap file at `path` holds another version; the caller
/// holds the lock.
fn holds_other_version(path: &Path) -> bool {
    std::fs::read(path)
        .is_ok_and(|bytes| stored_version(&bytes).is_some_and(|v| v != u64::from(MANAGED_VERSION)))
}

/// Ends any managed nap for the calling account alone: writes its wake
/// marker under its account home `home`, private to it. The marker can only
/// end a nap, so the account needs no root to write it.
pub(crate) fn write_wake_marker(home: &AbsolutePath, platform: Platform) -> Result<(), NapError> {
    write_wake_marker_at(&wake_marker_path(home, platform), unix_nanos())
}

pub(crate) const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// Now, in Unix nanoseconds; a `u64` holds them until the year 2554.
fn unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn wake_marker_path(home: &AbsolutePath, platform: Platform) -> PathBuf {
    nah_state_file_path(home, platform, WAKE_MARKER_FILE)
}

/// Writes the marker atomically, as Nah writes every state file.
fn write_wake_marker_at(path: &Path, now_ns: u64) -> Result<(), NapError> {
    let parent = path.parent().ok_or(NapError::InvalidPath)?;
    std::fs::create_dir_all(parent).map_err(|_| NapError::Io)?;
    reject_symlink(path)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|_| NapError::Io)?;
    restrict_file_to_owner(temporary.as_file()).map_err(|_| NapError::Io)?;
    writeln!(temporary, "{now_ns}").map_err(|_| NapError::Io)?;
    temporary.as_file().sync_all().map_err(|_| NapError::Io)?;
    temporary.persist(path).map_err(|_| NapError::Io)?;
    sync_parent_directory(parent).map_err(|_| NapError::Io)
}

/// The time the wake marker at `path` holds; none without one. A marker that
/// is a link or does not hold one time fails the read, which leaves the
/// account awake.
fn read_wake_marker(path: &Path) -> Result<Option<u64>, NapError> {
    reject_symlink(path)?;
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(NapError::Io),
    };
    contents
        .strip_suffix('\n')
        .filter(|time| !time.is_empty() && time.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|time| time.parse().ok())
        .map(Some)
        .ok_or(NapError::InvalidState)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const AGENT: u32 = 502;
    const OTHER_AGENT: u32 = 503;

    /// Unix second `seconds`, in nanoseconds.
    const fn at(seconds: u64) -> u64 {
        seconds * NANOS_PER_SECOND
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// A managed nap pauses only the accounts it names, until it expires,
    /// and an account's wake marker ends, for that account alone, every nap
    /// that started at or before it.
    #[test]
    fn managed_nap_pauses_named_accounts_until_their_wake_marker() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("nap.json");
        let marker = temp.path().join("agent-home/.nah/woke-at");
        let other_marker = temp.path().join("other-home/.nah/woke-at");
        let guards = NapMode::Guards(vec!["work".into()]);

        assert_eq!(load_managed_at(&path, AGENT, &marker, 100), Ok(None));
        let (active, replaced) = start_managed_at(
            &path,
            guards.clone(),
            vec![OTHER_AGENT, AGENT, AGENT],
            at(100),
        )
        .unwrap();
        assert!(!replaced);
        assert_eq!(active.expires_at(), 700);
        // Root-owned in production: every account's hook reads the nap,
        // the lock stays with its writer, and no key exists.
        assert_eq!(mode(&path), 0o644);
        assert_eq!(mode(&path.with_extension("lock")), 0o600);
        assert!(!path.with_extension("key").exists());

        assert_eq!(
            load_managed_at(&path, AGENT, &marker, 699),
            Ok(Some(active.clone()))
        );
        assert_eq!(load_managed_at(&path, AGENT, &marker, 700), Ok(None));
        // An account the nap does not name stays awake.
        assert_eq!(load_managed_at(&path, 504, &marker, 101), Ok(None));

        // A marker from before the nap leaves it running; one at or after
        // its start ends it for that account only.
        write_wake_marker_at(&marker, at(99)).unwrap();
        assert_eq!(
            load_managed_at(&path, AGENT, &marker, 101),
            Ok(Some(active.clone()))
        );
        write_wake_marker_at(&marker, at(100)).unwrap();
        assert_eq!(mode(&marker), 0o600);
        assert_eq!(load_managed_at(&path, AGENT, &marker, 101), Ok(None));
        assert_eq!(
            load_managed_at(&path, OTHER_AGENT, &other_marker, 101),
            Ok(Some(active))
        );
        // A later nap is not ended by the earlier marker, even one started
        // in the same second.
        write_wake_marker_at(&marker, at(150)).unwrap();
        start_managed_at(&path, NapMode::All, vec![AGENT], at(150) + 1).unwrap();
        assert_eq!(
            load_managed_at(&path, AGENT, &marker, 151)
                .unwrap()
                .map(|nap| nap.mode().clone()),
            Some(NapMode::All)
        );

        // Root's wake removes the nap for every account.
        let wake = |path: &Path| {
            with_lock(path, None, || {
                let other_version = holds_other_version(path);
                remove_nap(path)?;
                Ok(other_version)
            })
        };
        assert_eq!(wake(&path), Ok(false));
        assert_eq!(
            load_managed_at(&path, OTHER_AGENT, &other_marker, 151),
            Ok(None)
        );
    }

    /// Anything but a valid managed nap and a valid marker fails awake: a
    /// user install's nap, a nap from another version, a tampered timing,
    /// and a marker that is a link or holds no time.
    #[test]
    fn invalid_managed_state_fails_awake() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("nap.json");
        let marker = temp.path().join("woke-at");
        start_managed_at(&path, NapMode::All, vec![AGENT], at(100)).unwrap();
        let valid = std::fs::read_to_string(&path).unwrap();

        for (bytes, error) in [
            (
                valid.replace("\"v\":4", "\"v\":3"),
                NapError::UnsupportedVersion,
            ),
            (
                valid.replace("\"v\":4", "\"v\":5"),
                NapError::UnsupportedVersion,
            ),
            (valid.replace("700", "701"), NapError::InvalidState),
            (
                valid.replace("\"accounts\"", "\"mac\":[],\"accounts\""),
                NapError::InvalidState,
            ),
        ] {
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(
                load_managed_at(&path, AGENT, &marker, 101),
                Err(error),
                "{bytes}"
            );
        }
        // Another version's nap is replaced, and said so.
        std::fs::write(&path, valid.replace("\"v\":4", "\"v\":3")).unwrap();
        assert_eq!(
            start_managed_at(&path, NapMode::All, vec![AGENT], at(100))
                .map(|(_, replaced)| replaced),
            Ok(true)
        );

        for contents in ["", "100", "1 00\n", "-1\n", "x\n"] {
            std::fs::write(&marker, contents).unwrap();
            assert_eq!(
                load_managed_at(&path, AGENT, &marker, 101),
                Err(NapError::InvalidState),
                "{contents:?}"
            );
        }
        std::fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink(temp.path().join("elsewhere"), &marker).unwrap();
        assert_eq!(
            load_managed_at(&path, AGENT, &marker, 101),
            Err(NapError::Symlink)
        );
        assert_eq!(
            write_wake_marker_at(&marker, at(101)),
            Err(NapError::Symlink)
        );
    }
}
