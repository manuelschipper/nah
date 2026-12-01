use super::GIT_STATE_OUTPUT_MAX_BYTES;
use super::git_subprocess::RepositoryGit;
use crate::roots::GitWait;
use nah_proto::observation::ObservationFailure;
use std::path::Path;

/// `filter_drivers_disabled` for a caller outside observation, which waits
/// at most `timeout` for Git.
pub fn git_filter_drivers_disabled(
    git: &Path,
    directory: &str,
    timeout: std::time::Duration,
) -> Result<Vec<String>, ObservationFailure> {
    filter_drivers_disabled(
        &RepositoryGit::ordinary(git),
        directory,
        GitWait::per_spawn(timeout),
    )
}

/// The `-c` options that disable every filter driver the configuration of
/// the repository Git finds from `directory` names, so a command that reads
/// tracked files' contents starts none of them. A driver Git cannot be told
/// about on its command line, one whose name holds `=`, is a failure.
pub(crate) fn filter_drivers_disabled(
    git: &RepositoryGit<'_>,
    directory: &str,
    wait: GitWait,
) -> Result<Vec<String>, ObservationFailure> {
    filter_driver_options(git.run(
        directory,
        &["config", "-z", "--name-only", "--get-regexp", r"^filter\."],
        GIT_STATE_OUTPUT_MAX_BYTES,
        wait,
        &[],
    )?)
}

/// Disable every driver in a filename-only query of the selected repository.
pub(crate) fn filter_driver_options(
    output: (Option<i32>, Vec<u8>),
) -> Result<Vec<String>, ObservationFailure> {
    let names = match output {
        (Some(0), names) => String::from_utf8(names).map_err(|_| ObservationFailure::NonUnicode)?,
        (Some(1), _) => return Ok(Vec::new()),
        _ => return Err(ObservationFailure::Unavailable),
    };
    // A key is `filter.<driver>.<setting>`; the driver name may hold dots.
    let drivers = names
        .split_terminator('\0')
        .filter_map(|name| name.strip_prefix("filter.")?.rsplit_once('.'))
        .map(|(driver, _)| driver)
        .collect::<std::collections::BTreeSet<_>>();
    if drivers.iter().any(|driver| driver.contains('=')) {
        return Err(ObservationFailure::Unavailable);
    }
    // An empty command is no filter. A driver the configuration marks
    // required then fails the command, which answers nothing.
    Ok(drivers
        .into_iter()
        .flat_map(|driver| {
            ["clean", "smudge", "process"].map(|setting| format!("filter.{driver}.{setting}="))
        })
        .flat_map(|option| ["-c".to_owned(), option])
        .collect())
}
