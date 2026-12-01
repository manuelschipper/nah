use super::GIT_STATE_OUTPUT_MAX_BYTES;
use super::git_subprocess::RepositoryGit;
use crate::roots::GitWait;
use nah_proto::observation::ObservationFailure;

/// Checkout switch targets resolve to a commit or, with `checkout.guess`
/// on, match a remote-tracking branch. Git still decides whether a guessed
/// branch is ambiguous at checkout time.
pub(super) fn switch_targets(
    git: &RepositoryGit<'_>,
    directory: &str,
    revisions: &[String],
    wait: GitWait,
) -> Result<Vec<String>, ObservationFailure> {
    let mut targets = Vec::new();
    let mut guesses = None;
    for name in revisions.iter().filter(|name| !name.starts_with('-')) {
        let commit = format!("{name}^{{commit}}");
        if let (Some(0), _) = git.run(
            directory,
            &["rev-parse", "--verify", "--quiet", &commit],
            GIT_STATE_OUTPUT_MAX_BYTES,
            wait,
            &[],
        )? {
            targets.push(name.clone());
            continue;
        }
        let guesses = match guesses {
            Some(guesses) => guesses,
            None => {
                let (code, value) = git.run(
                    directory,
                    &["config", "--type=bool", "--get", "checkout.guess"],
                    GIT_STATE_OUTPUT_MAX_BYTES,
                    wait,
                    &[],
                )?;
                *guesses.insert(!(code == Some(0) && value.trim_ascii() == b"false"))
            }
        };
        if !guesses {
            continue;
        }
        let (true, listed) = git.output(
            directory,
            &[
                "for-each-ref",
                "--count=1",
                "--format=%(refname)",
                &format!("refs/remotes/*/{name}"),
            ],
            GIT_STATE_OUTPUT_MAX_BYTES,
            wait,
        )?
        else {
            return Err(ObservationFailure::Unavailable);
        };
        if !listed.is_empty() {
            targets.push(name.clone());
        }
    }
    Ok(targets)
}
