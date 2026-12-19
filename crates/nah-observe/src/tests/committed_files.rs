use super::support::{canonical, git_command, init_repo, run};
use crate::TEST_GIT_TIMEOUT;
use crate::committed_files::committed_staged_files;
use crate::git_read::observe_git_read;
use crate::roots::GitWait;
use nah_proto::observation::{
    GitReadKind, GitReadRepository, GitReadSelection, ObservationFact, ObservationQuery,
    ObservationValue, Observed,
};
use std::fs;
use std::path::Path;

/// Only a file `HEAD` holds counts as committed: an intent-to-add entry and
/// a file staged but never committed are in the index with no commit
/// behind them, and staging them puts a new file in the repository. A
/// selection asked from a subdirectory names files from the top of the
/// work tree. Of the committed files, a working copy or an index entry is
/// credential free only when it adds no credential to the `HEAD` blob, each
/// judged on its own: a credential staged and then edited out of the
/// working copy stays in the index, which a stash saves.
#[test]
fn committed_files_are_those_head_holds() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    init_repo(&repo);
    let git = |args: &[&str]| run(git_command().current_dir(&repo).args(args));
    fs::create_dir(repo.join("sub")).unwrap();
    for file in [".env", "sub/.env"] {
        fs::write(repo.join(file), "PORT=3000\n").unwrap();
    }
    git(&["add", ".env", "sub/.env"]);
    git(&["commit", "-qm", "defaults"]);
    for file in [
        ".env",
        "sub/.env",
        ".env.local",
        ".env.production",
        ".env.test",
    ] {
        fs::write(repo.join(file), "PORT=3001\n").unwrap();
    }
    fs::write(
        repo.join("sub/.env"),
        "PORT=3001\nOPENAI_API_KEY=sk-fixture-value\n",
    )
    .unwrap();
    fs::write(repo.join(".env"), "PORT=3001\nGITHUB_TOKEN=ghp_fixture\n").unwrap();
    git(&["add", ".env"]);
    fs::write(repo.join(".env"), "PORT=3001\n").unwrap();
    git(&["add", "-N", ".env.local"]);
    git(&["add", ".env.production"]);
    fs::write(repo.join(".env.production"), "PORT=3002\n").unwrap();
    let wait = || GitWait::per_spawn(TEST_GIT_TIMEOUT);
    let mut facts = [canonical(&repo), canonical(&repo.join("sub"))]
        .into_iter()
        .enumerate()
        .map(|(index, requested)| {
            let selection = GitReadSelection {
                repository: Default::default(),
                kind: GitReadKind::Addable,
                revisions: vec![],
                revision_options: vec![],
                pathspecs: vec![],
                pathspec_options: vec![],
                changes: vec![],
                intents: vec![],
                user_configuration_changed: false,
            };
            let observed = observe_git_read(&requested, &selection, Path::new("git"), wait());
            assert!(
                matches!(&observed, Observed::Ok { value } if value.len() == 5),
                "{observed:?}"
            );
            ObservationFact::new(
                ObservationQuery::GitRead {
                    key: format!("read-{index}"),
                    requested,
                    selection,
                    cwd_key: "cwd".into(),
                },
                ObservationValue::GitRead { observed },
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let committed = committed_staged_files(&facts, Path::new("git"), wait);
    let names = |paths: &std::collections::BTreeSet<nah_proto::ctx::AbsolutePath>| {
        paths
            .iter()
            .map(|path| path.as_str().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(&committed.paths),
        [".env", "sub/.env"].map(|file| format!("{}/{file}", canonical(&repo))),
    );
    assert_eq!(
        names(&committed.worktree_credential_free),
        [format!("{}/.env", canonical(&repo))],
    );
    assert_eq!(
        names(&committed.index_credential_free),
        [format!("{}/sub/.env", canonical(&repo))],
    );
    // A second selection of the same files through different metadata must
    // not borrow the first repository's HEAD as its committed-files proof.
    let other = temp.path().join("other");
    init_repo(&other);
    let requested = canonical(&repo);
    let selection = GitReadSelection {
        repository: GitReadRepository {
            git_dir: Some(canonical(&other.join(".git"))),
            work_tree: Some(requested.clone()),
            ..Default::default()
        },
        kind: GitReadKind::Addable,
        revisions: vec![],
        revision_options: vec![],
        pathspecs: vec![],
        pathspec_options: vec![],
        changes: vec![],
        intents: vec![],
        user_configuration_changed: false,
    };
    let observed = observe_git_read(&requested, &selection, Path::new("git"), wait());
    assert!(
        matches!(&observed, Observed::Ok { value } if value.iter().any(|path| path.as_str() == canonical(&repo.join(".env"))))
    );
    facts.push(
        ObservationFact::new(
            ObservationQuery::GitRead {
                key: "other-repository".into(),
                requested,
                selection,
                cwd_key: "cwd".into(),
            },
            ObservationValue::GitRead { observed },
        )
        .unwrap(),
    );
    let committed = committed_staged_files(&facts, Path::new("git"), wait);
    assert!(
        committed.paths.is_empty()
            && committed.worktree_credential_free.is_empty()
            && committed.index_credential_free.is_empty()
    );
}
