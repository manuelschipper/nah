use super::support::{canonical, git_command, init_repo, request, run, value};
#[cfg(unix)]
use crate::roots::{GitWait, config_keeps_work_tree, plain_directory_repository};
#[cfg(unix)]
use crate::{DecisionObservation, fulfill_with_git};
use crate::{fulfill_observation_request, fulfill_with_git_timeout};
use nah_proto::observation::{ObservationFailure, ObservationValue, Observed, RootKind};
use std::fs;
use std::path::Path;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

const UNHURRIED_GIT_TIMEOUT: Duration = Duration::from_secs(60);

#[test]
fn ordinary_non_repository_has_a_successful_empty_root_set() {
    let temp = tempfile::tempdir().expect("tempdir");
    let observation = fulfill_observation_request(&request(temp.path(), &[])).expect("observation");
    assert!(matches!(
        value(&observation, "roots"),
        ObservationValue::Roots {
            observed: Observed::Ok { value }
        } if value.is_empty()
    ));
}

#[test]
fn linked_worktree_reports_distinct_project_and_main_roots() {
    let temp = tempfile::tempdir().expect("tempdir");
    let main = temp.path().join("main");
    let worktree = temp.path().join("linked");
    init_repo(&main);
    run(git_command()
        .args([
            "worktree",
            "add",
            "-qb",
            "linked",
            worktree.to_str().unwrap(),
        ])
        .current_dir(&main));

    let observation = fulfill_with_git_timeout(&request(&worktree, &[]), UNHURRIED_GIT_TIMEOUT)
        .expect("observation");
    let ObservationValue::Roots {
        observed: Observed::Ok { value: roots },
    } = value(&observation, "roots")
    else {
        panic!("expected roots");
    };

    assert_eq!(roots.len(), 2);
    assert!(roots.iter().any(|root| {
        root.kind() == RootKind::Project && root.path().as_str() == canonical(&worktree)
    }));
    assert!(roots.iter().any(|root| {
        root.kind() == RootKind::WorktreeMain && root.path().as_str() == canonical(&main)
    }));
}

#[test]
fn linked_worktree_requires_a_matching_gitdir_back_pointer() {
    let temp = tempfile::tempdir().expect("tempdir");
    let main = temp.path().join("main");
    let worktree = temp.path().join("linked");
    init_repo(&main);
    run(git_command()
        .args([
            "worktree",
            "add",
            "-qb",
            "linked",
            worktree.to_str().unwrap(),
        ])
        .current_dir(&main));

    let pointer = fs::read_to_string(worktree.join(".git")).expect("gitdir pointer");
    let gitdir = pointer
        .trim()
        .strip_prefix("gitdir:")
        .expect("gitdir prefix")
        .trim();
    fs::write(
        Path::new(gitdir).join("gitdir"),
        main.join(".git").to_string_lossy().as_bytes(),
    )
    .expect("tamper backlink");

    let observation = fulfill_with_git_timeout(&request(&worktree, &[]), UNHURRIED_GIT_TIMEOUT)
        .expect("observation");
    assert!(matches!(
        value(&observation, "roots"),
        ObservationValue::Roots {
            observed: Observed::Error {
                error: ObservationFailure::InvalidPath
            }
        }
    ));
}

#[test]
fn configured_worktree_cannot_expand_the_project_root() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    let outside = temp.path().join("outside");
    init_repo(&repo);
    fs::create_dir(&outside).expect("outside");
    run(git_command()
        .args(["config", "core.worktree", outside.to_str().unwrap()])
        .current_dir(&repo));

    let observation =
        fulfill_with_git_timeout(&request(&repo, &[]), UNHURRIED_GIT_TIMEOUT).expect("observation");
    assert!(matches!(
        value(&observation, "roots"),
        ObservationValue::Roots {
            observed: Observed::Error {
                error: ObservationFailure::InvalidPath
            }
        }
    ));
}

/// A `.git` directory Git would take becomes a root without Git. A `.git`
/// file still needs Git, and fails closed when Git is missing, stalls, or
/// answers with a relative top level.
#[cfg(unix)]
#[test]
fn directory_repository_needs_no_git_and_gitfile_fails_closed_without_it() {
    use super::support::write_test_executable;

    let temp = tempfile::tempdir().expect("tempdir");
    let main = temp.path().join("main");
    let worktree = temp.path().join("linked");
    init_repo(&main);
    run(git_command()
        .args([
            "worktree",
            "add",
            "-qb",
            "linked",
            worktree.to_str().unwrap(),
        ])
        .current_dir(&main));
    let missing_git = temp.path().join("does-not-exist");

    let plain = fulfill_with_git(
        &request(&main, &[]),
        &missing_git,
        Duration::from_millis(50),
    )
    .expect("directory repository observation");
    let ObservationValue::Roots {
        observed: Observed::Ok { value: roots },
    } = value(&plain, "roots")
    else {
        panic!("a directory repository needs no git");
    };
    assert!(matches!(
        roots.as_slice(),
        [root] if root.kind() == RootKind::Project && root.path().as_str() == canonical(&main)
    ));

    let request = request(&worktree, &[]);
    let missing = fulfill_with_git(&request, &missing_git, Duration::from_millis(50))
        .expect("missing git observation");
    assert!(matches!(
        value(&missing, "roots"),
        ObservationValue::Roots {
            observed: Observed::Error {
                error: ObservationFailure::Unavailable
            }
        }
    ));

    let slow_git = temp.path().join("slow-git");
    write_test_executable(&slow_git, b"#!/bin/sh\nexec sleep 5\n".as_slice(), 0o755);
    let slow = fulfill_with_git(&request, &slow_git, Duration::from_millis(20))
        .expect("slow git observation");
    assert!(matches!(
        value(&slow, "roots"),
        ObservationValue::Roots {
            observed: Observed::Error {
                error: ObservationFailure::Timeout
            }
        }
    ));

    // The fakes below answer at once, but a busy host can take seconds to
    // start one; a limit it never reaches keeps their answer from turning
    // into a timeout.
    let unhurried = UNHURRIED_GIT_TIMEOUT;
    let relative_git = temp.path().join("relative-git");
    write_test_executable(
        &relative_git,
        b"#!/bin/sh\nprintf 'relative-root\\n.git\\n'\n".as_slice(),
        0o755,
    );
    let relative =
        fulfill_with_git(&request, &relative_git, unhurried).expect("relative git observation");
    assert!(matches!(
        value(&relative, "roots"),
        ObservationValue::Roots {
            observed: Observed::Error {
                error: ObservationFailure::InvalidPath
            }
        }
    ));

    // Missing the common directory must not establish a project root.
    let short_git = temp.path().join("short-git");
    write_test_executable(
        &short_git,
        format!("#!/bin/sh\nprintf '%s\\n' '{}'\n", canonical(&worktree)).as_bytes(),
        0o755,
    );
    let short = fulfill_with_git(&request, &short_git, unhurried).expect("short git observation");
    assert!(matches!(
        value(&short, "roots"),
        ObservationValue::Roots {
            observed: Observed::Error {
                error: ObservationFailure::Unavailable
            }
        }
    ));
}

/// The filesystem alone makes a root only of a `.git` directory Git would
/// take: one holding only `HEAD`, one another user owns, or one below a
/// directory that may be a repository itself is left to Git.
#[cfg(unix)]
#[test]
fn git_rejected_directories_are_not_roots_without_git() {
    let temp = tempfile::tempdir().expect("tempdir");
    let head_only = temp.path().join("head-only");
    fs::create_dir_all(head_only.join(".git")).unwrap();
    fs::write(head_only.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let observation = fulfill_with_git(
        &request(&head_only, &[]),
        &temp.path().join("does-not-exist"),
        Duration::from_millis(50),
    )
    .expect("head-only observation");
    assert!(matches!(
        value(&observation, "roots"),
        ObservationValue::Roots {
            observed: Observed::Error {
                error: ObservationFailure::Unavailable
            }
        }
    ));

    let repo = temp.path().join("repo");
    init_repo(&repo);
    let repo = fs::canonicalize(repo).unwrap();
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let owner = unsafe { libc::geteuid() };
    assert!(plain_directory_repository(&repo, &repo, owner));
    assert!(!plain_directory_repository(&repo, &repo, owner + 1));
    // Git needs to search `objects` and `refs`, which root always may.
    if owner != 0 {
        use std::os::unix::fs::PermissionsExt;

        for name in ["objects", "refs"] {
            let directory = repo.join(".git").join(name);
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o600)).unwrap();
            let accepted = plain_directory_repository(&repo, &repo, owner);
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(!accepted, "unsearchable {name}");
        }
        assert!(plain_directory_repository(&repo, &repo, owner));
    }
    fs::create_dir(repo.join("nested")).unwrap();
    fs::write(repo.join("nested/HEAD"), "ref: refs/heads/main\n").unwrap();
    assert!(!plain_directory_repository(
        &repo.join("nested"),
        &repo,
        owner
    ));
    // Git skips only ASCII space after `ref:`, so a no-break space makes the
    // `.git` invalid.
    fs::write(repo.join(".git/HEAD"), "ref:\u{a0}refs/heads/main\n").unwrap();
    assert!(!plain_directory_repository(&repo, &repo, owner));
    // Git reads only HEAD's first 255 bytes, so the reference must start
    // within them.
    for (spaces, accepted) in [(246, true), (247, false)] {
        let head = format!("ref:{}refs/heads/main\n", " ".repeat(spaces));
        fs::write(repo.join(".git/HEAD"), head).unwrap();
        assert_eq!(
            plain_directory_repository(&repo, &repo, owner),
            accepted,
            "{spaces} spaces"
        );
    }
}

/// The root shortcut promises the marker directory, not Git's acceptance: an
/// invalid value of an unrelated setting makes Git refuse the repository, and
/// it is still the project root without Git.
#[cfg(unix)]
#[test]
fn repository_git_refuses_for_an_unrelated_setting_is_still_the_project_root() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);
    run(git_command()
        .args(["config", "core.filemode", "invalid"])
        .current_dir(&repo));
    let refused = git_command()
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(&repo)
        .output()
        .expect("git rev-parse");
    assert!(
        !refused.status.success(),
        "git refuses core.filemode=invalid"
    );

    let observation = fulfill_with_git(
        &request(&repo, &[]),
        &temp.path().join("does-not-exist"),
        Duration::from_millis(50),
    )
    .expect("observation");
    assert!(matches!(
        value(&observation, "roots"),
        ObservationValue::Roots {
            observed: Observed::Ok { value }
        } if matches!(
            value.as_slice(),
            [root] if root.kind() == RootKind::Project && root.path().as_str() == canonical(&repo)
        )
    ));
}

/// A configuration that may move the work tree or make the repository bare,
/// or that this reading does not fully understand, leaves the root to Git.
#[cfg(unix)]
#[test]
fn only_configs_that_keep_the_work_tree_are_answered_without_git() {
    for (config, keeps) in [
        (
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n",
            true,
        ),
        ("[remote \"origin\"]\n\turl = x\n\tworktree = y\n", true),
        ("[CORE] WorkTree = /elsewhere\n", false),
        ("[core]\n\tbare\n", false),
        ("[core]\n\tbare = yes\n", false),
        ("[core]\n\trepositoryformatversion = 2\n", false),
        ("[extensions]\n\tworktreeConfig = true\n", false),
        ("[includeIf \"gitdir:/x/\"]\n\tpath = more\n", false),
        ("[core]\n\tbare = fa\\\nlse\n", false),
        ("worktree = /elsewhere\n", false),
    ] {
        assert_eq!(config_keeps_work_tree(config), keeps, "{config}");
    }
}

/// One decision reuses roots and Git state across repeated requests.
#[cfg(unix)]
#[test]
fn decision_observation_reuses_roots_and_git_state() {
    use crate::git_state::simulated::with_shell_script;
    use nah_proto::observation::{
        GitCleanIgnored, GitRestoreSource, GitUnmergedSpaces, ObservationQuery, ObservationRequest,
    };

    let temp = tempfile::tempdir().expect("tempdir");
    let main = temp.path().join("main");
    let worktree = temp.path().join("linked");
    init_repo(&main);
    run(git_command()
        .args([
            "worktree",
            "add",
            "-qb",
            "linked",
            worktree.to_str().unwrap(),
        ])
        .current_dir(&main));
    let request = request(&worktree, &[]);

    let log = temp.path().join("git-runs");
    let counting_git = temp.path().join("counting-git");
    fs::write(
        &counting_git,
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${0%/*}/git-runs\"\nexec git \"$@\"\n",
    )
    .unwrap();
    let mut observation = DecisionObservation {
        git: counting_git.clone(),
        wait: GitWait {
            per_spawn: UNHURRIED_GIT_TIMEOUT,
            deadline: Some(Instant::now() + UNHURRIED_GIT_TIMEOUT),
        },
        facts: Default::default(),
        labeled_search_stop: None,
    };
    let project = canonical(&worktree);
    let worktree_main = canonical(&main);
    fs::write(worktree.join(".gitignore"), "/target/\n").unwrap();
    fs::create_dir(worktree.join("target")).unwrap();
    fs::write(worktree.join("target/out"), "generated\n").unwrap();
    let state_request = ObservationRequest::new(
        request.version(),
        request.request_id(),
        request
            .queries()
            .iter()
            .cloned()
            .chain([
                ObservationQuery::GitState {
                    key: "state".into(),
                    repository: Default::default(),
                    filesystem_delete: true,
                    requested: project.clone(),
                    cwd_key: "cwd".into(),
                    inspect_history: false,
                    head_targets: vec![],
                    pathspecs: vec![format!(":(literal,icase){project}/target")],
                    pathspec_options: vec![],
                    requires_no_replace_refs: false,
                    restores: Some(GitRestoreSource::Tree("HEAD".into())),
                    untracked: Some(GitCleanIgnored::Also),
                    deleted_refs: vec![],
                    revisions: vec![],
                },
                ObservationQuery::GitState {
                    key: "unmerged-listing".into(),
                    repository: Default::default(),
                    filesystem_delete: false,
                    requested: project.clone(),
                    cwd_key: "cwd".into(),
                    inspect_history: false,
                    head_targets: vec![],
                    pathspecs: vec![],
                    pathspec_options: vec![],
                    requires_no_replace_refs: false,
                    restores: Some(GitRestoreSource::UnmergedListing {
                        relative: false,
                        spaces: GitUnmergedSpaces::Preserved,
                        may_name_tree: false,
                    }),
                    untracked: None,
                    deleted_refs: vec![],
                    revisions: vec![],
                },
                ObservationQuery::GitState {
                    key: "worktree-main".into(),
                    repository: Default::default(),
                    filesystem_delete: false,
                    requested: worktree_main.clone(),
                    cwd_key: "cwd".into(),
                    inspect_history: false,
                    head_targets: vec![],
                    pathspecs: vec![],
                    pathspec_options: vec![],
                    requires_no_replace_refs: false,
                    restores: None,
                    untracked: None,
                    deleted_refs: vec![],
                    revisions: vec![],
                },
            ])
            .collect(),
    )
    .expect("Git state request");
    let git_runs = || fs::read_to_string(&log).unwrap().lines().count();
    with_shell_script(&counting_git, || {
        for _ in 0..3 {
            let answer = observation.fulfill(&request).expect("observation");
            let ObservationValue::Roots {
                observed: Observed::Ok { value: roots },
            } = value(&answer, "roots")
            else {
                panic!("expected project and main roots");
            };
            assert_eq!(roots.len(), 2);
            assert!(roots.iter().any(|root| {
                root.kind() == RootKind::Project && root.path().as_str() == project
            }));
            assert!(roots.iter().any(|root| {
                root.kind() == RootKind::WorktreeMain && root.path().as_str() == worktree_main
            }));
        }
        assert_eq!(git_runs(), 1);

        let first = observation.fulfill(&state_request).expect("Git state");
        assert!(matches!(
            value(&first, "state"),
            ObservationValue::GitState { observed: Observed::Ok { value } }
                if value.ignored_untracked_directory()
        ));
        assert!(matches!(
            value(&first, "unmerged-listing"),
            ObservationValue::GitState { observed: Observed::Ok { value } }
                if value.restores_nothing() == Some(true)
        ));
        assert_eq!(
            fs::read_to_string(&log)
                .unwrap()
                .lines()
                .filter(|line| line.ends_with("ls-files --full-name -v -s -z --"))
                .count(),
            1
        );
        assert!(matches!(
            value(&first, "worktree-main"),
            ObservationValue::GitState { observed: Observed::Ok { value } }
                if value.top_level().as_str() == worktree_main
        ));
        assert_eq!(
            fs::read_to_string(&log)
                .unwrap()
                .lines()
                .filter(|line| line.ends_with("--verify --quiet refs/stash"))
                .count(),
            2
        );
        let runs_after_first = git_runs();
        assert!(runs_after_first > 1);
        let again = observation
            .fulfill(&state_request)
            .expect("reused Git state");
        assert_eq!(value(&first, "state"), value(&again, "state"));
        assert_eq!(
            value(&first, "unmerged-listing"),
            value(&again, "unmerged-listing")
        );
        assert_eq!(git_runs(), runs_after_first);
    });
}

/// Distinct recursive deletes must keep their own loss facts, while Git's
/// index, working-copy bytes and untracked listings are read together.
#[cfg(unix)]
#[test]
fn recursive_delete_git_states_share_repository_reads() {
    use crate::git_state::simulated::with_shell_script;
    use nah_proto::observation::{
        GitCleanIgnored, GitRestoreSource, ObservationQuery, ObservationRequest,
    };

    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);
    for parent in [
        "clean",
        "edited",
        "staged",
        "converted",
        "generated",
        "loose",
        "empty",
        "missing",
        "untracked-parent",
        "target",
    ] {
        fs::create_dir(repo.join(parent)).unwrap();
        if parent != "missing" {
            fs::create_dir(repo.join(parent).join("dist")).unwrap();
        }
    }
    for parent in ["clean", "edited", "staged", "converted"] {
        fs::write(repo.join(parent).join("dist/file"), "tracked\n").unwrap();
    }
    fs::write(repo.join(".gitignore"), "/generated/dist/\n/target/\n").unwrap();
    fs::write(repo.join(".gitattributes"), "converted/dist/file text\n").unwrap();
    run(git_command().args(["add", "-A"]).current_dir(&repo));
    run(git_command()
        .args([
            "-c",
            "user.name=Nah Test",
            "-c",
            "user.email=nah@example.invalid",
            "commit",
            "-qm",
            "packages",
        ])
        .current_dir(&repo));
    fs::write(repo.join("edited/dist/file"), "edited\n").unwrap();
    fs::write(repo.join("staged/dist/file"), "staged\n").unwrap();
    run(git_command()
        .args(["add", "staged/dist/file"])
        .current_dir(&repo));
    fs::write(repo.join("generated/dist/out"), "generated\n").unwrap();
    fs::write(repo.join("loose/dist/out"), "local\n").unwrap();
    fs::write(repo.join("untracked-parent/local"), "outside selection\n").unwrap();
    fs::write(repo.join("untracked-parent/dist/out"), "local\n").unwrap();
    fs::create_dir(repo.join("target/data")).unwrap();
    fs::write(repo.join("target/data/out"), "local\n").unwrap();

    let project = canonical(&repo);
    let base = request(&repo, &[]);
    let mut queries = [
        "clean",
        "edited",
        "staged",
        "converted",
        "generated",
        "loose",
        "empty",
        "missing",
        "untracked-parent",
        "target",
    ]
    .map(|parent| {
        let requested = format!("{project}/{parent}");
        let name = if parent == "target" { "data" } else { "dist" };
        ObservationQuery::GitState {
            key: parent.into(),
            repository: Default::default(),
            filesystem_delete: parent != "staged",
            pathspecs: vec![format!(":(literal,icase){requested}/{name}")],
            requested,
            cwd_key: "cwd".into(),
            inspect_history: false,
            head_targets: vec![],
            pathspec_options: vec![],
            requires_no_replace_refs: false,
            restores: Some(GitRestoreSource::Tree("HEAD".into())),
            untracked: (parent != "staged").then_some(GitCleanIgnored::Also),
            deleted_refs: vec![],
            revisions: vec![],
        }
    })
    .to_vec();
    let mut ancestor = queries
        .iter()
        .find(|query| query.key() == "target")
        .unwrap()
        .clone();
    if let ObservationQuery::GitState {
        key,
        requested,
        pathspecs,
        ..
    } = &mut ancestor
    {
        *key = "ignored-ancestor".into();
        *requested = project.clone();
        *pathspecs = vec![format!(":(literal,icase){project}/target")];
    }
    queries.push(ancestor);
    // A separate, unborn repository still proves its ignored outputs, and
    // a path outside any repository gets no repository fact.
    let unborn = temp.path().join("unborn");
    fs::create_dir(&unborn).unwrap();
    run(git_command().args(["init", "-q"]).current_dir(&unborn));
    fs::write(unborn.join(".gitignore"), "dist/\ntarget/\n").unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    for (parent, name, key) in [
        (&unborn, "dist", "unborn-dist"),
        (&unborn, "target", "unborn-target"),
        (&outside, "dist", "outside"),
    ] {
        fs::create_dir(parent.join(name)).unwrap();
        fs::write(parent.join(name).join("out"), "local\n").unwrap();
        let requested = canonical(parent);
        queries.push(ObservationQuery::GitState {
            key: key.into(),
            repository: Default::default(),
            filesystem_delete: true,
            pathspecs: vec![format!(":(literal,icase){requested}/{name}")],
            requested,
            cwd_key: "cwd".into(),
            inspect_history: false,
            head_targets: vec![],
            pathspec_options: vec![],
            requires_no_replace_refs: false,
            restores: Some(GitRestoreSource::Tree("HEAD".into())),
            untracked: Some(GitCleanIgnored::Also),
            deleted_refs: vec![],
            revisions: vec![],
        });
    }
    let request_for = |selected: &[ObservationQuery]| {
        ObservationRequest::new(
            base.version(),
            base.request_id(),
            base.queries()
                .iter()
                .cloned()
                .chain(selected.iter().cloned())
                .collect(),
        )
        .unwrap()
    };
    let counting_git = temp.path().join("counting-git");
    let log = temp.path().join("git-runs");
    fs::write(
        &counting_git,
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${0%/*}/git-runs\"\nexec git \"$@\"\n",
    )
    .unwrap();
    with_shell_script(&counting_git, || {
        let batch =
            fulfill_with_git(&request_for(&queries), &counting_git, UNHURRIED_GIT_TIMEOUT).unwrap();
        let calls = fs::read_to_string(&log).unwrap();
        for query in &queries {
            let ObservationQuery::GitState {
                requested,
                filesystem_delete,
                pathspecs,
                restores,
                untracked,
                ..
            } = query
            else {
                unreachable!()
            };
            let single = crate::git_state::observe_git_state(
                &mut None,
                requested,
                &Default::default(),
                *filesystem_delete,
                false,
                pathspecs,
                &[],
                restores.as_ref(),
                *untracked,
                false,
                &[],
                &[],
                &[],
                Path::new("git"),
                GitWait::per_spawn(UNHURRIED_GIT_TIMEOUT),
            );
            assert_eq!(
                value(&batch, query.key()),
                &ObservationValue::GitState { observed: single },
                "{}",
                query.key()
            );
        }
        for (command, repositories) in [
            ("ls-files --full-name -v -s -z", 2),
            ("hash-object --no-filters --stdin-paths", 1),
            ("diff-index --cached", 2),
            ("check-ignore -z --stdin", 2),
            ("--verify --quiet refs/stash", 2),
        ] {
            assert_eq!(
                calls.lines().filter(|line| line.contains(command)).count(),
                repositories,
                "{command}: {calls}"
            );
        }
    });
}

#[cfg(unix)]
#[test]
fn root_discovery_times_out_while_git_is_running() {
    assert_git_deadline(crate::git_state::simulated::Wait::Child, "exec sleep 60\n");
}

#[cfg(unix)]
#[test]
fn root_discovery_keeps_timeout_when_git_has_exited_at_the_wait() {
    assert_git_deadline(
        crate::git_state::simulated::Wait::ChildAfterExit,
        "exit 1\n",
    );
}

#[cfg(unix)]
#[test]
fn root_discovery_times_out_while_draining_git_output() {
    // Only the background process holds stdout. The script's removal on
    // test exit releases it, and the loop has a limit if the test fails.
    assert_git_deadline(
        crate::git_state::simulated::Wait::Output,
        r#"(n=0
 while [ -e "$0" ] && [ "$n" -lt 60 ]; do
     sleep 1
     n=$((n + 1))
 done) 2>/dev/null &
printf '%s\n' "$2" .git
"#,
    );
}

#[cfg(unix)]
fn assert_git_deadline(wait: crate::git_state::simulated::Wait, script: &str) {
    use crate::git_state::simulated::expire_at;

    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    fs::write(repo.join(".git"), "gitdir: elsewhere\n").unwrap();
    let request = request(&repo, &[]);
    let git = temp.path().join("git");
    fs::write(&git, script).unwrap();
    // Leave time for Git to start. The test advances the clock at the wait
    // and checks that root discovery has reserved time to assemble its facts.
    let deadline = Instant::now() + Duration::from_secs(120);
    let cutoff = deadline - crate::times(crate::ASSEMBLY_COST.per_fact, request.queries().len());
    let mut decision = DecisionObservation::until(deadline);
    decision.git = git.clone();
    decision.wait.per_spawn = Duration::from_secs(240);
    let answer = expire_at(&git, wait, cutoff, || decision.fulfill(&request).unwrap());
    let roots = value(&answer, "roots");
    assert!(
        matches!(
            roots,
            ObservationValue::Roots {
                observed: Observed::Error {
                    error: ObservationFailure::Timeout
                }
            }
        ),
        "{roots:?}"
    );
}
