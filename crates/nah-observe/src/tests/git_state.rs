use super::support::{canonical, git_command, init_repo, run};
use crate::TEST_GIT_TIMEOUT;
use crate::git_state::observe_git_state;
use crate::roots::GitWait;
use nah_proto::observation::{GitCleanIgnored, GitRestoreSource, GitStateObservation, Observed};
use std::fs;
use std::path::Path;

fn observe(
    directory: &Path,
    pathspecs: &[&str],
    pathspec_options: &[&str],
    restores: Option<&GitRestoreSource>,
    untracked: Option<GitCleanIgnored>,
) -> Observed<GitStateObservation> {
    let owned = |words: &[&str]| {
        words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
    };
    observe_git_state(
        &mut None,
        directory.to_str().expect("unicode test path"),
        &Default::default(),
        false,
        false,
        &owned(pathspecs),
        &owned(pathspec_options),
        restores,
        untracked,
        false,
        &[],
        &[],
        &[],
        Path::new("git"),
        GitWait::per_spawn(TEST_GIT_TIMEOUT),
    )
}

fn tree(revision: &str) -> GitRestoreSource {
    GitRestoreSource::Tree(revision.into())
}

/// Whether a copy from `source` over the whole tree, or what `pathspecs`
/// match, changes nothing.
fn restores_nothing(
    directory: &Path,
    pathspecs: &[&str],
    pathspec_options: &[&str],
    source: &GitRestoreSource,
) -> bool {
    match observe(directory, pathspecs, pathspec_options, Some(source), None) {
        Observed::Ok { value } => value.restores_nothing().expect("asked"),
        Observed::Error { error } => panic!("{pathspecs:?} is observable: {error:?}"),
    }
}

/// Whether Git lists an untracked entry of `kind`.
fn lists_untracked(directory: &Path, pathspecs: &[&str], kind: GitCleanIgnored) -> bool {
    match observe(directory, pathspecs, &[], None, Some(kind)) {
        Observed::Ok { value } => value.untracked().expect("asked"),
        Observed::Error { error } => panic!("{kind:?} is observable: {error:?}"),
    }
}

fn commit(repo: &Path, message: &str) {
    run(git_command().args(["add", "-A"]).current_dir(repo));
    run(git_command()
        .args([
            "-c",
            "user.name=Nah Test",
            "-c",
            "user.email=nah@example.invalid",
            "commit",
            "-qm",
            message,
        ])
        .current_dir(repo));
}

#[test]
fn an_unborn_head_does_not_hide_ignored_build_output() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path();
    run(git_command().args(["init", "-q"]).current_dir(repo));
    fs::write(repo.join(".gitignore"), "/target/\n").expect("ignore rules");
    fs::create_dir(repo.join("target")).expect("target directory");
    fs::write(repo.join("target/out"), "generated\n").expect("build output");
    let pathspec = format!(":(literal,icase){}", canonical(&repo.join("target")));
    let state = || {
        observe(
            repo,
            &[&pathspec],
            &[],
            Some(&tree("HEAD")),
            Some(GitCleanIgnored::Also),
        )
    };

    let Observed::Ok { value } = state() else {
        panic!("the ignore rule and index are observable before the first commit");
    };
    assert!(value.ignored_untracked_directory());
    assert_eq!(value.restores_nothing(), None);

    run(git_command()
        .args(["add", "-f", "target/out"])
        .current_dir(repo));
    assert!(!matches!(state(), Observed::Ok { value } if value.ignored_untracked_directory()));
}

/// A discard is delegated on this answer, so every way a copy could change
/// a tracked file must answer that it does: a staged rename, an edit the
/// index hides (assume-unchanged), one outside the subfolder a discard runs
/// in, whatever `diff.relative` says, and a stash entry; and every kind of
/// untracked entry must be listed: an untracked file, an ignored file, a
/// directory ignored as a whole.
#[test]
fn uncommitted_state_is_told_apart_from_a_clean_repository() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);
    fs::write(repo.join(".gitignore"), "target/\n.env\n").expect("ignore rules");
    commit(&repo, "ignore");
    let head = tree("HEAD");

    let Observed::Ok { value: clean } =
        observe(&repo, &[], &[], Some(&head), Some(GitCleanIgnored::Also))
    else {
        panic!("a clean repository is observable")
    };
    assert_eq!(clean.restores_nothing(), Some(true));
    assert_eq!(clean.untracked(), Some(false));
    assert!(!clean.stash_entries());
    assert!(matches!(
        observe(&repo, &[], &[], None, None),
        Observed::Ok { value } if value.restores_nothing().is_none() && value.untracked().is_none()
    ));

    fs::write(repo.join("tracked"), "two\n").expect("edit");
    run(git_command().args(["stash", "-q"]).current_dir(&repo));
    run(git_command()
        .args(["mv", "tracked", "renamed"])
        .current_dir(&repo));
    let Observed::Ok { value: dirty } = observe(&repo, &[], &[], Some(&head), None) else {
        panic!("a dirty repository is observable")
    };
    assert_eq!(dirty.restores_nothing(), Some(false));
    assert!(dirty.stash_entries());
    // The rename is staged: its working copy equals the index.
    assert!(restores_nothing(&repo, &[], &[], &GitRestoreSource::Index));

    fs::write(repo.join("draft.md"), "draft\n").expect("untracked file");
    assert!(lists_untracked(&repo, &[], GitCleanIgnored::No));
    assert!(!lists_untracked(&repo, &[], GitCleanIgnored::Only));
    fs::remove_file(repo.join("draft.md")).expect("remove untracked");
    fs::write(repo.join(".env"), "TOKEN=1\n").expect("ignored file");
    assert!(lists_untracked(&repo, &[], GitCleanIgnored::Only));
    assert!(!lists_untracked(&repo, &[], GitCleanIgnored::No));
    fs::remove_file(repo.join(".env")).expect("remove ignored");
    fs::create_dir(repo.join("target")).expect("ignored directory");
    fs::write(repo.join("target/out"), "out\n").expect("build output");
    // Ignored build output a tool makes again is no loss.
    assert!(!lists_untracked(&repo, &[], GitCleanIgnored::Also));
    assert!(!lists_untracked(&repo, &[], GitCleanIgnored::Only));
    let target = Path::new(&canonical(&repo)).join("target");
    let pathspec = format!(":(literal,icase){}", target.display());
    let ignores_directory = || {
        let Observed::Ok { value } = observe(
            &repo,
            &[&pathspec],
            &[],
            Some(&head),
            Some(GitCleanIgnored::Also),
        ) else {
            panic!("target is observable");
        };
        value.ignored_untracked_directory()
    };
    assert!(ignores_directory());
    fs::write(repo.join(".gitignore"), "target/out\n.env\n").expect("ignore only one entry");
    assert!(!ignores_directory());
    fs::write(repo.join(".gitignore"), "target/\n.env\n").expect("ignore the directory");
    run(git_command()
        .args(["add", "-f", "target/out"])
        .current_dir(&repo));
    assert!(!ignores_directory());
    run(git_command()
        .args(["reset", "-q", "HEAD", "--", "target/out"])
        .current_dir(&repo));
    fs::write(repo.join(".env"), "TOKEN=1\n").expect("ignored file");
    assert!(lists_untracked(&repo, &[], GitCleanIgnored::Also));
    fs::remove_file(repo.join(".env")).expect("remove ignored");

    assert!(matches!(
        observe(temp.path(), &[], &[], Some(&head), None),
        Observed::Error { .. }
    ));

    // An edit to an assume-unchanged file is invisible to comparison, and a
    // checkout overwrites it.
    let hidden = temp.path().join("hidden");
    init_repo(&hidden);
    run(git_command()
        .args(["update-index", "--assume-unchanged", "tracked"])
        .current_dir(&hidden));
    fs::write(hidden.join("tracked"), "local\n").expect("hidden edit");
    assert!(!restores_nothing(
        &hidden,
        &[],
        &[],
        &GitRestoreSource::Index
    ));

    // A discard run in a subdirectory acts on the whole repository, so the
    // state read from there is the repository's: its top level, and an edit
    // that lies outside the subdirectory, even where `diff.relative` would
    // leave it out of a diff run there.
    let nested = temp.path().join("nested");
    init_repo(&nested);
    fs::create_dir(nested.join("crates")).expect("subdirectory");
    let Observed::Ok { value: below } =
        observe(&nested.join("crates"), &[], &[], Some(&head), None)
    else {
        panic!("a subdirectory is observable")
    };
    assert_eq!(below.top_level().as_str(), canonical(&nested));
    assert_eq!(below.restores_nothing(), Some(true));
    run(git_command()
        .args(["config", "diff.relative", "true"])
        .current_dir(&nested));
    fs::write(nested.join("tracked"), "local\n").expect("edit above");
    assert!(!restores_nothing(&nested.join("crates"), &[], &[], &head));
}

/// A discard limited to pathspecs runs when nothing they reach would
/// change, so the limited answer must be Git's own match of them: a change
/// outside leaves it unchanged, while a change Git matches by a glob,
/// without regard to case, or hidden from comparison shows, as does a copy
/// from `HEAD` over a staged edit that a copy from the index keeps.
#[test]
fn pathspecs_limit_the_state_to_what_git_matches() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);
    fs::create_dir(repo.join("src")).expect("source folder");
    fs::write(repo.join("src/lib.rs"), "one\n").expect("source file");
    commit(&repo, "source");
    let index = GitRestoreSource::Index;
    fs::write(repo.join("src/lib.rs"), "staged\n").expect("staged edit");
    run(git_command().args(["add", "src"]).current_dir(&repo));
    assert!(restores_nothing(&repo, &["src"], &[], &index));
    assert!(!restores_nothing(&repo, &["src"], &[], &tree("HEAD")));
    fs::write(repo.join("src/lib.rs"), "two\n").expect("edit");
    let changed =
        |pathspecs: &[&str], options: &[&str]| !restores_nothing(&repo, pathspecs, options, &index);
    assert!(!changed(&["tracked"], &[]));
    assert!(changed(&["src"], &[]));
    assert!(changed(&["tracked", "*.rs"], &[]));
    assert!(!changed(&["SRC/LIB.RS"], &[]));
    assert!(changed(&["SRC/LIB.RS"], &["--icase-pathspecs"]));
    assert!(!changed(&["*.rs"], &["--literal-pathspecs"]));
    fs::write(repo.join("draft.md"), "draft\n").expect("untracked file");
    assert!(lists_untracked(&repo, &["draft.md"], GitCleanIgnored::No));
    assert!(!lists_untracked(&repo, &["src"], GitCleanIgnored::No));
    assert!(matches!(
        observe(
            &repo,
            &["tracked"],
            &["-c", "core.pager=true"],
            Some(&index),
            None
        ),
        Observed::Error { .. }
    ));

    run(git_command()
        .args(["update-index", "--skip-worktree", "tracked"])
        .current_dir(&repo));
    fs::write(repo.join("tracked"), "local\n").expect("hidden edit");
    assert!(changed(&["tracked"], &[]));
}

fn rerun_with_isolated_git(test_name: &str) -> bool {
    // The observer checks its own environment before starting isolated Git
    // children. Run this fixture without the caller's Git settings as well.
    let git_env = std::env::vars_os()
        .map(|(name, _)| name)
        .filter(|name| name.to_string_lossy().starts_with("GIT_"))
        .collect::<Vec<_>>();
    if !git_env.is_empty() {
        let executable = std::env::current_exe().expect("test executable");
        let mut test = std::process::Command::new(executable);
        test.args(["--exact", test_name]);
        for name in git_env {
            test.env_remove(name);
        }
        let output = test.output().expect("run isolated test");
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return true;
    }
    false
}

/// The same patch can cover a restore from the index while leaving staged
/// work exposed to a hard reset.
#[test]
fn an_unstaged_patch_keeps_only_what_it_captures() {
    if rerun_with_isolated_git("tests::git_state::an_unstaged_patch_keeps_only_what_it_captures") {
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);
    let patch = |reset_target: Option<&str>| GitRestoreSource::IndexAfterPatch {
        binary: false,
        reset_target: reset_target.map(str::to_owned),
        destination: repo
            .join("saved.patch")
            .to_str()
            .expect("patch path")
            .into(),
    };
    fs::write(repo.join("tracked"), "first edit\n").expect("unstaged edit");
    assert!(restores_nothing(&repo, &[], &[], &patch(Some("HEAD"))));

    run(git_command().args(["add", "tracked"]).current_dir(&repo));
    fs::write(repo.join("tracked"), "second edit\n").expect("unstaged edit");
    assert!(restores_nothing(&repo, &[], &[], &patch(None)));
    assert!(!restores_nothing(&repo, &[], &[], &patch(Some("HEAD"))));
}

#[test]
fn stash_clean_checks_ignored_files_inside_untracked_directories() {
    if rerun_with_isolated_git(
        "tests::git_state::stash_clean_checks_ignored_files_inside_untracked_directories",
    ) {
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);
    fs::write(repo.join(".gitignore"), "/ignored\n").expect("ignore rules");
    commit(&repo, "ignore rules");
    fs::write(repo.join("ignored"), "local state\n").expect("ignored");
    fs::write(repo.join("ordinary"), "a stashed note\n").expect("untracked");
    let source = GitRestoreSource::StashContents {
        landing: None,
        include_untracked: true,
        fetches: false,
    };
    let loses_ignored = || {
        let Observed::Ok { value } =
            observe(&repo, &[], &[], Some(&source), Some(GitCleanIgnored::Only))
        else {
            panic!("ordinary stash and clean are observable");
        };
        assert_eq!(value.restores_nothing(), Some(true));
        value.untracked()
    };
    assert_eq!(loses_ignored(), Some(false));
    fs::create_dir(repo.join("nested")).expect("nested directory");
    fs::write(repo.join("nested/.gitignore"), "/local\n").expect("untracked ignore rules");
    fs::write(repo.join("nested/local"), "local state\n").expect("newly ignored file");
    assert_eq!(loses_ignored(), Some(true));
}

/// A copy from another tree changes nothing only where the index and the
/// working copy already hold that tree, or hold `HEAD`'s with no file the
/// tree adds landing on an untracked one, and an index whose paths could
/// name one file on a case-folding filesystem, or that a normalizing one
/// may spell otherwise, answers that it may, as does a file Git converts on
/// its way to the working tree.
#[test]
fn a_copy_from_another_tree_and_doubtful_paths() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);
    run(git_command().args(["branch", "other"]).current_dir(&repo));
    assert!(restores_nothing(&repo, &[], &[], &tree("other")));
    run(git_command()
        .args(["checkout", "-q", "other"])
        .current_dir(&repo));
    fs::write(repo.join("added"), "other\n").expect("file of other");
    commit(&repo, "other");
    run(git_command()
        .args(["checkout", "-q", "-"])
        .current_dir(&repo));
    // What `HEAD` holds stays in its commit.
    assert!(restores_nothing(&repo, &[], &[], &tree("other")));
    fs::write(repo.join("added"), "draft\n").expect("untracked file the tree adds");
    assert!(!restores_nothing(&repo, &[], &[], &tree("other")));
    fs::remove_file(repo.join("added")).expect("remove untracked");
    fs::write(repo.join("tracked"), "edited\n").expect("edit");
    run(git_command().args(["add", "tracked"]).current_dir(&repo));
    assert!(!restores_nothing(&repo, &[], &[], &tree("other")));
    run(git_command()
        .args(["reset", "-q", "--hard"])
        .current_dir(&repo));
    assert!(matches!(
        observe(&repo, &[], &[], Some(&tree("missing")), None),
        Observed::Error { .. }
    ));

    let blob = {
        let output = git_command()
            .args(["hash-object", "-w", "tracked"])
            .current_dir(&repo)
            .output()
            .expect("hash-object");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    for path in ["TRACKED", "caf\u{e9}"] {
        run(git_command()
            .args(["update-index", "--add", "--cacheinfo"])
            .arg(format!("100644,{blob},{path}"))
            .current_dir(&repo));
        assert!(!restores_nothing(&repo, &[], &[], &GitRestoreSource::Index));
        run(git_command()
            .args(["update-index", "--force-remove", path])
            .current_dir(&repo));
    }

    let index = GitRestoreSource::Index;
    for (attributes, converts) in [
        ("tracked text eol=lf\n", true),
        ("tracked filter=lfs\n", true),
        ("tracked working-tree-encoding=UTF-16\n", true),
        ("tracked ident\n", true),
        ("tracked -text -filter\n", false),
    ] {
        fs::write(repo.join(".gitattributes"), attributes).expect("attributes");
        assert_eq!(
            restores_nothing(&repo, &["tracked"], &[], &index),
            !converts,
            "{attributes}"
        );
    }
    fs::remove_file(repo.join(".gitattributes")).expect("remove attributes");
    run(git_command()
        .args(["config", "core.autocrlf", "input"])
        .current_dir(&repo));
    assert!(!restores_nothing(&repo, &["tracked"], &[], &index));
}

/// Git observations leave a dataless File Provider item unobserved: a
/// repository whose `.git/config` is dataless is not handed to Git to find,
/// a stash reference Git could not read is not taken as no stash, and, on
/// macOS, a run in which Git reports it could not read an item is not an
/// answer.
#[test]
fn git_observations_leave_dataless_items_unobserved() {
    use crate::io_paths::simulated::make_dataless;

    let temp = tempfile::tempdir().expect("tempdir");
    let located = |repo: &Path| {
        crate::roots::locate_repository(
            repo,
            Path::new("git"),
            GitWait::per_spawn(TEST_GIT_TIMEOUT),
        )
    };
    let other = fs::canonicalize(temp.path()).unwrap().join("other");
    init_repo(&other);
    assert!(matches!(located(&other), Ok(Some(_))));
    make_dataless(&other.join(".git/config"));
    assert!(located(&other).is_err());

    // An unresolved symbolic ref leaves the stash ref on disk while Git
    // reports it as absent, including when the tests run as root.
    let stashed = fs::canonicalize(temp.path()).unwrap().join("stashed");
    init_repo(&stashed);
    fs::write(stashed.join("tracked"), "two\n").expect("edit");
    run(git_command().args(["stash", "-q"]).current_dir(&stashed));
    assert!(matches!(
        observe(&stashed, &[], &[], None, None),
        Observed::Ok { value } if value.stash_entries()
    ));
    run(git_command()
        .args(["symbolic-ref", "refs/stash", "refs/heads/missing"])
        .current_dir(&stashed));
    assert!(matches!(
        observe(&stashed, &[], &[], None, None),
        Observed::Error { .. }
    ));

    #[cfg(target_os = "macos")]
    {
        use crate::git_state::simulated::with_shell_script;
        let refusing_git = temp.path().join("refusing-git");
        fs::write(
            &refusing_git,
            "#!/bin/sh\necho \"warning: could not open directory 'cloud/': Resource deadlock avoided\" >&2\nexit 0\n",
        )
        .unwrap();
        with_shell_script(&refusing_git, || {
            assert!(
                crate::git_state::git_exit_and_output(
                    &refusing_git,
                    stashed.to_str().unwrap(),
                    &["status"],
                    1024,
                    GitWait::per_spawn(TEST_GIT_TIMEOUT),
                    &[],
                )
                .is_err()
            )
        });
    }
}

/// Git's own comparison trusts a file's metadata: an edit that keeps the
/// size and the timestamp the index recorded reads as clean to it. The
/// working copy's bytes decide here, and a symlink's target does.
#[test]
fn working_copies_are_judged_by_their_bytes() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);
    let file = repo.join("dated");
    fs::write(&file, "one\n").expect("file");
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(600);
    let stamp = |file: &Path| {
        fs::File::options()
            .write(true)
            .open(file)
            .expect("open")
            .set_modified(old)
            .expect("set mtime");
    };
    stamp(&file);
    #[cfg(unix)]
    std::os::unix::fs::symlink("dated", repo.join("link")).expect("symlink");
    commit(&repo, "dated");
    run(git_command()
        .args(["config", "core.checkStat", "minimal"])
        .current_dir(&repo));
    run(git_command()
        .args(["config", "core.trustctime", "false"])
        .current_dir(&repo));
    let index = GitRestoreSource::Index;
    assert!(restores_nothing(&repo, &[], &[], &index));

    fs::write(&file, "two\n").expect("same-size edit");
    stamp(&file);
    let git_sees = git_command()
        .args(["diff-files", "--quiet"])
        .current_dir(&repo)
        .status()
        .expect("diff-files");
    assert!(git_sees.success(), "Git's comparison should miss the edit");
    assert!(!restores_nothing(&repo, &[], &[], &index));
    fs::write(&file, "one\n").expect("restore");
    stamp(&file);

    #[cfg(unix)]
    {
        fs::remove_file(repo.join("link")).expect("remove link");
        std::os::unix::fs::symlink("elsewhere", repo.join("link")).expect("retarget");
        assert!(!restores_nothing(&repo, &["link"], &[], &index));
    }
}

/// A rebase, amend or reset delegates where Git records the move in a
/// reflog: `core.logAllRefUpdates=false` still appends to a reflog that
/// exists and creates none, and a `gc.*reflogExpire` setting may expire the
/// entry early. A forced `filter-branch` delegates where no backup exists,
/// and a reset where its target already reaches `HEAD`'s commit.
#[test]
fn history_observation_tells_whether_a_reflog_or_backup_keeps_a_move() {
    let temp = tempfile::tempdir().expect("tempdir");
    let history_with = |repo: &Path, targets: &[String]| {
        match observe_git_state(
            &mut None,
            repo.to_str().expect("unicode test path"),
            &Default::default(),
            false,
            false,
            &[],
            &[],
            None,
            None,
            true,
            targets,
            &[],
            &[],
            Path::new("git"),
            GitWait::per_spawn(TEST_GIT_TIMEOUT),
        ) {
            Observed::Ok { value } => value.history().cloned().expect("history was asked for"),
            // Which repository, under which of its own settings, and why, so a
            // failure on a loaded host can be told from a wrong answer.
            other => panic!(
                "{} is observable with {:?}, got {other:?}",
                repo.display(),
                String::from_utf8_lossy(
                    &git_command()
                        .args(["config", "--local", "--list"])
                        .current_dir(repo)
                        .output()
                        .map(|output| output.stdout)
                        .unwrap_or_default()
                )
            ),
        }
    };
    let history = |repo: &Path| history_with(repo, &[]);
    let git = |repo: &Path, args: &[&str]| run(git_command().args(args).current_dir(repo));

    let logged = temp.path().join("logged");
    init_repo(&logged);
    git(&logged, &["config", "core.logAllRefUpdates", "false"]);
    let observed = history(&logged);
    // Only the reflog that exists keeps the move, which a hook may remove.
    assert!(observed.moves_logged && !observed.creates_reflogs && !observed.backups);
    git(&logged, &["config", "gc.reflogExpire", "now"]);
    assert!(!history(&logged).moves_logged);
    // Ninety days keeps the replaced entry longer than Git's default for
    // it; a day does not.
    git(&logged, &["config", "gc.reflogExpire", "90.days.ago"]);
    assert!(history(&logged).moves_logged);
    git(
        &logged,
        &["config", "gc.reflogExpireUnreachable", "1.day.ago"],
    );
    assert!(!history(&logged).moves_logged);
    git(
        &logged,
        &["config", "--unset", "gc.reflogExpireUnreachable"],
    );
    git(&logged, &["config", "--unset", "gc.reflogExpire"]);
    git(
        &logged,
        &["update-ref", "refs/original/refs/heads/main", "HEAD"],
    );
    assert!(history(&logged).backups);

    let unlogged = temp.path().join("unlogged");
    fs::create_dir_all(&unlogged).expect("repo directory");
    git(&unlogged, &["init", "-q"]);
    git(&unlogged, &["config", "core.logAllRefUpdates", "false"]);
    git(
        &unlogged,
        &[
            "-c",
            "user.name=Nah Test",
            "-c",
            "user.email=nah@example.invalid",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "initial",
        ],
    );
    assert!(!history(&unlogged).moves_logged);
    git(&unlogged, &["branch", "behind"]);
    git(
        &unlogged,
        &[
            "-c",
            "user.name=Nah Test",
            "-c",
            "user.email=nah@example.invalid",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "second",
        ],
    );
    git(&unlogged, &["branch", "ahead"]);
    git(&unlogged, &["reset", "-q", "--soft", "behind"]);
    let targets = ["ahead", "behind", "missing", "--all"].map(String::from);
    assert_eq!(
        history_with(&unlogged, &targets).targets_holding_head,
        ["ahead", "behind"]
    );

    let default = temp.path().join("default");
    init_repo(&default);
    assert!(history(&default).creates_reflogs);
}

/// Git matches a deleted path by its bytes, so a path the filesystem
/// reaches only through another spelling, as one that folds case reaches
/// `Éclair` through `éclair`, restores something; one spelled as listed,
/// or missing, does not.
#[test]
fn a_path_spelled_unlike_its_listing_restores_something() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = Path::new(&canonical(temp.path())).join("repo");
    init_repo(&repo);
    fs::create_dir(repo.join("Éclair")).expect("folder");
    let changed = |name: &str| {
        let pathspec = format!(":(literal,icase){}", repo.join(name).display());
        !restores_nothing(&repo, &[&pathspec], &[], &tree("HEAD"))
    };
    assert!(!changed("Éclair"));
    assert!(!changed("missing"));
    if repo.join("éclair").exists() {
        assert!(changed("éclair"));
    }
}

/// A lone `git checkout NAME` is read as a branch switch only where Git
/// would switch: a name read wrongly as one lets a discard of a file of that
/// name run as no discard.
#[test]
fn switch_targets_are_the_names_git_checkout_switches_to() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = Path::new(&canonical(temp.path())).join("repo");
    init_repo(&repo);
    run(git_command().args(["branch", "topic"]).current_dir(&repo));
    run(git_command()
        .args(["update-ref", "refs/remotes/origin/guessed", "HEAD"])
        .current_dir(&repo));
    fs::write(repo.join("topic"), "a file named like the branch\n").expect("file");
    let targets = |repo: &Path| {
        let names = ["topic", "guessed", "tracked", "-q"].map(str::to_owned);
        match observe_git_state(
            &mut None,
            repo.to_str().expect("unicode test path"),
            &Default::default(),
            false,
            false,
            &[],
            &[],
            None,
            None,
            false,
            &[],
            &[],
            &names,
            Path::new("git"),
            GitWait::per_spawn(TEST_GIT_TIMEOUT),
        ) {
            Observed::Ok { value } => value.switch_targets().expect("asked").to_vec(),
            Observed::Error { error } => panic!("observable: {error:?}"),
        }
    };
    // A branch, even beside a file of its name, and a remote-tracking
    // branch Git guesses a new branch from; a file name and an option are
    // neither.
    assert_eq!(targets(&repo), ["topic", "guessed"]);
    // With guessing off, Git reads the remote's name as a path.
    run(git_command()
        .args(["config", "checkout.guess", "false"])
        .current_dir(&repo));
    assert_eq!(targets(&repo), ["topic"]);
}

/// State from two selections of the same directory must retain its own
/// metadata and index, including when repository discovery is cached. The
/// observations must not change either index.
#[test]
fn git_state_observes_selected_repository_locations() {
    if rerun_with_isolated_git("tests::git_state::git_state_observes_selected_repository_locations")
    {
        return;
    }
    use nah_proto::observation::{GitReadRepository, RefDeletion};
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let other = temp.path().join("other");
    init_repo(&repo);
    init_repo(&other);
    let sub = repo.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(other.join("tracked"), "two\n").unwrap();
    commit(&other, "second repository contents");
    run(git_command().args(["branch", "topic"]).current_dir(&other));
    run(git_command()
        .args(["config", "gc.reflogExpire", "now"])
        .current_dir(&other));
    let index = repo.join(".git/index");
    let other_index = other.join(".git/index");
    let alternate = temp.path().join("alternate-index");
    fs::copy(&index, &alternate).unwrap();
    fs::write(repo.join("tracked"), "alternate\n").unwrap();
    run(git_command()
        .env("GIT_INDEX_FILE", &alternate)
        .args(["add", "tracked"])
        .current_dir(&repo));
    fs::write(repo.join("tracked"), "one\n").unwrap();
    let before = [&index, &other_index, &alternate].map(|path| fs::read(path).unwrap());

    let requested = canonical(&repo);
    let mut probe = None;
    let mut observe = |repository: &GitReadRepository, restores: Option<&GitRestoreSource>| {
        match observe_git_state(
            &mut probe,
            repository
                .work_tree
                .as_deref()
                .or(repository.discovery_directory.as_deref())
                .unwrap_or(&requested),
            repository,
            false,
            false,
            &[],
            &[],
            restores,
            None,
            true,
            &["HEAD".into()],
            &[RefDeletion::Itself("refs/heads/topic".into())],
            &["topic".into()],
            Path::new("git"),
            GitWait::per_spawn(TEST_GIT_TIMEOUT),
        ) {
            Observed::Ok { value } => value,
            observed => panic!("selected Git state unavailable: {observed:?}"),
        }
    };
    let ordinary = observe(
        &GitReadRepository::default(),
        Some(&GitRestoreSource::Index),
    );
    assert_eq!(ordinary.restores_nothing(), Some(true));
    assert_eq!(ordinary.switch_targets(), Some([].as_slice()));
    assert_eq!(ordinary.top_level().as_str(), requested);
    for equivalent in [
        GitReadRepository {
            git_dir: Some(canonical(&repo.join(".git"))),
            ..Default::default()
        },
        GitReadRepository {
            work_tree: Some(requested.clone()),
            discovery_directory: Some(requested.clone()),
            ..Default::default()
        },
        GitReadRepository {
            index_file: Some(".git/index".into()),
            discovery_directory: Some(canonical(&sub)),
            ..Default::default()
        },
        GitReadRepository {
            common_dir: Some(".git".into()),
            discovery_directory: Some(requested.clone()),
            ..Default::default()
        },
        GitReadRepository {
            discovery_across_filesystem: Some("true".into()),
            ceiling_directories: Some(canonical(temp.path())),
            namespace: Some("fixture".into()),
            ..Default::default()
        },
    ] {
        assert_eq!(
            observe(&equivalent, Some(&GitRestoreSource::Index)),
            ordinary
        );
    }
    let alternate_state = observe(
        &GitReadRepository {
            index_file: Some(canonical(&alternate)),
            ..Default::default()
        },
        Some(&GitRestoreSource::Index),
    );
    assert_eq!(alternate_state.restores_nothing(), Some(false));
    assert_eq!(alternate_state.switch_targets(), ordinary.switch_targets());
    assert_eq!(
        observe(
            &GitReadRepository {
                index_file: Some("../alternate-index".into()),
                discovery_directory: Some(canonical(&sub)),
                ..Default::default()
            },
            Some(&GitRestoreSource::Index),
        ),
        alternate_state
    );
    fs::write(repo.join("tracked"), "edited\n").unwrap();
    assert_eq!(
        observe(
            &GitReadRepository {
                index_file: Some(".git/index".into()),
                discovery_directory: Some(canonical(&sub)),
                ..Default::default()
            },
            Some(&GitRestoreSource::Index),
        )
        .restores_nothing(),
        Some(false)
    );
    fs::write(repo.join("tracked"), "one\n").unwrap();
    let selected = observe(
        &GitReadRepository {
            git_dir: Some(canonical(&other.join(".git"))),
            work_tree: Some(requested.clone()),
            ..Default::default()
        },
        Some(&GitRestoreSource::Index),
    );
    assert_eq!(selected.restores_nothing(), Some(false));
    assert_eq!(selected.top_level().as_str(), requested);
    assert_eq!(
        selected.switch_targets(),
        Some(["topic".to_owned()].as_slice())
    );
    assert_eq!(selected.deleted_refs_reached(), Some(true));
    let other_worktree = observe(
        &GitReadRepository {
            work_tree: Some(canonical(&other)),
            discovery_directory: Some(requested.clone()),
            ..Default::default()
        },
        Some(&GitRestoreSource::Index),
    );
    assert_eq!(other_worktree.restores_nothing(), Some(false));
    assert_eq!(other_worktree.switch_targets(), ordinary.switch_targets());
    assert_eq!(other_worktree.top_level().as_str(), canonical(&other));
    let common = observe(
        &GitReadRepository {
            git_dir: Some(canonical(&repo.join(".git"))),
            common_dir: Some(canonical(&other.join(".git"))),
            work_tree: Some(requested.clone()),
            ..Default::default()
        },
        None,
    );
    assert!(ordinary.history().unwrap().moves_logged);
    assert!(!common.history().unwrap().moves_logged);
    // Local ref lookup under an explicit common directory differs by Git
    // version. The observation must agree with this Git's own resolution.
    let topic_exists = git_command()
        .env("GIT_DIR", repo.join(".git"))
        .env("GIT_COMMON_DIR", other.join(".git"))
        .env("GIT_WORK_TREE", &repo)
        .args(["rev-parse", "--verify", "--quiet", "topic^{commit}"])
        .current_dir(&repo)
        .output()
        .unwrap()
        .status
        .success();
    assert_eq!(
        common.switch_targets().unwrap().contains(&"topic".into()),
        topic_exists
    );
    // A transition consulting another repository's metadata must also read
    // that repository's hook configuration, not the tree's ordinary one.
    fs::write(other.join("tracked"), "one\n").unwrap();
    let selected = GitReadRepository {
        git_dir: Some(canonical(&repo.join(".git"))),
        work_tree: Some(canonical(&other)),
        ..Default::default()
    };
    let transition = GitRestoreSource::CleanHead { landings: vec![] };
    assert_eq!(
        observe(&selected, Some(&transition)).restores_nothing(),
        Some(true)
    );
    let hooks = temp.path().join("hooks");
    fs::create_dir(&hooks).unwrap();
    fs::write(hooks.join("post-checkout"), "").unwrap();
    run(git_command()
        .current_dir(&repo)
        .args(["config", "core.hooksPath"])
        .arg(&hooks));
    assert_eq!(
        observe(&selected, Some(&transition)).restores_nothing(),
        Some(false)
    );
    assert_eq!(
        [&index, &other_index, &alternate].map(|path| fs::read(path).unwrap()),
        before
    );
}

/// Ordinary path ownership reads must stay independent of inherited Git
/// modes, while a Git invocation may not borrow that ordinary state. Check
/// both the individual reader and the batching path in an isolated process.
#[test]
fn filesystem_delete_state_ignores_invocation_only_git_modes() {
    use nah_proto::observation::{
        ObservationFailure, ObservationQuery, ObservationRequest, ObservationValue,
    };
    let marker = "NAH_TEST_FILESYSTEM_DELETE_REPOSITORY";
    let Some(directory) = std::env::var_os(marker) else {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        init_repo(&repo);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "tests::git_state::filesystem_delete_state_ignores_invocation_only_git_modes",
                "--exact",
            ])
            .env(marker, &repo)
            .env("GIT_CEILING_DIRECTORIES", temp.path())
            .env("GIT_NAMESPACE", "fixture")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    };
    let repo = Path::new(&directory);
    let requested = canonical(repo);
    let pathspecs = vec![format!(":(literal,icase){requested}/tracked")];
    let head = tree("HEAD");
    let read = |filesystem_delete| {
        observe_git_state(
            &mut None,
            &requested,
            &Default::default(),
            filesystem_delete,
            false,
            &pathspecs,
            &[],
            Some(&head),
            Some(GitCleanIgnored::Also),
            false,
            &[],
            &[],
            &[],
            Path::new("git"),
            GitWait::per_spawn(TEST_GIT_TIMEOUT),
        )
    };
    let ordinary = read(true);
    assert!(
        matches!(&ordinary, Observed::Ok { value } if value.restores_nothing() == Some(true) && value.untracked() == Some(false))
    );
    assert_eq!(
        read(false),
        Observed::Error {
            error: ObservationFailure::Unavailable
        }
    );

    let base = super::support::request(repo, &[]);
    let request = ObservationRequest::new(
        base.version(),
        base.request_id(),
        base.queries()
            .iter()
            .cloned()
            .chain(
                [("filesystem", true), ("git", false)].map(|(key, filesystem_delete)| {
                    ObservationQuery::GitState {
                        key: key.into(),
                        requested: requested.clone(),
                        cwd_key: "cwd".into(),
                        repository: Default::default(),
                        filesystem_delete,
                        inspect_history: false,
                        head_targets: vec![],
                        pathspecs: pathspecs.clone(),
                        pathspec_options: vec![],
                        requires_no_replace_refs: false,
                        restores: Some(head.clone()),
                        untracked: Some(GitCleanIgnored::Also),
                        deleted_refs: vec![],
                        revisions: vec![],
                    }
                }),
            )
            .collect(),
    )
    .unwrap();
    let observed = crate::fulfill_with_git_timeout(&request, TEST_GIT_TIMEOUT).unwrap();
    assert_eq!(
        super::support::value(&observed, "filesystem"),
        &ObservationValue::GitState { observed: ordinary }
    );
    assert_eq!(
        super::support::value(&observed, "git"),
        &ObservationValue::GitState {
            observed: Observed::Error {
                error: ObservationFailure::Unavailable
            }
        }
    );
    assert!(
        crate::git_hooks::hook_directory(
            &requested,
            Path::new("git"),
            GitWait::per_spawn(TEST_GIT_TIMEOUT)
        )
        .is_ok()
    );
}

/// A selected administering repository can prove the state of its linked
/// tree, but an unrelated repository cannot provide the membership proof.
#[test]
fn git_state_observes_selected_linked_worktree_membership() {
    use nah_proto::observation::GitReadRepository;
    let temp = tempfile::tempdir().unwrap();
    let owner = temp.path().join("owner");
    let other = temp.path().join("other");
    let member = temp.path().join("member");
    init_repo(&owner);
    init_repo(&other);
    run(git_command()
        .current_dir(&owner)
        .args(["worktree", "add", "--detach"])
        .arg(&member));
    let selection = |repo: &Path| GitReadRepository {
        git_dir: Some(canonical(&repo.join(".git"))),
        work_tree: Some(canonical(repo)),
        ..Default::default()
    };
    let read = |repo: &Path| {
        observe_git_state(
            &mut None,
            &canonical(&member),
            &selection(repo),
            false,
            false,
            &[],
            &[],
            Some(&GitRestoreSource::LinkedWorktree {
                owner_directory: canonical(repo),
            }),
            Some(GitCleanIgnored::Also),
            false,
            &[],
            &[],
            &[],
            Path::new("git"),
            GitWait::per_spawn(TEST_GIT_TIMEOUT),
        )
    };
    let clean = read(&owner);
    assert!(
        matches!(&clean, Observed::Ok { value } if value.restores_nothing() == Some(true) && value.untracked() == Some(false)),
        "{clean:?}"
    );
    assert!(matches!(read(&other), Observed::Error { .. }));
    fs::write(member.join("tracked"), "edit\n").unwrap();
    assert!(
        matches!(read(&owner), Observed::Ok { value } if value.restores_nothing() == Some(false))
    );
}
