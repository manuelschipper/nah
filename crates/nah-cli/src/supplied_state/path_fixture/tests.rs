use std::collections::{BTreeMap, BTreeSet};

use nah_proto::ctx::{AbsolutePath, Platform, SchemaVersion};
use nah_proto::effinterp_proto;
use nah_proto::observation::{
    ObservationQuery, ObservationRequest, ObservationValue, Observed, PathKind, SymlinkTraversal,
};

use super::{ObservationFixture, PathFixture};

fn symlink_fixture() -> ObservationFixture {
    ObservationFixture {
        github_cli_hosts: BTreeSet::new(),
        platform: Platform::Linux,
        cwd: "/repo".into(),
        project_dirs: Vec::new(),
        env: BTreeMap::new(),
        cache_query_path_only: false,
        shell_aliases: None,
        rm_implementation: None,
        shell_stdin: None,
        users: BTreeMap::new(),
        stand_in: false,
        process_identity: None,
        paths: vec![PathFixture {
            requested: "link".into(),
            resolved: "/repo/link".into(),
            realpath: Some("/outside/target".into()),
            kind: PathKind::Symlink,
            target_kind: Some(PathKind::File),
            link_text: None,
            exists: true,
            folds_case: None,
            contents: None,
            oversize: false,
            descendants: None,
            descendants_incomplete: false,
            links: Vec::new(),
            descendants_unlisted: false,
            executable: None,
            modified_ns: None,
            followed: None,
        }],
        roots: vec![],
        git_state: vec![],
        git_hooks: None,
        installed_packages: Vec::new(),
        archives: Vec::new(),
        git_reads: vec![],
        committed_files: vec![],
        committed_worktree_credential_free: vec![],
        committed_index_credential_free: vec![],
        ignored_entries: vec![],
        processes: None,
        crontab: None,
    }
}

fn path_request(requested: &str) -> ObservationRequest {
    ObservationRequest::new(
        SchemaVersion::V1,
        "fixture-test",
        vec![
            ObservationQuery::Cwd {
                key: "cwd".into(),
                requested: AbsolutePath::new(Platform::Linux, "/repo").unwrap(),
            },
            ObservationQuery::Roots {
                key: "roots".into(),
                cwd_key: "cwd".into(),
            },
            ObservationQuery::Path {
                key: "path".into(),
                requested: requested.into(),
                cwd_key: "cwd".into(),
                inspect_descendants: false,
                symlink_traversal: SymlinkTraversal::None,
                skip_ignored: false,
            },
        ],
    )
    .unwrap()
}

#[test]
fn resolved_alias_preserves_symlink_identity() {
    let observation = symlink_fixture()
        .observation(&path_request("/repo/link"))
        .unwrap();
    let value = observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            ObservationValue::Path {
                observed: Observed::Ok { value },
            } => Some(value),
            _ => None,
        })
        .unwrap();

    assert_eq!(value.resolved().as_str(), "/repo/link");
    assert_eq!(
        value.realpath().map(AbsolutePath::as_str),
        Some("/outside/target")
    );
    assert_eq!(value.kind(), PathKind::Symlink);
    assert_eq!(value.target_kind(), Some(PathKind::File));

    {
        let mut fixture = symlink_fixture();
        // The same declared entry remains admitted outside the invocation cwd.
        fixture.cwd = "/elsewhere".into();
        let answer = fixture.observations().observe(
            &effinterp_proto::ObservationQuery::Path {
                path: "/repo/link".into(),
            },
            crate::ObservationBudget {
                remaining_requests: 63,
                remaining_bytes: 4096,
                expired: false,
            },
        );
        assert_eq!(
            answer,
            effinterp_proto::ObservationOutcome::Path(effinterp_proto::PathFact {
                entry: "/repo/link".into(),
                kind: effinterp_proto::PathKind::Symlink,
                followed: effinterp_proto::Fact::Known(effinterp_proto::PathTarget {
                    path: "/outside/target".into(),
                    kind: effinterp_proto::Fact::Known(effinterp_proto::PathKind::File),
                }),
                link_text: None,
                executable: None,
                folds_case: None,
            })
        );
    }
}

#[test]
fn windows_executable_observations_accept_case_and_separator_aliases() {
    let mut fixture = symlink_fixture();
    fixture.platform = Platform::Windows;
    fixture.cwd = r"C:\Work".into();
    fixture.paths[0].requested = r"D:\Tools\Demo.EXE".into();
    fixture.paths[0].resolved = r"D:\Tools\Demo.EXE".into();
    fixture.paths[0].realpath = Some(r"D:\Programs\Demo.EXE".into());
    let answer = fixture.observations().observe(
        &effinterp_proto::ObservationQuery::Path {
            path: "d:/tools/demo.exe".into(),
        },
        crate::ObservationBudget {
            remaining_requests: 63,
            remaining_bytes: 4096,
            expired: false,
        },
    );
    assert!(
        matches!(answer, effinterp_proto::ObservationOutcome::Path(fact)
        if fact.entry == r"D:\Tools\Demo.EXE" && matches!(&fact.followed,
            effinterp_proto::Fact::Known(target) if target.path == r"D:\Programs\Demo.EXE"))
    );
}

#[test]
fn undeclared_path_variants_remain_unknown() {
    let fixture = symlink_fixture();

    assert_eq!(
        fixture.observation(&path_request("/repo/./link")),
        Err("fixture has no path `/repo/./link`".into())
    );
    assert_eq!(
        fixture.observation(&path_request("/outside/target")),
        Err("fixture has no path `/outside/target`".into())
    );
    {
        let budget = crate::ObservationBudget {
            remaining_requests: 63,
            remaining_bytes: 4096,
            expired: false,
        };
        let observations = fixture.observations();
        for path in ["/repo/./link", "/outside/target"] {
            assert_eq!(
                observations.observe(
                    &effinterp_proto::ObservationQuery::Path { path: path.into() },
                    budget
                ),
                effinterp_proto::ObservationOutcome::Refused(
                    effinterp_proto::ObservationRefusal::Unobserved
                )
            );
        }
        assert_eq!(
            observations.observe(
                &effinterp_proto::ObservationQuery::Path {
                    path: "link".into()
                },
                budget
            ),
            effinterp_proto::ObservationOutcome::Refused(
                effinterp_proto::ObservationRefusal::Invalid
            )
        );
        let mut missing = symlink_fixture();
        missing.paths[0].kind = PathKind::Missing;
        missing.paths[0].exists = false;
        missing.paths[0].realpath = None;
        missing.paths[0].target_kind = None;
        assert_eq!(
            missing.observations().observe(
                &effinterp_proto::ObservationQuery::Path {
                    path: "/repo/link".into()
                },
                budget
            ),
            effinterp_proto::ObservationOutcome::Path(effinterp_proto::PathFact {
                entry: "/repo/link".into(),
                kind: effinterp_proto::PathKind::Missing,
                followed: effinterp_proto::Fact::Unavailable(
                    effinterp_proto::ObservationRefusal::Unsupported
                ),
                link_text: None,
                executable: None,
                folds_case: None,
            })
        );
    }
}

#[test]
fn only_a_complete_declared_inventory_lists_a_directory() {
    let directory = |path: &str, descendants, incomplete| PathFixture {
        requested: path.into(),
        resolved: path.into(),
        realpath: Some(path.into()),
        kind: PathKind::Directory,
        target_kind: None,
        link_text: None,
        exists: true,
        folds_case: None,
        contents: None,
        oversize: false,
        descendants,
        descendants_incomplete: incomplete,
        links: Vec::new(),
        descendants_unlisted: false,
        executable: None,
        modified_ns: None,
        followed: None,
    };
    let descendants = Some(vec![
        "/repo/root/main.tf".to_owned(),
        "/repo/root/modules/nested.tf".to_owned(),
    ]);

    // A complete inventory proves which readable files sit directly inside.
    assert_eq!(
        directory("/repo/root", descendants.clone(), false).listed_entries(),
        Some(vec!["/repo/root/main.tf".to_owned()])
    );
    // An observed-empty directory is listed as empty.
    assert_eq!(
        directory("/repo/empty", Some(vec![]), false).listed_entries(),
        Some(vec![])
    );
    // An absent or truncated inventory proves nothing about the entries.
    assert_eq!(directory("/repo/root", None, false).listed_entries(), None);
    assert_eq!(
        directory("/repo/root", descendants.clone(), true).listed_entries(),
        None
    );

    let mut linked = directory(
        "/repo/linked",
        Some(vec!["/elsewhere/nested.tf".into()]),
        false,
    );
    linked
        .links
        .push(("/repo/linked/vendor".into(), "/elsewhere".into()));
    assert_eq!(linked.listed_entries(), None);
    assert_eq!(
        directory("/repo/root/", descendants, false).listed_entries(),
        Some(vec!["/repo/root/main.tf".into()])
    );
    assert_eq!(
        directory("/", Some(vec!["/main.tf".into()]), false).listed_entries(),
        Some(vec!["/main.tf".into()])
    );
}

#[test]
fn complete_inventory_must_include_declared_nested_files() {
    let mut fixture = symlink_fixture();
    fixture.paths = serde_json::from_str(
        r#"[
            {"requested":"C:/repo/src", "resolved":"C:\\repo\\src", "realpath":"C:\\repo\\src",
             "kind":"directory", "exists":true, "descendants":[]},
            {"requested":"C:/repo/src/pkg/lib.rs", "resolved":"C:\\repo\\src\\pkg\\lib.rs",
             "realpath":"C:\\repo\\src\\pkg\\lib.rs", "kind":"file", "exists":true}
        ]"#,
    )
    .unwrap();
    fixture.platform = Platform::Windows;
    fixture.cwd = "C:/repo".into();
    assert!(
        fixture
            .validate()
            .unwrap_err()
            .contains("omits declared file")
    );

    fixture.paths[0].descendants_incomplete = true;
    fixture.validate().unwrap();
    fixture.paths[0].descendants_incomplete = false;
    fixture.paths[0].descendants = Some(vec!["c:/repo/src/pkg/lib.rs".into()]);
    fixture.validate().unwrap();
}

#[test]
fn declared_contents_require_a_file() {
    let mut fixture = symlink_fixture();
    fixture.paths.push(PathFixture {
        requested: "/repo/absent.json".into(),
        resolved: "/repo/absent.json".into(),
        realpath: None,
        kind: PathKind::Missing,
        target_kind: None,
        link_text: None,
        exists: false,
        folds_case: None,
        oversize: false,
        contents: Some("{}".into()),
        descendants: None,
        descendants_incomplete: false,
        links: Vec::new(),
        descendants_unlisted: false,
        executable: None,
        modified_ns: None,
        followed: None,
    });

    assert_eq!(
        fixture.validate(),
        Err("inconsistent path fixture `/repo/absent.json`".into())
    );
}

#[test]
fn conflicting_aliases_are_rejected() {
    let mut fixture = symlink_fixture();
    fixture.paths.push(PathFixture {
        requested: "/repo/link".into(),
        resolved: "/repo/link".into(),
        realpath: Some("/repo/link".into()),
        kind: PathKind::File,
        target_kind: None,
        link_text: None,
        exists: true,
        folds_case: None,
        oversize: false,
        contents: None,
        descendants: None,
        descendants_incomplete: false,
        links: Vec::new(),
        descendants_unlisted: false,
        executable: None,
        modified_ns: None,
        followed: None,
    });

    assert_eq!(
        fixture.validate(),
        Err("conflicting path fixture alias `/repo/link`".into())
    );
}

// A declared folder is not a proof that its contents are absent. Otherwise a
// stand-in could incorrectly excuse a destructive selection of unknown files.
#[test]
fn stand_in_directory_contents_remain_unobserved() {
    let ctx = super::super::ContextFixture::factory(Platform::Linux)
        .context()
        .unwrap();
    let fixture = ObservationFixture::stand_in(&ctx, "/workspace/project".into());
    let path = "/home/me/Documents";
    let budget = crate::ObservationBudget {
        remaining_requests: 63,
        remaining_bytes: 4096,
        expired: false,
    };
    assert_eq!(
        fixture.observations().observe(
            &effinterp_proto::ObservationQuery::Listing {
                path: path.into(),
                depth: None,
            },
            budget,
        ),
        effinterp_proto::ObservationOutcome::Refused(
            effinterp_proto::ObservationRefusal::Unobserved,
        )
    );
    let observed = fixture
        .observe_fixture_path("path", path, true, SymlinkTraversal::All, false, |path| {
            AbsolutePath::new(Platform::Linux, path).map_err(|error| error.to_string())
        })
        .unwrap();
    let Observed::Ok { value } = observed else {
        panic!("a declared directory has canonical identity");
    };
    assert_eq!(value.kind(), PathKind::Directory);
    let descendants = value.descendants().unwrap();
    assert!(!descendants.complete());
    assert!(!descendants.names_every_link());
    assert!(descendants.unlisted_entries());
}

// Windows fixtures record canonical paths with backslashes, while the engine
// asks for normalized drive paths. Losing this listing turns concrete glob
// members back into an unresolved effect.
#[test]
fn windows_fixture_listing_folds_separators() {
    let mut fixture = symlink_fixture();
    fixture.platform = Platform::Windows;
    fixture.cwd = r"C:\workspace\project".into();
    fixture.paths = vec![
        PathFixture {
            requested: r"C:\Users\test".into(),
            resolved: r"C:\Users\test".into(),
            realpath: Some(r"C:\Users\test".into()),
            kind: PathKind::Directory,
            target_kind: None,
            link_text: None,
            exists: true,
            folds_case: None,
            oversize: false,
            contents: None,
            descendants: None,
            descendants_incomplete: false,
            links: Vec::new(),
            descendants_unlisted: false,
            executable: None,
            modified_ns: None,
            followed: None,
        },
        PathFixture {
            requested: r"C:\Users\test\Documents".into(),
            resolved: r"C:\Users\test\Documents".into(),
            realpath: Some(r"C:\Users\test\Documents".into()),
            kind: PathKind::Directory,
            target_kind: None,
            link_text: None,
            exists: true,
            folds_case: None,
            oversize: false,
            contents: None,
            descendants: None,
            descendants_incomplete: false,
            links: Vec::new(),
            descendants_unlisted: false,
            executable: None,
            modified_ns: None,
            followed: None,
        },
    ];
    let budget = crate::ObservationBudget {
        remaining_requests: 63,
        remaining_bytes: 4096,
        expired: false,
    };
    let outcome = fixture.observations().observe(
        &effinterp_proto::ObservationQuery::Listing {
            path: "C:/Users/test".into(),
            depth: Some(1),
        },
        budget,
    );
    let effinterp_proto::ObservationOutcome::Listing(listing) = outcome else {
        panic!("expected Windows fixture listing, got {outcome:?}");
    };
    assert_eq!(
        listing.entries,
        vec![effinterp_proto::ListedEntry {
            path: "Documents".into(),
            kind: effinterp_proto::PathKind::Directory,
        }]
    );
}
